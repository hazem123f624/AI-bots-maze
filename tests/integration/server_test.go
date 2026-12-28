package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/central/server"
	"dsf.local/dsf/central/servertest"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/central/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

// The whole chain with the real programs: enrol an agent, make decoys, touch
// them and use a planted canary, and receive the alert.
func TestAgentToAlert(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix sockets")
	}
	s := servertest.Start(t, func(c *server.Config) { c.AllowPrivateWebhooks = true })
	alerts := make(chan string, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var message struct{ Title, Priority string }
		if err := json.NewDecoder(r.Body).Decode(&message); err == nil {
			alerts <- message.Priority + ": " + message.Title
		}
	}))
	t.Cleanup(hook.Close)
	owner, _ := s.Owner("Acme", "owner@example.invalid")
	project := owner.Project("shop")
	owner.Do("POST", "/api/v1/projects/"+project.ID+"/alert-rules",
		map[string]any{"name": "w", "channel": "webhook", "target": hook.URL, "min_priority": "high"}, 201, nil)
	var enrolment struct{ Token string }
	owner.Do("POST", "/api/v1/projects/"+project.ID+"/enrolment-tokens", nil, 201, &enrolment)

	base, err := os.MkdirTemp("", "dsf") // socket paths must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	binary := filepath.Join(base, "dsf-agent")
	if out, err := exec.Command("go", "build", "-o", binary, "../../agent/cmd/dsf-agent").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	tokenFile := filepath.Join(base, "token")
	enrol := func() (string, error) {
		cmd := exec.Command(binary, "enroll", "-server", s.URL, "-name", "web-1", "-token-file", tokenFile)
		cmd.Stdin = strings.NewReader(enrolment.Token + "\n")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := enrol()
	if err != nil {
		t.Fatalf("enroll: %v\n%s", err, out)
	}
	if info, err := os.Stat(tokenFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", info, err)
	}
	// Neither an existing file nor a spent token is overwritten or reused.
	if out, err := enrol(); err == nil {
		t.Fatal("enrolled over an existing token file:", out)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &cfg); err != nil {
		t.Fatal(err, out)
	}
	cfg["decoys"] = map[string]any{"data_dir": filepath.Join(base, "data")}
	cfg["sync"].(map[string]any)["interval"] = "100ms"
	cfg["events"] = map[string]any{"flush_interval": "10ms"}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(base, "dsf.json")
	if err := os.WriteFile(config, data, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	agent := exec.CommandContext(ctx, binary, "run", "-config", config)
	var log bytes.Buffer
	agent.Stderr = &log
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = agent.Wait() // killed: the error is expected
		if t.Failed() {
			t.Log(log.String())
		}
		if strings.Contains(log.String(), "dsfa_") {
			t.Error("the agent token was logged")
		}
	}()
	cli := func(args ...string) string {
		t.Helper()
		var out []byte
		var err error
		servertest.Eventually(t, "dsf-agent "+strings.Join(args, " "), func() bool {
			out, err = exec.Command(binary, append(args, "-config", config)...).Output()
			return err == nil
		})
		return string(out)
	}
	cli("status")
	created := exec.Command(binary, "decoys", "create", "-config", config)
	if out, err := created.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// A canary that exists only inside the decoy files, as an attacker would
	// come by it.
	var canary struct{ ID, Value string }

	// Somebody reads two decoys and tries the planted token.
	read := 0
	planted := regexp.MustCompile(`DSF_SYNTHETIC_[A-Za-z0-9_-]+`)
	err = filepath.WalkDir(filepath.Join(base, "data", "decoys"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if found := planted.Find(content); found != nil && canary.Value == "" {
			canary.Value = string(found)
		}
		read++
		return err
	})
	if err != nil || read < 2 || canary.Value == "" {
		t.Fatal(read, err)
	}
	socket := filepath.Join(base, "data", "run", "agent.sock")
	app := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}}
	body, err := json.Marshal(map[string]any{"value": canary.Value, "used": true,
		"source": map[string]string{"integration": "shop", "actor_ref": "actor_1"}})
	if err != nil {
		t.Fatal(err)
	}
	response, err := app.Post("http://agent/v1/canaries/check", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	answered, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || !strings.Contains(string(answered), `"match":true`) {
		t.Fatalf("canary check: %v %s", err, answered)
	}

	var incidents store.Page[store.Incident]
	defer func() {
		if t.Failed() {
			t.Log(owner.Do("GET", "/api/v1/projects/"+project.ID+"/incidents", nil, 200, nil))
		}
	}()
	servertest.Eventually(t, "a high incident", func() bool {
		owner.Do("GET", "/api/v1/projects/"+project.ID+"/incidents", nil, 200, &incidents)
		for _, i := range incidents.Items {
			// Reading needs the file watcher to be seen; only Linux has that.
			if i.Priority == "high" || i.Priority == "critical" || runtime.GOOS != "linux" {
				return true
			}
		}
		return false
	})
	var inventory struct {
		Items []map[string]any
	}
	answer := owner.Do("GET", "/api/v1/projects/"+project.ID+"/canaries", nil, 200, &inventory)
	if len(inventory.Items) == 0 || strings.Contains(answer, canary.Value) || strings.Contains(answer, "fingerprint") {
		t.Error("canary inventory:", answer)
	}
	events := owner.Do("GET", "/api/v1/projects/"+project.ID+"/events?limit=200", nil, 200, nil)
	if strings.Contains(events, canary.Value) {
		t.Error("the canary value reached the server")
	}
	if runtime.GOOS == "linux" {
		select {
		case alert := <-alerts:
			t.Log("alert received:", alert)
		case <-time.After(10 * time.Second):
			t.Log("events:", events)
			t.Error("no alert arrived")
		}
	}
}
