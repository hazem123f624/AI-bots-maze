package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The built binary is killed without warning while the server is away. What it
// had accepted arrives after the restart, once.
func TestAgentSurvivesBeingKilled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix sockets and signals")
	}
	if testing.Short() {
		t.Skip("builds the agent")
	}
	base, err := os.MkdirTemp("", "dsf") // short, for the socket path
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(base); err != nil {
			t.Error(err)
		}
	}()
	binary := filepath.Join(base, "dsf-agent")
	if out, err := exec.Command("go", "build", "-o", binary, "dsf.local/dsf/agent/cmd/dsf-agent").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	var mu sync.Mutex
	up := false
	received := map[string]int{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Events []struct {
				Event struct {
					EventID string `json:"event_id"`
				}
			}
		}
		err := json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		defer mu.Unlock()
		if !up || err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		for _, e := range body.Events {
			received[e.Event.EventID]++
		}
		fmt.Fprint(w, `{"protocol_version":"1.0"}`)
	}))
	defer server.Close()

	write := func(name string, data []byte) string {
		t.Helper()
		full := filepath.Join(base, name)
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return full
	}
	data := filepath.Join(base, "data")
	settings, err := json.Marshal(map[string]any{
		"project_id": "project_1", "agent_id": "agent_1",
		"decoys": map[string]any{"data_dir": data},
		"sync": map[string]any{
			"server_url": server.URL, "token_file": write("token", []byte("agent-token")),
			"ca_file":  write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
			"interval": "100ms", "retry_base_delay": "100ms", "retry_max_delay": "200ms",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := write("dsf.json", settings)

	// command runs a client command: its words, then -config, then arguments.
	command := func(words []string, args ...string) (string, error) {
		line := append(append(words, "-config", config), args...)
		out, err := exec.Command(binary, line...).Output()
		return string(out), err
	}
	var log bytes.Buffer
	startAgent := func() *exec.Cmd {
		t.Helper()
		cmd := exec.Command(binary, "run", "-config", config)
		cmd.Stderr = &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if conn, err := net.Dial("unix", filepath.Join(data, "run", "admin.sock")); err == nil {
				conn.Close()
				return cmd
			}
			if time.Now().After(deadline) {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("agent did not start:\n%s", log.String())
			}
		}
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", filepath.Join(data, "run", "agent.sock"))
		}}}

	agent := startAgent()
	if out, err := command([]string{"decoys", "create"}); err != nil {
		t.Fatalf("decoys create: %v %s", err, out)
	}
	var events []map[string]any
	for i := range 100 {
		events = append(events, map[string]any{
			"event_id": fmt.Sprintf("evt_%08d", i), "schema_version": "1.0", "project_id": "project_1",
			"agent_id": "agent_1", "event_type": "decoy.file.read", "severity": "high", "resource_id": "res_1",
			"timestamp": "2026-12-01T10:00:00Z", "source": map[string]any{"integration": "test-sdk"},
		})
	}
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Post("http://agent/v1/events", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	answer, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || bytes.Count(answer, []byte(`"accepted"`)) != 100 {
		t.Fatalf("submit: %d %s", response.StatusCode, answer)
	}

	if err := agent.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = agent.Wait() // killed: the error is expected

	mu.Lock()
	up = true
	mu.Unlock()
	agent = startAgent() // over the sockets the dead agent left behind
	defer func() { _ = agent.Process.Kill() }()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		mu.Lock()
		missing := 0
		for i := range 100 {
			if received[fmt.Sprintf("evt_%08d", i)] == 0 {
				missing++
			}
		}
		mu.Unlock()
		if missing == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d events lost:\n%s", missing, log.String())
		}
	}
	mu.Lock()
	for id, times := range received {
		if times != 1 {
			t.Errorf("%s delivered %d times", id, times)
		}
	}
	mu.Unlock()

	list, err := command([]string{"decoys", "list"})
	if err != nil || !bytes.Contains([]byte(list), []byte(`/fake.env"`)) {
		t.Errorf("decoys after restart: %v %s", err, list)
	}
	issued, err := command([]string{"canary", "issue"}, "api_token")
	if err != nil || !bytes.Contains([]byte(issued), []byte("DSF_SYNTHETIC_APITOKEN_")) {
		t.Errorf("canary issue: %v", err)
	}
	status, err := command([]string{"status"})
	if err != nil || !bytes.Contains([]byte(status), []byte(`"status": "ok"`)) {
		t.Errorf("status: %v %s", err, status)
	}

	// An orderly stop exits cleanly.
	if err := agent.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := agent.Wait(); err != nil {
		t.Errorf("shutdown: %v\n%s", err, log.String())
	}
	if bytes.Contains(log.Bytes(), []byte("agent-token")) || bytes.Contains(log.Bytes(), []byte("DSF_SYNTHETIC_")) {
		t.Error("a secret was logged")
	}
}
