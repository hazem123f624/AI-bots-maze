// Package compatibility runs the same scenario through every SDK against a real
// agent and requires the results, and the events, to be identical.
package compatibility

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dsf.local/dsf/agent/daemon"
	"dsf.local/dsf/core/config"
	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/events"
)

// collector stands in for the central server.
type collector struct {
	mu      sync.Mutex
	records []events.Record
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct{ Events []events.Record }
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.records = append(c.records, body.Events...)
	c.mu.Unlock()
	_, _ = io.WriteString(w, `{"protocol_version":"1.0"}`)
}

// from returns the events caused by one integration.
func (c *collector) from(integration string) []contracts.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []contracts.Event
	for _, r := range c.records {
		if r.Event.Source.Integration == integration {
			out = append(out, r.Event)
		}
	}
	return out
}

func TestSDKsBehaveAlike(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix sockets")
	}
	sdks := map[string][]string{
		"php":    {"php", "../../sdk/php/tests/compat.php"},
		"nodejs": {"node", "../../sdk/nodejs/test/compat.mjs"},
		"python": {"python3", "-B", "../../sdk/python/tests/compat.py"},
	}
	var results []map[string]any
	var streams [][]string
	var names []string
	for name, command := range sdks {
		if _, err := exec.LookPath(command[0]); err != nil {
			t.Logf("%s is not installed: its SDK was NOT tested", command[0])
			continue
		}
		result, stream := scenario(t, command)
		t.Logf("%s: %v", name, stream)
		results, streams, names = append(results, result), append(streams, stream), append(names, name)
	}
	if len(results) == 0 {
		t.Skip("no SDK runtime installed")
	}
	want := map[string]any{"interaction": true, "event": true, "canary": true, "ordinary": false, "unknown": false}
	for i, result := range results {
		for key, value := range want {
			if result[key] != value {
				t.Errorf("%s: %s = %v", names[i], key, result[key])
			}
		}
		if !reflect.DeepEqual(result, results[0]) {
			t.Errorf("%s answers differently from %s:\n%v\n%v", names[i], names[0], result, results[0])
		}
		if !reflect.DeepEqual(streams[i], streams[0]) {
			t.Errorf("%s sends different events from %s:\n%v\n%v", names[i], names[0], streams[i], streams[0])
		}
	}
}

// stack is a running agent with a stand-in server behind it.
type stack struct {
	socket string
	server *collector
	// canary is a planted value for applications to receive.
	canary struct{ ID, Value string }
}

func startStack(t *testing.T) stack {
	t.Helper()
	base, err := os.MkdirTemp("", "dsf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(base); err != nil {
			t.Error(err)
		}
	})
	s := stack{server: &collector{}}
	web := httptest.NewServer(s.server) // plain http is allowed to a loopback address
	t.Cleanup(web.Close)
	token := filepath.Join(base, "token")
	if err := os.WriteFile(token, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.ProjectID, cfg.AgentID = "project_1", "agent_1"
	cfg.Decoys.DataDir = filepath.Join(base, "data")
	cfg.Events.FlushInterval = config.Duration(10 * time.Millisecond)
	cfg.Sync.ServerURL, cfg.Sync.TokenFile = web.URL, token
	cfg.Sync.Interval = config.Duration(100 * time.Millisecond)
	agent, err := daemon.Start(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := agent.Close(); err != nil {
			t.Error(err)
		}
	})
	s.socket = filepath.Join(cfg.Decoys.DataDir, "run", daemon.IntegrationSocket)

	admin := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", daemon.AdminSocketPath(cfg))
	}}}
	response, err := admin.Post("http://agent/v1/canaries", "application/json", strings.NewReader(`{"type":"api_token"}`))
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(response.Body).Decode(&s.canary)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// wait returns the events of one integration once there are at least n.
func (s stack) wait(t *testing.T, integration string, n int) []contracts.Event {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		events := s.server.from(integration)
		if len(events) >= n {
			return events
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d events: %+v", integration, len(events), events)
		}
	}
}

// scenario runs one SDK against a fresh agent and returns what it reported and
// the events that resulted, without their IDs and times.
func scenario(t *testing.T, command []string) (map[string]any, []string) {
	t.Helper()
	s := startStack(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := append(command[1:], s.socket, s.canary.Value)
	out, err := exec.CommandContext(ctx, command[0], args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v\n%s", command, err, out)
	}
	var result map[string]any
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatalf("%v printed: %s", command, out)
	}

	validator, err := contracts.NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	var stream []string
	for _, event := range s.wait(t, "compat-sdk", 3) {
		if _, _, err := validator.Validate(event); err != nil {
			t.Errorf("%v: invalid event: %v", command, err)
		}
		if event.Metadata["credential_id"] != nil {
			if event.Metadata["credential_id"] != s.canary.ID {
				t.Errorf("wrong canary: %v", event.Metadata)
			}
			// IDs differ from run to run.
			event.Metadata["credential_id"], event.ResourceID = "canary", "canary"
		}
		event.EventID, event.Timestamp = "", time.Time{}
		data, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), s.canary.Value) {
			t.Errorf("%v: the canary value is in an event", command)
		}
		stream = append(stream, string(data))
	}
	// The order in which the agent stores them is not the SDK's doing.
	slices.Sort(stream)
	return result, stream
}
