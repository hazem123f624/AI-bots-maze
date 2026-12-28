package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dsf.local/dsf/agent/storage"
	"dsf.local/dsf/core/config"
)

// testConfig uses a short directory: socket paths are limited to 103 bytes,
// which test temporary directories easily exceed.
func testConfig(t testing.TB) config.Config {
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
	cfg := config.Default()
	cfg.ProjectID, cfg.AgentID = "project_1", "agent_1"
	cfg.Decoys.DataDir = filepath.Join(base, "data")
	cfg.Events.FlushInterval = config.Duration(10 * time.Millisecond)
	cfg.Agent.FloodWindow = config.Duration(time.Second)
	return cfg
}

func start(t testing.TB, cfg config.Config) *Agent {
	t.Helper()
	a, err := Start(cfg, nil)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return a
}

func stop(t testing.TB, a *Agent) {
	t.Helper()
	if err := a.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// call sends one request over a socket and decodes the answer.
func call(t testing.TB, socket, method, endpoint string, body any, into any) int {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		}}}
	var data []byte
	switch b := body.(type) {
	case nil:
	case string:
		data = []byte(b)
	default:
		var err error
		if data, err = json.Marshal(b); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, "http://agent"+endpoint, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if into != nil {
		if err := json.Unmarshal(answer, into); err != nil {
			t.Fatalf("%s %s: %s", method, endpoint, answer)
		}
	}
	return response.StatusCode
}

func sockets(a *Agent) (integration, admin string) { return socketPaths(a.config) }

type queued struct {
	Event struct {
		EventID    string         `json:"event_id"`
		EventType  string         `json:"event_type"`
		Severity   string         `json:"severity"`
		ResourceID string         `json:"resource_id"`
		Metadata   map[string]any `json:"metadata"`
	} `json:"event"`
}

func queue(t testing.TB, a *Agent) []queued {
	t.Helper()
	items, err := a.store.Pending(context.Background(), 10_000, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]queued, len(items))
	for i, item := range items {
		if err := json.Unmarshal(item.Body, &out[i]); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func waitFor(t testing.TB, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !condition(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func has(t testing.TB, a *Agent, eventType, resourceID string) bool {
	return slices.ContainsFunc(queue(t, a), func(q queued) bool {
		return q.Event.EventType == eventType && (resourceID == "" || q.Event.ResourceID == resourceID)
	})
}

func createSet(t testing.TB, a *Agent) setSummary {
	t.Helper()
	_, admin := sockets(a)
	var set setSummary
	if code := call(t, admin, "POST", "/v1/decoys", nil, &set); code != http.StatusCreated {
		t.Fatalf("create: %d", code)
	}
	return set
}

func event(id, eventType string) map[string]any {
	return map[string]any{
		"event_id": id, "schema_version": "1.0", "project_id": "project_1", "agent_id": "agent_1",
		"event_type": eventType, "severity": "high", "resource_id": "res_1",
		"timestamp": "2026-12-01T10:00:00Z", "source": map[string]any{"integration": "test-sdk"},
	}
}

func submit(t testing.TB, a *Agent, events ...any) []EventResult {
	t.Helper()
	integration, _ := sockets(a)
	var answer struct{ Results []EventResult }
	if code := call(t, integration, "POST", "/v1/events", map[string]any{"events": events}, &answer); code != 200 {
		t.Fatalf("submit: %d", code)
	}
	return answer.Results
}

func statuses(results []EventResult) string {
	var out []string
	for _, r := range results {
		out = append(out, r.Status)
	}
	return strings.Join(out, " ")
}

func TestEventsFromAnApplication(t *testing.T) {
	a := start(t, testConfig(t))
	defer stop(t, a)

	wrongProject := event("evt_00000003", "decoy.file.read")
	wrongProject["project_id"] = "project_2"
	secret := event("evt_00000005", "decoy.file.read")
	secret["metadata"] = map[string]any{"password": "hunter2-hunter2"}
	got := statuses(submit(t, a,
		event("evt_00000001", "decoy.file.read"),
		event("evt_00000001", "decoy.file.read"),
		wrongProject,
		event("evt_00000004", "agent.disconnected"),
		secret,
		map[string]any{"nonsense": true},
	))
	if got != "accepted duplicate rejected rejected accepted rejected" {
		t.Fatalf("results: %s", got)
	}
	// Stored before the answer, so visible without waiting.
	if !has(t, a, "decoy.file.read", "res_1") {
		t.Error("accepted event is not in the queue")
	}
	for _, q := range queue(t, a) {
		if q.Event.Metadata["password"] == "hunter2-hunter2" {
			t.Error("a password was stored")
		}
	}

	integration, admin := sockets(a)
	for name, request := range map[string]string{
		"empty": `{"events":[]}`, "not json": `x`, "unknown field": `{"event":[]}`,
		"duplicate key": `{"events":[{}],"events":[{}]}`,
		"too many":      `{"events":[` + strings.Repeat(`{},`, 100) + `{}]}`,
		"too large":     `{"events":["` + strings.Repeat("a", MaxRequestBytes) + `"]}`,
	} {
		if code := call(t, integration, "POST", "/v1/events", request, nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	// Management is not reachable from the integration socket.
	for _, endpoint := range []string{"/v1/decoys", "/v1/canaries"} {
		if code := call(t, integration, "POST", endpoint, nil, nil); code != 404 {
			t.Errorf("%s on the integration socket: %d", endpoint, code)
		}
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{integration, admin} {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("socket mode: %v %v", info.Mode(), err)
			}
		}
	}
}

func TestDecoysAreWatchedAndCanariesRecognised(t *testing.T) {
	a := start(t, testConfig(t))
	defer stop(t, a)
	set := createSet(t, a)
	if len(set.Files) != 7 || len(set.Canaries) == 0 {
		t.Fatalf("set: %+v", set)
	}

	integration, admin := sockets(a)
	var issued struct{ ID, Value string }
	if code := call(t, admin, "POST", "/v1/canaries", map[string]string{"type": "api_token"}, &issued); code != 201 {
		t.Fatal(code)
	}
	var check struct{ Match, Recorded bool }
	source := map[string]string{"integration": "test-sdk", "actor_ref": "session_9"}
	call(t, integration, "POST", "/v1/canaries/check", map[string]any{"value": "letmein", "source": source}, &check)
	if check.Match {
		t.Error("an ordinary value matched")
	}
	call(t, integration, "POST", "/v1/canaries/check",
		map[string]any{"value": issued.Value, "used": true, "source": source}, &check)
	if !check.Match || !check.Recorded {
		t.Fatalf("canary check: %+v", check)
	}
	waitFor(t, "canary use", func() bool { return has(t, a, "credential.usage_confirmed", issued.ID) })

	// The agent's own work on the decoys is not an interaction.
	time.Sleep(100 * time.Millisecond)
	for _, q := range queue(t, a) {
		if strings.HasPrefix(q.Event.EventType, "decoy.") {
			t.Fatalf("the agent observed itself: %+v", q.Event)
		}
	}
	// The events carry no canary value, and neither does the database.
	for _, name := range []string{storage.FileName, storage.FileName + "-wal"} {
		data, err := os.ReadFile(filepath.Join(a.config.Decoys.DataDir, "state", name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		// Note: reading the live database here drops this process's locks,
		// which no longer matters at the end of a test.
		if err != nil || bytes.Contains(data, []byte(issued.Value)) {
			t.Errorf("%s holds a canary value (%v)", name, err)
		}
	}

	if runtime.GOOS != "linux" {
		return
	}
	// Somebody reads the first decoy, many times over.
	first := set.Files[0]
	name := filepath.Join(a.config.Decoys.DataDir, filepath.FromSlash(first.Path))
	for range 50 {
		if _, err := os.ReadFile(name); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "a summary of repeats", func() bool {
		return slices.ContainsFunc(queue(t, a), func(q queued) bool {
			return q.Event.ResourceID == first.ResourceID && q.Event.Metadata["repeated"] != nil
		})
	})
	var reads int
	for _, q := range queue(t, a) {
		if q.Event.ResourceID == first.ResourceID {
			reads++
		}
	}
	if reads > 8 {
		t.Errorf("50 reads made %d events", reads)
	}
}

func TestRestartKeepsEverythingAndNoticesChanges(t *testing.T) {
	cfg := testConfig(t)
	a := start(t, cfg)
	set := createSet(t, a)
	submit(t, a, event("evt_00000001", "decoy.file.read"))
	stop(t, a)

	first := filepath.Join(cfg.Decoys.DataDir, filepath.FromSlash(set.Files[0].Path))
	if err := os.WriteFile(first, []byte("changed while the agent was down"), 0o600); err != nil {
		t.Fatal(err)
	}

	a = start(t, cfg)
	defer func() { stop(t, a) }() // whichever agent is last
	if results := submit(t, a, event("evt_00000001", "decoy.file.read")); results[0].Status != ResultDuplicate {
		t.Errorf("event forgotten: %+v", results)
	}
	if len(a.decoys.Sets()) != 1 {
		t.Error("decoy set not restored")
	}
	waitFor(t, "the offline change", func() bool { return has(t, a, "decoy.file.modified", set.Files[0].ResourceID) })

	// A retired set whose files the operator removed is not a fault.
	_, admin := sockets(a)
	if code := call(t, admin, "POST", "/v1/decoys/"+set.SetID+"/retire", nil, nil); code != 200 {
		t.Fatal(code)
	}
	stop(t, a)
	if err := os.RemoveAll(filepath.Join(cfg.Decoys.DataDir, "decoys", set.SetID)); err != nil {
		t.Fatal(err)
	}
	a = start(t, cfg)
	_, admin = sockets(a)
	var health Health
	call(t, admin, "GET", "/v1/health", nil, &health)
	if health.Status != "ok" {
		t.Errorf("health: %+v", health)
	}
}

func TestOnlyOneAgentAndNothingElseIsRemoved(t *testing.T) {
	cfg := testConfig(t)
	a := start(t, cfg)
	if _, err := Start(cfg, nil); !errors.Is(err, storage.ErrLocked) {
		t.Errorf("second agent: %v", err)
	}
	// The first is unharmed by the attempt.
	submit(t, a, event("evt_00000001", "decoy.file.read"))
	stop(t, a)

	other := testConfig(t)
	other.Agent.Socket = filepath.Join(filepath.Dir(other.Decoys.DataDir), "precious")
	if err := os.WriteFile(other.Agent.Socket, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(other, nil); err == nil {
		t.Fatal("started over an ordinary file")
	}
	if data, err := os.ReadFile(other.Agent.Socket); err != nil || string(data) != "keep me" {
		t.Errorf("file at the socket path was touched: %v", err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	shared := testConfig(t)
	directory := filepath.Join(filepath.Dir(shared.Decoys.DataDir), "shared")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o777); err != nil {
		t.Fatal(err)
	}
	shared.Agent.Socket = filepath.Join(directory, "agent.sock")
	if _, err := Start(shared, nil); err == nil {
		t.Error("socket created where anyone can replace it")
	}
}

func TestFullQueue(t *testing.T) {
	cfg := testConfig(t)
	cfg.Storage.MaxEvents = 100
	cfg.Agent.Watch = false
	a := start(t, cfg)
	defer stop(t, a)
	var batch []any
	for i := range 100 {
		batch = append(batch, event(fmt.Sprintf("evt_%08d", i), "decoy.file.read"))
	}
	submit(t, a, batch...)
	got := submit(t, a, event("evt_99999999", "decoy.file.read"))
	// One place was taken by the coverage event, which was less severe.
	if len(queue(t, a)) != 100 || got[0].Status != ResultDropped {
		t.Errorf("%d queued, last %+v", len(queue(t, a)), got)
	}
	integration, _ := sockets(a)
	var health Health
	call(t, integration, "GET", "/v1/health", nil, &health)
	if health.Status != "degraded" || health.Queue.DroppedFull == 0 || health.Monitoring.Mechanism != "none" {
		t.Errorf("health: %+v", health)
	}
}

// central is a stand-in for the server of Phase 5.
type central struct {
	mu   sync.Mutex
	down bool
	got  map[string]int
	kind map[string]bool
}

func (c *central) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down || r.Header.Get("Authorization") != "Bearer agent-token" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var body struct{ Events []queued }
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	for _, e := range body.Events {
		c.got[e.Event.EventID]++
		c.kind[e.Event.EventType] = true
	}
	fmt.Fprint(w, `{"protocol_version":"1.0"}`)
}

func (c *central) has(ids ...string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !slices.ContainsFunc(ids, func(id string) bool { return c.got[id] == 0 })
}

func TestWorksWithTheServerDownAndCatchesUp(t *testing.T) {
	server := &central{down: true, got: map[string]int{}, kind: map[string]bool{}}
	tls := httptest.NewTLSServer(server)
	defer tls.Close()

	cfg := testConfig(t)
	base := filepath.Dir(cfg.Decoys.DataDir)
	cfg.Sync.ServerURL = tls.URL
	cfg.Sync.TokenFile = filepath.Join(base, "token")
	cfg.Sync.CAFile = filepath.Join(base, "ca.pem")
	cfg.Sync.Interval = config.Duration(100 * time.Millisecond)
	cfg.Sync.RetryBaseDelay = config.Duration(100 * time.Millisecond)
	cfg.Sync.RetryMaxDelay = config.Duration(200 * time.Millisecond)
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tls.Certificate().Raw})
	for name, data := range map[string][]byte{cfg.Sync.CAFile: certificate, cfg.Sync.TokenFile: []byte("agent-token")} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	a := start(t, cfg)
	defer stop(t, a)
	createSet(t, a)
	if results := submit(t, a, event("evt_00000001", "decoy.file.read")); results[0].Status != ResultAccepted {
		t.Fatalf("with the server down: %+v", results)
	}
	waitFor(t, "the outage to be recorded", func() bool { return has(t, a, "agent.sync_failed", "") })
	integration, _ := sockets(a)
	var health Health
	call(t, integration, "GET", "/v1/health", nil, &health)
	if health.Status != "degraded" || health.Sync == nil || health.Sync.Connected {
		t.Errorf("health while down: %+v", health)
	}

	server.mu.Lock()
	server.down = false
	server.mu.Unlock()
	waitFor(t, "delivery", func() bool {
		server.mu.Lock()
		reached := server.kind["agent.sync_failed"] && server.kind["agent.connected"]
		server.mu.Unlock()
		return reached && server.has("evt_00000001") && len(queue(t, a)) == 0
	})
	server.mu.Lock()
	defer server.mu.Unlock()
	for id, times := range server.got {
		if times != 1 {
			t.Errorf("%s delivered %d times", id, times)
		}
	}
}

func BenchmarkSubmit(b *testing.B) {
	cfg := testConfig(b)
	cfg.Storage.MaxEvents, cfg.Storage.MaxBytes = 1_000_000, 1<<30
	a := start(b, cfg)
	defer stop(b, a)
	for i := 0; b.Loop(); i++ {
		submit(b, a, event(fmt.Sprintf("evt_%010d", i), "decoy.file.read"))
	}
}
