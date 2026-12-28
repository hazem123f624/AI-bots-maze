package syncer

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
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
)

const token = "test-token-0123456789"

// memory is a Queue.
type memory struct {
	mu             sync.Mutex
	items          []storage.Item
	sent, rejected []int64
}

func queueOf(n int) *memory {
	m := &memory{}
	for i := range n {
		id := fmt.Sprintf("evt_%d", i)
		m.items = append(m.items, storage.Item{Seq: int64(i), EventID: id,
			Body: json.RawMessage(`{"event":{"event_id":"` + id + `"}}`)})
	}
	return m
}

func (m *memory) Pending(_ context.Context, limit, _ int) ([]storage.Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.items[:min(limit, len(m.items))]), nil
}

func (m *memory) Settle(_ context.Context, sent, rejected []int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent, m.rejected = append(m.sent, sent...), append(m.rejected, rejected...)
	m.items = slices.DeleteFunc(m.items, func(i storage.Item) bool {
		return slices.Contains(sent, i.Seq) || slices.Contains(rejected, i.Seq)
	})
	return nil
}

func (m *memory) left() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.items)
}

// server answers each upload with whatever handle returns.
func server(t *testing.T, handle func(ids []string) (int, string)) (*httptest.Server, string) {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.URL.Path != eventsPath && r.URL.Path != heartbeatPath {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			Events []struct {
				Event struct {
					EventID string `json:"event_id"`
				}
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		var ids []string
		for _, e := range body.Events {
			ids = append(ids, e.Event.EventID)
		}
		code, answer := handle(ids)
		w.WriteHeader(code)
		fmt.Fprint(w, answer)
	}))
	t.Cleanup(s.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	if err := os.WriteFile(ca, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return s, ca
}

const ok = `{"protocol_version":"1.0"}`

type changes struct {
	mu   sync.Mutex
	list []Failure
}

func (c *changes) add(f Failure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list = append(c.list, f)
}

func build(t *testing.T, url, ca string, q Queue, c *changes) *Syncer {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{ServerURL: url, TokenFile: tokenFile, CAFile: ca, ProjectID: "p", AgentID: "a",
		Interval: time.Millisecond, Timeout: 5 * time.Second, RetryBaseDelay: time.Millisecond,
		RetryMaxDelay: 8 * time.Millisecond, Heartbeat: time.Hour, BatchSize: 3, Queue: q, Changed: c.add})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeliversInBatchesAndSurvivesOutage(t *testing.T) {
	var mu sync.Mutex
	var down = true
	var got []string
	s, ca := server(t, func(ids []string) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		if down {
			return http.StatusServiceUnavailable, "maintenance"
		}
		got = append(got, ids...)
		return http.StatusOK, ok
	})
	q, c := queueOf(10), &changes{}
	sync := build(t, s.URL, ca, q, c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sync.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	wait := func(condition func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !condition(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out; status %+v", sync.Status())
			}
		}
	}
	wait(func() bool { return sync.Status().Failures >= 3 })
	if q.left() != 10 || sync.Status().Failure != FailureServer {
		t.Fatalf("left %d, %+v", q.left(), sync.Status())
	}
	mu.Lock()
	down = false
	mu.Unlock()
	wait(func() bool { return q.left() == 0 && sync.Status().Connected })

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 10 || got[0] != "evt_0" || got[9] != "evt_9" {
		t.Errorf("received %v", got)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Equal(c.list, []Failure{FailureServer, FailureNone}) {
		t.Errorf("changes %v: one per outage and one per recovery", c.list)
	}
}

func drain(t *testing.T, s *Syncer, q *memory) Failure {
	t.Helper()
	for range 50 {
		if _, _, failure := s.cycle(context.Background()); failure != FailureNone {
			return failure
		}
		if q.left() == 0 {
			return FailureNone
		}
	}
	return FailureNone
}

func TestOnlyTheBadEventIsRejected(t *testing.T) {
	s, ca := server(t, func(ids []string) (int, string) {
		if slices.Contains(ids, "evt_4") {
			return http.StatusBadRequest, ok
		}
		return http.StatusOK, ok
	})
	q := queueOf(8)
	if f := drain(t, build(t, s.URL, ca, q, &changes{}), q); f != FailureNone {
		t.Fatal(f)
	}
	if !slices.Equal(q.rejected, []int64{4}) || len(q.sent) != 7 {
		t.Errorf("rejected %v, sent %v", q.rejected, q.sent)
	}
}

func TestServerMayRejectWithinABatch(t *testing.T) {
	s, ca := server(t, func([]string) (int, string) {
		return http.StatusOK, `{"protocol_version":"1.0","rejected":[{"event_id":"evt_1"}]}`
	})
	q := queueOf(3)
	drain(t, build(t, s.URL, ca, q, &changes{}), q)
	if !slices.Equal(q.rejected, []int64{1}) || !slices.Equal(q.sent, []int64{0, 2}) {
		t.Errorf("rejected %v, sent %v", q.rejected, q.sent)
	}
}

// Whatever a wrong or hostile endpoint answers, nothing leaves the queue.
func TestUnprovenAnswersLoseNothing(t *testing.T) {
	cases := map[string]struct {
		code   int
		answer string
		want   Failure
	}{
		"web page":       {200, "<html>welcome</html>", FailureProtocol},
		"other json":     {200, `{"ok":true}`, FailureProtocol},
		"bare 400":       {400, "bad request", FailureProtocol},
		"not found":      {404, ok, FailureProtocol},
		"redirect":       {302, ok, FailureProtocol},
		"forbidden":      {403, ok, FailureAuth},
		"server error":   {500, ok, FailureServer},
		"huge":           {200, `{"protocol_version":"1.0","x":"` + strings.Repeat("a", maxResponseBytes) + `"}`, FailureProtocol},
		"future version": {200, `{"protocol_version":"9.0"}`, FailureProtocol},
	}
	for name, test := range cases {
		s, ca := server(t, func([]string) (int, string) { return test.code, test.answer })
		q := queueOf(1)
		if f := drain(t, build(t, s.URL, ca, q, &changes{}), q); f != test.want || q.left() != 1 {
			t.Errorf("%s: %q, %d left", name, f, q.left())
		}
	}
}

func TestUntrustedCertificateIsRefused(t *testing.T) {
	s, _ := server(t, func([]string) (int, string) { return http.StatusOK, ok })
	q := queueOf(1)
	if f := drain(t, build(t, s.URL, "", q, &changes{}), q); f != FailureNetwork || q.left() != 1 {
		t.Errorf("%q, %d left", f, q.left())
	}
}

func TestToken(t *testing.T) {
	name := filepath.Join(t.TempDir(), "token")
	for content, want := range map[string]bool{
		"abc123\n": true, "": false, "two words": false, "a\nb": false, strings.Repeat("a", 5000): false,
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := readToken(name)
		if (err == nil) != want {
			t.Errorf("%q: %v", content, err)
		}
		if err != nil && len(content) > 3 && strings.Contains(err.Error(), content) {
			t.Error("error quotes the token file")
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.WriteFile(name, []byte("abc"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(name, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := readToken(name); err == nil {
			t.Error("a token readable by others was accepted")
		}
	}
}

func TestBackoffGrowsAndIsBounded(t *testing.T) {
	s := &Syncer{options: Options{RetryBaseDelay: time.Second, RetryMaxDelay: time.Minute}}
	for failures, limit := range map[int]time.Duration{1: time.Second, 4: 8 * time.Second, 40: time.Minute} {
		s.status.Failures = failures
		for range 100 {
			if d := s.backoff(FailureNetwork, 0); d < limit/2 || d > limit {
				t.Fatalf("after %d failures: %v", failures, d)
			}
		}
	}
	if d := s.backoff(FailureServer, time.Hour); d != time.Minute {
		t.Errorf("Retry-After is capped: %v", d)
	}
}
