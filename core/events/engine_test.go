package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/security"
)

type recordingSink struct {
	mu      sync.Mutex
	batches [][]Record
	fail    int           // number of writes that fail before succeeding
	block   chan struct{} // when set, Write waits for it or for ctx
	panics  bool
}

func (s *recordingSink) Write(ctx context.Context, batch []Record) error {
	if s.block != nil {
		select {
		case <-s.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.panics {
		panic("boom")
	}
	if s.fail > 0 {
		s.fail--
		return errors.New("destination unavailable")
	}
	s.batches = append(s.batches, slices.Clone(batch))
	return nil
}

func (s *recordingSink) records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Concat(s.batches...)
}

type staticLookup map[string]string

func (l staticLookup) Lookup(_, id string) (string, bool) {
	kind, ok := l[id]
	return kind, ok
}

func testOptions() Options {
	limits := DefaultLimits()
	limits.FlushInterval = 10 * time.Millisecond
	limits.RetryBaseDelay = time.Millisecond
	limits.RetryMaxDelay = 2 * time.Millisecond
	return Options{ProjectID: "project_123", AgentID: "agent_456", Environment: "test", Limits: limits}
}

func newEngine(t *testing.T, options Options, sink Sink) *Engine {
	t.Helper()
	e, err := NewEngine(options, sink)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = e.Close(ctx) // tests that care about the result call Close themselves
	})
	return e
}

func closeEngine(t *testing.T, e *Engine) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return e.Close(ctx)
}

func draft() Draft {
	return Draft{
		EventType:  contracts.DecoyFileRead,
		Severity:   contracts.SeverityHigh,
		ResourceID: "res_1",
		Source:     contracts.Source{Integration: "test"},
	}
}

func TestEmitFillsAndDelivers(t *testing.T) {
	sink := &recordingSink{}
	options := testOptions()
	options.Resources = staticLookup{"res_1": "credential"}
	e := newEngine(t, options, sink)

	id, err := e.Emit(draft())
	if err != nil {
		t.Fatal(err)
	}
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
	records := sink.records()
	if len(records) != 1 {
		t.Fatalf("delivered %d records", len(records))
	}
	got := records[0]
	if got.Event.EventID != id || got.Event.ProjectID != "project_123" || got.Event.AgentID != "agent_456" ||
		got.Event.SchemaVersion != contracts.SchemaVersion || got.Event.Source.Environment != "test" {
		t.Errorf("unexpected event %+v", got.Event)
	}
	if got.Event.Timestamp.IsZero() || got.Event.Timestamp.Location() != time.UTC || got.ReceivedAt.IsZero() {
		t.Errorf("timestamps not set: %v %v", got.Event.Timestamp, got.ReceivedAt)
	}
	if !got.ResourceRegistered || got.ResourceKind != "credential" {
		t.Errorf("not enriched: %+v", got)
	}
	if stats := e.Stats(); stats.Accepted != 1 || stats.Delivered != 1 {
		t.Errorf("stats %+v", stats)
	}
}

type secretText string

func TestSecretsNeverReachTheSink(t *testing.T) {
	awsKey := "AKIA" + strings.Repeat("A", 16)
	sink := &recordingSink{}
	e := newEngine(t, testOptions(), sink)

	d := draft()
	d.Source.Process = "worker --key " + awsKey
	d.Metadata = map[string]any{
		"password": "plain-word",
		"note":     awsKey,
		"named":    secretText(awsKey),
		"api_key":  987654321987654,
		"safe":     "read",
	}
	if _, err := e.Emit(d); err != nil {
		t.Fatal(err)
	}
	if d.Metadata["note"] != awsKey {
		t.Error("caller's metadata was modified")
	}
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
	event := sink.records()[0].Event
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(awsKey)) || bytes.Contains(encoded, []byte("plain-word")) || bytes.Contains(encoded, []byte("987654321987654")) {
		t.Fatal("a secret reached the sink")
	}
	if event.Metadata["safe"] != "read" || event.Metadata["password"] != security.Redacted {
		t.Errorf("metadata %v", event.Metadata)
	}
}

func TestSecretInIdentifierIsRejected(t *testing.T) {
	e := newEngine(t, testOptions(), &recordingSink{})
	d := draft()
	d.ResourceID = "AKIA" + strings.Repeat("A", 16)
	if _, err := e.Emit(d); !errors.Is(err, ErrSecretInIdentifier) {
		t.Fatalf("Emit() = %v", err)
	}
	if e.Stats().Rejected != 1 {
		t.Errorf("stats %+v", e.Stats())
	}
}

func TestInvalidDraftIsRejected(t *testing.T) {
	e := newEngine(t, testOptions(), &recordingSink{})
	d := draft()
	d.Severity = "urgent"
	if _, err := e.Emit(d); !errors.Is(err, contracts.ErrInvalidEvent) {
		t.Fatalf("Emit() = %v", err)
	}
}

func wireEvent(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	event := map[string]any{
		"event_id": "evt_wire_0001", "schema_version": "1.0", "project_id": "project_123",
		"agent_id": "agent_456", "event_type": "credential.usage_attempted", "severity": "critical",
		"resource_id": "res_1", "timestamp": "2026-12-28T10:00:00Z",
		"source": map[string]any{"integration": "python-sdk"},
	}
	if mutate != nil {
		mutate(event)
	}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIngest(t *testing.T) {
	sink := &recordingSink{}
	e := newEngine(t, testOptions(), sink)

	if _, err := e.Ingest(wireEvent(t, nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ingest(wireEvent(t, nil)); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("replay = %v, want ErrDuplicate", err)
	}
	for field, value := range map[string]string{"project_id": "other_project", "agent_id": "other_agent"} {
		raw := wireEvent(t, func(m map[string]any) { m[field] = value; m["event_id"] = "evt_wire_0002" })
		if _, err := e.Ingest(raw); !errors.Is(err, ErrIdentityMismatch) {
			t.Errorf("foreign %s = %v, want ErrIdentityMismatch", field, err)
		}
	}
	// Ingest never fills in missing fields.
	if _, err := e.Ingest(wireEvent(t, func(m map[string]any) { delete(m, "event_id") })); !errors.Is(err, contracts.ErrInvalidEvent) {
		t.Errorf("missing id = %v", err)
	}
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
	if got := len(sink.records()); got != 1 {
		t.Fatalf("delivered %d records, want 1", got)
	}
	if stats := e.Stats(); stats.Duplicate != 1 || stats.Rejected != 3 {
		t.Errorf("stats %+v", stats)
	}
}

func TestBatching(t *testing.T) {
	sink := &recordingSink{}
	options := testOptions()
	options.Limits.BatchSize = 4
	options.Limits.FlushInterval = time.Minute
	e := newEngine(t, options, sink)
	for range 10 {
		if _, err := e.Emit(draft()); err != nil {
			t.Fatal(err)
		}
	}
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var sizes []int
	for _, b := range sink.batches {
		sizes = append(sizes, len(b))
	}
	if !slices.Equal(sizes, []int{4, 4, 2}) {
		t.Errorf("batch sizes %v", sizes)
	}
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPartialBatchIsFlushedByTimer(t *testing.T) {
	sink := &recordingSink{}
	e := newEngine(t, testOptions(), sink)
	if _, err := e.Emit(draft()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(sink.records()) == 1 })
}

func TestRetryThenSucceed(t *testing.T) {
	sink := &recordingSink{fail: 2}
	e := newEngine(t, testOptions(), sink)
	if _, err := e.Emit(draft()); err != nil {
		t.Fatal(err)
	}
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
	if stats := e.Stats(); stats.Retries != 2 || stats.Delivered != 1 || stats.Failed != 0 {
		t.Errorf("stats %+v", stats)
	}
}

func TestExhaustedRetriesAllowResubmission(t *testing.T) {
	for name, sink := range map[string]*recordingSink{"error": {fail: 1000}, "panic": {panics: true}} {
		t.Run(name, func(t *testing.T) {
			options := testOptions()
			options.Limits.MaxAttempts = 3
			e := newEngine(t, options, sink)
			d := draft()
			d.EventID = "evt_retry_0001"
			if _, err := e.Emit(d); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return e.Stats().Failed == 1 })
			if _, err := e.Emit(d); err != nil {
				t.Fatalf("resubmission = %v", err)
			}
		})
	}
}

func TestFullQueueDropsWithoutBlocking(t *testing.T) {
	sink := &recordingSink{block: make(chan struct{})}
	options := testOptions()
	options.Limits.QueueSize = 2
	options.Limits.BatchSize = 1
	options.Limits.SinkTimeout = time.Minute
	e := newEngine(t, options, sink)

	var full int
	for range 10 {
		if _, err := e.Emit(draft()); errors.Is(err, ErrQueueFull) {
			full++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	// Two queued plus at most one held by the worker.
	if full < 7 || e.Stats().QueueFull != uint64(full) {
		t.Errorf("dropped %d, stats %+v", full, e.Stats())
	}
	close(sink.block)
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
}

func TestCloseGivesUpWhenContextEnds(t *testing.T) {
	sink := &recordingSink{block: make(chan struct{})}
	options := testOptions()
	options.Limits.SinkTimeout = time.Minute
	e := newEngine(t, options, sink)
	if _, err := e.Emit(draft()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := e.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close() = %v", err)
	}
	waitFor(t, func() bool { return e.Stats().Failed == 1 })
	if _, err := e.Emit(draft()); !errors.Is(err, ErrClosed) {
		t.Errorf("Emit after Close = %v", err)
	}
}

func TestConcurrentEmitAndClose(t *testing.T) {
	sink := &recordingSink{}
	options := testOptions()
	options.Limits.QueueSize = 4096
	options.Limits.DedupWindow = 4096
	e := newEngine(t, options, sink)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				if _, err := e.Emit(draft()); err != nil && !errors.Is(err, ErrClosed) {
					t.Error(err)
				}
			}
		})
	}
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	stats := e.Stats()
	if stats.Accepted != stats.Delivered || int(stats.Delivered) != len(sink.records()) {
		t.Errorf("lost events: %+v, sink has %d", stats, len(sink.records()))
	}
}

func TestDedupWindowIsBounded(t *testing.T) {
	w := newWindow(2)
	w.add("a")
	w.add("b")
	w.add("c")
	if w.has("a") || !w.has("b") || !w.has("c") || len(w.index) != 2 {
		t.Fatalf("window %v", w.index)
	}
	// A forgotten key that is added again must survive eviction of its old slot.
	w = newWindow(3)
	w.add("a") // slot 0
	w.add("b") // slot 1
	w.forget("a")
	w.add("a") // slot 2
	w.add("c") // reuses slot 0, which still names "a"
	if !w.has("a") || !w.has("b") || !w.has("c") {
		t.Fatalf("window %v", w.index)
	}
}

func TestOptionsValidation(t *testing.T) {
	for name, mutate := range map[string]func(*Options){
		"project":  func(o *Options) { o.ProjectID = "" },
		"agent":    func(o *Options) { o.AgentID = "a b" },
		"queue":    func(o *Options) { o.Limits.QueueSize = 0 },
		"dedup":    func(o *Options) { o.Limits.DedupWindow = 1 },
		"attempts": func(o *Options) { o.Limits.MaxAttempts = 0 },
		"backoff":  func(o *Options) { o.Limits.RetryMaxDelay = 0 },
	} {
		options := testOptions()
		mutate(&options)
		if _, err := NewEngine(options, &recordingSink{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewEngine(testOptions(), nil); err == nil {
		t.Error("nil sink accepted")
	}
}

func TestWriterSink(t *testing.T) {
	var out bytes.Buffer
	sink := NewWriterSink(&out)
	e := newEngine(t, testOptions(), sink)
	for range 3 {
		if _, err := e.Emit(draft()); err != nil {
			t.Fatal(err)
		}
	}
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, line := range lines {
		var record Record
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sink.Write(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled write = %v", err)
	}
}

func BenchmarkEmit(b *testing.B) {
	options := testOptions()
	options.Limits.QueueSize = 100_000
	options.Limits.DedupWindow = 100_000
	e, err := NewEngine(options, NewWriterSink(&bytes.Buffer{}))
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := e.Emit(draft()); err != nil && !errors.Is(err, ErrQueueFull) {
			b.Fatal(err)
		}
	}
}

type panickingValue string

func (panickingValue) MarshalJSON() ([]byte, error) { panic("boom") }

// Binary and structured values would be encoded into a form that redaction
// cannot read, so only scalars are accepted.
func TestEmitAcceptsOnlyScalarMetadata(t *testing.T) {
	sink := &recordingSink{}
	e := newEngine(t, testOptions(), sink)
	for name, value := range map[string]any{
		"bytes":    []byte("AKIA" + strings.Repeat("A", 16)),
		"slice":    []string{"a"},
		"map":      map[string]string{"a": "b"},
		"struct":   struct{ A string }{"a"},
		"pointer":  new(string),
		"function": func() {},
	} {
		d := draft()
		d.Metadata = map[string]any{"value": value}
		if _, err := e.Emit(d); !errors.Is(err, contracts.ErrInvalidEvent) {
			t.Errorf("%s: Emit() = %v, want ErrInvalidEvent", name, err)
		}
	}

	// A custom marshaller is never run: the underlying string is recorded.
	d := draft()
	d.Metadata = map[string]any{"value": panickingValue("plain"), "number": json.Number("7"), "none": nil}
	if _, err := e.Emit(d); err != nil {
		t.Fatal(err)
	}
	if err := closeEngine(t, e); err != nil {
		t.Fatal(err)
	}
	got := sink.records()[0].Event.Metadata
	if got["value"] != "plain" || got["number"] != json.Number("7") || got["none"] != nil {
		t.Errorf("metadata %v", got)
	}
}
