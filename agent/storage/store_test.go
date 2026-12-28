package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/events"
)

var ctx = context.Background()

func options() Options {
	return Options{MaxEvents: 1000, MaxBytes: 1 << 20, Retention: time.Hour, SentRetention: time.Minute}
}

func openStore(t *testing.T, dir string, o Options) *Store {
	t.Helper()
	s, err := Open(dir, o)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() }) // some tests close it first
	return s
}

func record(id string, severity contracts.Severity) events.Record {
	return events.Record{Event: contracts.Event{ProjectID: "p1", EventID: id, Severity: severity}}
}

func add(t *testing.T, s *Store, records ...events.Record) []Outcome {
	t.Helper()
	outcomes, err := s.Add(ctx, records)
	if err != nil {
		t.Fatal(err)
	}
	return outcomes
}

func pending(t *testing.T, s *Store) []string {
	t.Helper()
	items, err := s.Pending(ctx, 1000, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(items))
	for i, item := range items {
		var r events.Record
		if err := json.Unmarshal(item.Body, &r); err != nil || r.Event.EventID != item.EventID {
			t.Fatalf("stored body %s: %v", item.Body, err)
		}
		ids[i] = item.EventID
	}
	return ids
}

func stats(t *testing.T, s *Store) Stats {
	t.Helper()
	st, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestQueueSurvivesReopening(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir, options())
	got := add(t, s, record("a", "low"), record("b", "high"), record("a", "low"))
	if fmt.Sprint(got) != fmt.Sprint([]Outcome{Stored, Stored, Duplicate}) {
		t.Errorf("outcomes %v", got)
	}
	items, err := s.Pending(ctx, 1, 1<<20)
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	if err := s.Settle(ctx, []int64{items[0].Seq}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = openStore(t, dir, options())
	if ids := pending(t, s); fmt.Sprint(ids) != "[b]" {
		t.Errorf("pending %v", ids)
	}
	// A delivered event is still known while it is retained.
	if got := add(t, s, record("a", "low")); got[0] != Duplicate {
		t.Errorf("resubmitted: %v", got)
	}
	if st := stats(t, s); st.Pending != 1 || st.Sent != 1 || st.Bytes == 0 {
		t.Errorf("stats %+v", st)
	}
	if runtime.GOOS != "windows" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if info, err := e.Info(); err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v %v", e.Name(), info.Mode(), err)
			}
		}
	}
}

func TestSecondAgentIsRefused(t *testing.T) {
	dir := t.TempDir()
	openStore(t, dir, options())
	if _, err := Open(dir, options()); !errors.Is(err, ErrLocked) {
		t.Errorf("second Open = %v", err)
	}
}

func TestFullQueueKeepsTheMostSevere(t *testing.T) {
	o := options()
	o.MaxEvents = 3
	s := openStore(t, t.TempDir(), o)
	add(t, s, record("high1", "high"), record("info1", "info"), record("low1", "low"))

	if got := add(t, s, record("info2", "info")); got[0] != Full {
		t.Errorf("info into a full queue: %v", got)
	}
	add(t, s, record("crit1", "critical"), record("crit2", "critical"))
	if ids := pending(t, s); fmt.Sprint(ids) != "[high1 crit1 crit2]" {
		t.Errorf("pending %v", ids)
	}
	if st := stats(t, s); st.DroppedFull != 1 || st.DroppedEvicted != 2 {
		t.Errorf("stats %+v", st)
	}

	// Delivered events make room before anything undelivered.
	items, err := s.Pending(ctx, 1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Settle(ctx, []int64{items[0].Seq}, nil); err != nil {
		t.Fatal(err)
	}
	add(t, s, record("info3", "info"))
	if st := stats(t, s); st.Pending != 3 || st.Sent != 0 || st.DroppedEvicted != 2 {
		t.Errorf("stats %+v", st)
	}
}

func TestByteQuota(t *testing.T) {
	o := options()
	o.MaxBytes = 2000
	s := openStore(t, t.TempDir(), o)
	var full int
	for i := range 50 {
		if add(t, s, record(fmt.Sprint("event", i), "low"))[0] == Full {
			full++
		}
	}
	st := stats(t, s)
	if st.Bytes > o.MaxBytes || full == 0 || st.DroppedFull != int64(full) {
		t.Errorf("%d full, stats %+v", full, st)
	}
}

func TestRetention(t *testing.T) {
	now := time.Now()
	o := options()
	o.Now = func() time.Time { return now }
	s := openStore(t, t.TempDir(), o)
	add(t, s, record("sent", "low"), record("kept", "low"), record("refused", "low"))
	items, err := s.Pending(ctx, 3, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Settle(ctx, []int64{items[0].Seq}, []int64{items[2].Seq}); err != nil {
		t.Fatal(err)
	}
	purge := func(after time.Duration) Stats {
		t.Helper()
		now = now.Add(after)
		if err := s.Purge(ctx); err != nil {
			t.Fatal(err)
		}
		return stats(t, s)
	}
	if st := purge(30 * time.Second); st.Sent != 1 || st.Pending != 1 || st.Rejected != 1 {
		t.Errorf("early: %+v", st)
	}
	if st := purge(time.Minute); st.Sent != 0 || st.Pending != 1 {
		t.Errorf("after sent retention: %+v", st)
	}
	if st := purge(time.Hour); st.Pending != 0 || st.Rejected != 0 || st.DroppedExpired != 1 || st.Bytes != 0 {
		t.Errorf("after retention: %+v", st)
	}
}

func TestDamagedDatabaseIsSetAside(t *testing.T) {
	dir := t.TempDir()
	junk := []byte("this is not a database, but it is long enough to be read as one: " + fmt.Sprintf("%0200d", 0))
	if err := os.WriteFile(filepath.Join(dir, FileName), junk, 0o600); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, dir, options())
	if !s.Recovered {
		t.Error("recovery not reported")
	}
	add(t, s, record("a", "low"))
	kept, err := os.ReadFile(filepath.Join(dir, FileName+".damaged"))
	if err != nil || string(kept) != string(junk) {
		t.Errorf("evidence: %v", err)
	}
}

func BenchmarkAdd(b *testing.B) {
	s, err := Open(b.TempDir(), Options{MaxEvents: 1_000_000, MaxBytes: 1 << 30, Retention: time.Hour})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	for i := 0; b.Loop(); i++ {
		if _, err := s.Add(ctx, []events.Record{record(fmt.Sprint("event", i), "low")}); err != nil {
			b.Fatal(err)
		}
	}
}
