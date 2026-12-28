package filesystem

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"dsf.local/dsf/core/datadir"
	"dsf.local/dsf/core/interaction"
)

func setup(t *testing.T) (*datadir.Dir, string, []interaction.Target) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "data")
	dir, err := datadir.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	targets := []interaction.Target{
		{ResourceID: "res_env", Path: "decoys/set/fake.env"},
		{ResourceID: "res_ssh", Path: "decoys/set/ssh/config.copy"},
	}
	for _, target := range targets {
		if err := dir.Create(target.Path, []byte("decoy")); err != nil {
			t.Fatal(err)
		}
	}
	return dir, name, targets
}

type collected struct {
	mu   sync.Mutex
	seen []interaction.Observation
}

func (c *collected) add(o interaction.Observation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, o)
}

// wait fails unless the observation arrives.
func (c *collected) wait(t *testing.T, id string, action interaction.Action) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		c.mu.Lock()
		found := slices.ContainsFunc(c.seen, func(o interaction.Observation) bool {
			return o.ResourceID == id && o.Action == action
		})
		c.mu.Unlock()
		if found {
			return
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t.Fatalf("no %s %s in %+v", id, action, c.seen)
}

// run starts w and returns a function that stops it and waits.
func run(t *testing.T, w interaction.Watcher, c *collected) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, c.add) }()
	return func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("watcher did not stop")
		}
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestPollerSeesChangeAndDeletion(t *testing.T) {
	dir, name, targets := setup(t)
	p := NewPoller(dir, 10*time.Millisecond)
	if err := p.Add(targets); err != nil {
		t.Fatal(err)
	}
	c := &collected{}
	defer run(t, p, c)()

	if err := os.WriteFile(filepath.Join(name, "decoys/set/fake.env"), []byte("tampered with"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.wait(t, "res_env", interaction.ActionModified)
	if err := os.Remove(filepath.Join(name, "decoys/set/ssh/config.copy")); err != nil {
		t.Fatal(err)
	}
	c.wait(t, "res_ssh", interaction.ActionDeleted)

	time.Sleep(50 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.seen) != 2 {
		t.Errorf("a change was reported twice: %+v", c.seen)
	}
}

func TestLimiterSummarisesBursts(t *testing.T) {
	now := time.Now()
	var got []interaction.Observation
	l := NewLimiter(time.Minute, func(o interaction.Observation) { got = append(got, o) })
	l.now = func() time.Time { return now }
	read := interaction.Observation{ResourceID: "r", Action: interaction.ActionOpened}

	for range 100 {
		l.Observe(read)
	}
	other := read
	other.Action = interaction.ActionDeleted
	l.Observe(other)
	if len(got) != 2 {
		t.Fatalf("%d passed immediately", len(got))
	}
	l.Flush(false)
	if len(got) != 2 {
		t.Fatal("window flushed early")
	}
	now = now.Add(time.Minute)
	l.Flush(false)
	if len(got) != 3 || got[2].Repeated != 99 || got[2].Action != interaction.ActionOpened {
		t.Fatalf("summary: %+v", got)
	}

	// A new burst starts over, and shutting down loses no count.
	l.Observe(read)
	l.Observe(read)
	l.Flush(true)
	if len(got) != 5 || got[4].Repeated != 1 {
		t.Errorf("final: %+v", got[3:])
	}
}
