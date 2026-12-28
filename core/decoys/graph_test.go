package decoys

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestLinksAreScopedAndBounded(t *testing.T) {
	r := newRegistry(t, 100)
	var ids []string
	for i := range MaxLinks + 2 {
		created, err := r.Register(reg("p1", fmt.Sprintf("f%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, created.ID)
	}
	other, err := r.Register(reg("p2", "f"))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := r.Link("p1", ids[0], ids[1]); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.Related("p1", ids[0]); !slices.Equal(got, []string{ids[1]}) {
		t.Errorf("Related = %v", got)
	}
	if err := r.Link("p1", ids[0], other.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("link to another project = %v", err)
	}
	if err := r.Link("p1", ids[0], ids[0]); !errors.Is(err, ErrInvalidResource) {
		t.Errorf("self link = %v", err)
	}
	for _, id := range ids[2 : MaxLinks+1] {
		if err := r.Link("p1", ids[0], id); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Link("p1", ids[0], ids[MaxLinks+1]); !errors.Is(err, ErrLinkLimit) {
		t.Errorf("over limit = %v", err)
	}
	if got := r.Related("p2", ids[0]); got != nil {
		t.Errorf("links leaked across projects: %v", got)
	}
}

func TestHistoryIsBounded(t *testing.T) {
	r := newRegistry(t, 10)
	created, err := r.Register(reg("p1", "f"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range MaxHistory + 10 {
		access := Access{Action: "read", At: start.Add(time.Duration(i) * time.Second), ActorRef: "actor_1"}
		if err := r.RecordAccess("p1", created.ID, access); err != nil {
			t.Fatal(err)
		}
	}
	history := r.History("p1", created.ID)
	if len(history) != MaxHistory || !history[0].At.Equal(start.Add(10*time.Second)) {
		t.Errorf("%d entries, oldest %v", len(history), history[0].At)
	}
	if err := r.RecordAccess("p2", created.ID, Access{Action: "read"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("record across projects = %v", err)
	}
	if err := r.RecordAccess("p1", created.ID, Access{Action: "bad action"}); err == nil {
		t.Error("invalid action accepted")
	}
}

func TestRestoreAndRemove(t *testing.T) {
	r := newRegistry(t, 10)
	retired := Resource{ID: "res_old", ProjectID: "p1", Kind: KindCloud, Name: "a", Status: StatusRetired}
	if err := r.Restore(retired); err != nil {
		t.Fatal(err)
	}
	current, err := r.Register(reg("p1", "a"))
	if err != nil {
		t.Fatalf("name of a restored retired resource is taken: %v", err)
	}
	if err := r.Restore(current); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("Restore twice = %v", err)
	}
	if err := r.Restore(Resource{ID: "x", ProjectID: "p1", Kind: KindCloud, Name: "b", Status: "gone"}); !errors.Is(err, ErrInvalidResource) {
		t.Errorf("unknown status = %v", err)
	}
	r.Remove("p1", "res_old") // must not free the name the current resource holds
	if _, err := r.Register(reg("p1", "a")); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("name freed by removing an old resource: %v", err)
	}
	r.Remove("p1", current.ID)
	r.Remove("p1", "absent")
	if _, err := r.Register(reg("p1", "a")); err != nil {
		t.Errorf("name still taken after Remove: %v", err)
	}
}
