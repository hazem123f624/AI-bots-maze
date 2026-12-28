package decoys

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func newRegistry(t *testing.T, capacity int) *Registry {
	t.Helper()
	r, err := NewRegistry(capacity)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func reg(project, name string) Registration {
	return Registration{ProjectID: project, Kind: KindEnvironment, Name: name}
}

func TestRegisterAndLifecycle(t *testing.T) {
	r := newRegistry(t, 10)
	created, err := r.Register(reg("p1", "env/fake.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.ID, "res_") || created.Status != StatusActive || created.CreatedAt.Location() != time.UTC {
		t.Fatalf("unexpected resource %+v", created)
	}
	if _, err := r.Register(reg("p1", "env/fake.env")); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("duplicate name = %v", err)
	}
	duplicate := reg("p1", "other.env")
	duplicate.ID = created.ID
	if _, err := r.Register(duplicate); !errors.Is(err, ErrAlreadyExists) {
		t.Errorf("duplicate id = %v", err)
	}
	if kind, ok := r.Lookup("p1", created.ID); !ok || kind != string(KindEnvironment) {
		t.Errorf("Lookup = %q %v", kind, ok)
	}

	for range 2 {
		if err := r.Retire("p1", created.ID); err != nil {
			t.Fatal(err)
		}
	}
	got, err := r.Get("p1", created.ID)
	if err != nil || got.Status != StatusRetired {
		t.Fatalf("Get = %+v, %v", got, err)
	}
	if _, ok := r.Lookup("p1", created.ID); !ok {
		t.Error("retired resource no longer resolves")
	}
	if _, err := r.Register(reg("p1", "env/fake.env")); err != nil {
		t.Errorf("name of retired resource not reusable: %v", err)
	}
}

func TestProjectsAreIsolated(t *testing.T) {
	r := newRegistry(t, 10)
	a, err := r.Register(Registration{ID: "shared", ProjectID: "p1", Kind: KindCloud, Name: "a.json"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get("p2", a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get across projects = %v", err)
	}
	if err := r.Retire("p2", a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Retire across projects = %v", err)
	}
	if got := r.List("p2"); len(got) != 0 {
		t.Errorf("List leaked %v", got)
	}
	if _, err := r.Register(Registration{ID: "shared", ProjectID: "p2", Kind: KindCloud, Name: "a.json"}); err != nil {
		t.Errorf("same id and name in another project = %v", err)
	}
}

func TestRegisterRejectsBadInput(t *testing.T) {
	r := newRegistry(t, 10)
	for name, registration := range map[string]Registration{
		"project":   {ProjectID: "", Kind: KindCloud, Name: "a"},
		"id":        {ID: "../x", ProjectID: "p", Kind: KindCloud, Name: "a"},
		"kind":      {ProjectID: "p", Kind: "virus", Name: "a"},
		"traversal": {ProjectID: "p", Kind: KindCloud, Name: "../../etc/passwd"},
		"absolute":  {ProjectID: "p", Kind: KindCloud, Name: "/etc/passwd"},
		"secret":    {ProjectID: "p", Kind: KindCloud, Name: "AKIA" + strings.Repeat("A", 16)},
	} {
		if _, err := r.Register(registration); !errors.Is(err, ErrInvalidResource) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewRegistry(0); err == nil {
		t.Error("zero capacity accepted")
	}
}

func TestCapacityAndOrder(t *testing.T) {
	r := newRegistry(t, 3)
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r.now = func() time.Time { clock = clock.Add(time.Second); return clock }
	for _, name := range []string{"c", "a", "b"} {
		if _, err := r.Register(reg("p", name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Register(reg("p", "d")); !errors.Is(err, ErrRegistryFull) {
		t.Errorf("over capacity = %v", err)
	}
	var names []string
	for _, resource := range r.List("p") {
		names = append(names, resource.Name)
	}
	if got := strings.Join(names, ","); got != "c,a,b" {
		t.Errorf("order %s", got)
	}
}

func TestConcurrentAccess(t *testing.T) {
	r := newRegistry(t, 1000)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 50 {
				created, err := r.Register(reg("p", fmt.Sprintf("%d/%d", i, j)))
				if err != nil {
					t.Error(err)
					return
				}
				r.List("p")
				if err := r.Retire("p", created.ID); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if got := len(r.List("p")); got != 400 {
		t.Errorf("%d resources", got)
	}
}
