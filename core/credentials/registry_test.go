package credentials

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"dsf.local/dsf/core/security"
)

func newRegistry(t *testing.T, capacity int) *Registry {
	t.Helper()
	r, err := NewRegistry(capacity)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestIssuedValuesAreSyntheticAndNotRetained(t *testing.T) {
	r := newRegistry(t, 100)
	seen := map[string]bool{}
	for typ := range tags {
		canary, value, err := r.Issue("p1", "res_1", typ)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(value, ValuePrefix) || seen[value] {
			t.Errorf("%s: value %q is not unique and self-identifying", typ, value)
		}
		seen[value] = true
		// Redaction must recognise every canary, so none reaches an event or log.
		if !security.ContainsSecret(value) || !security.ContainsSecret("key: "+value) {
			t.Errorf("%s: redaction misses the value", typ)
		}
		encoded, err := json.Marshal(canary)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), value) {
			t.Errorf("%s: record holds the value", typ)
		}
	}
}

func TestMatchRotateRevoke(t *testing.T) {
	r := newRegistry(t, 10)
	canary, first, err := r.Issue("p1", "", TypeAPIToken)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, ok := r.Match("p1", first); !ok {
			t.Fatal("issued value not recognised")
		}
	}
	got, err := r.Get("p1", canary.ID)
	if err != nil || got.Uses != 2 || got.LastUsedAt.IsZero() || !got.AlertOnUse {
		t.Errorf("usage not tracked: %+v %v", got, err)
	}
	for _, other := range []string{"", "password", first + "0", first[:len(first)-1], strings.ToUpper(first),
		ValuePrefix + strings.Repeat("a", 500)} {
		if _, ok := r.Match("p1", other); ok {
			t.Errorf("Match(%q) succeeded", other)
		}
	}
	if _, ok := r.Match("p2", first); ok {
		t.Error("matched across projects")
	}

	second, err := r.Rotate("p1", canary.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := r.Match("p1", first); !ok || !m.Superseded {
		t.Errorf("rotated value: %+v %v", m, ok)
	}
	if m, ok := r.Match("p1", second); !ok || m.Superseded {
		t.Errorf("new value: %+v %v", m, ok)
	}

	if err := r.Revoke("p1", canary.ID); err != nil {
		t.Fatal(err)
	}
	if m, ok := r.Match("p1", second); !ok || m.Canary.Status != StatusRevoked {
		t.Errorf("revoked canary must still be recognised: %+v %v", m, ok)
	}
	if _, err := r.Rotate("p1", canary.ID); !errors.Is(err, ErrRevoked) {
		t.Errorf("rotate revoked = %v", err)
	}
}

func TestRotationHistoryIsBounded(t *testing.T) {
	r := newRegistry(t, 10)
	canary, first, err := r.Issue("p1", "", TypeSSHKey)
	if err != nil {
		t.Fatal(err)
	}
	for range maxFingerprints {
		if _, err := r.Rotate("p1", canary.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := r.Match("p1", first); ok {
		t.Error("oldest value still watched")
	}
	got, err := r.Get("p1", canary.ID)
	if err != nil || len(got.Fingerprints) != maxFingerprints || len(r.byPrint) != maxFingerprints {
		t.Errorf("%d fingerprints, %d indexed, %v", len(got.Fingerprints), len(r.byPrint), err)
	}
}

func TestScopeCapacityAndRemove(t *testing.T) {
	r := newRegistry(t, 2)
	a, value, err := r.Issue("p1", "", TypeAdminAccess)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get("p2", a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get across projects = %v", err)
	}
	if err := r.Revoke("p2", a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Revoke across projects = %v", err)
	}
	if _, err := r.Rotate("p2", a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Rotate across projects = %v", err)
	}
	if got := r.List("p2"); len(got) != 0 {
		t.Errorf("List leaked %v", got)
	}
	if err := r.Restore(a); !errors.Is(err, ErrAlreadyKnown) {
		t.Errorf("Restore twice = %v", err)
	}
	if _, _, err := r.Issue("p1", "", TypeAPIToken); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Issue("p1", "", TypeAPIToken); !errors.Is(err, ErrFull) {
		t.Errorf("over capacity = %v", err)
	}
	r.Remove("p1", a.ID)
	if _, ok := r.Match("p1", value); ok || len(r.List("p1")) != 1 {
		t.Error("removed canary still present")
	}
}

func TestRestoreRejectsBadRecords(t *testing.T) {
	r := newRegistry(t, 10)
	good, _, err := newRegistry(t, 1).Issue("p1", "res_1", TypeCloudAccessKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Canary){
		"id":              func(c *Canary) { c.ID = "../x" },
		"project":         func(c *Canary) { c.ProjectID = "" },
		"resource":        func(c *Canary) { c.ResourceID = "a b" },
		"type":            func(c *Canary) { c.Type = "root" },
		"status":          func(c *Canary) { c.Status = "" },
		"no fingerprint":  func(c *Canary) { c.Fingerprints = nil },
		"raw value":       func(c *Canary) { c.Fingerprints = []string{ValuePrefix + "X"} },
		"upper case":      func(c *Canary) { c.Fingerprints = []string{strings.ToUpper(c.Fingerprints[0])} },
		"duplicate print": func(c *Canary) { c.Fingerprints = []string{c.Fingerprints[0], c.Fingerprints[0]} },
	} {
		c := good
		c.Fingerprints = append([]string(nil), good.Fingerprints...)
		mutate(&c)
		if err := r.Restore(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := r.Issue("p1", "", "nonsense"); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown type = %v", err)
	}
	if _, err := NewRegistry(0); err == nil {
		t.Error("zero capacity accepted")
	}
}

func TestConcurrentUse(t *testing.T) {
	r := newRegistry(t, 100)
	canary, value, err := r.Issue("p1", "", TypeAPIToken)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				r.Match("p1", value)
				r.List("p1")
			}
		})
	}
	wg.Wait()
	if got, err := r.Get("p1", canary.ID); err != nil || got.Uses != 800 {
		t.Errorf("uses %d %v", got.Uses, err)
	}
}
