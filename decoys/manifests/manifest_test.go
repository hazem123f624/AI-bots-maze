package manifests

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/decoys"
)

func valid() Manifest {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	file := func(id, name string, links ...string) File {
		return File{
			Resource: decoys.Resource{ID: id, ProjectID: "p1", Kind: decoys.KindCloud, Name: "decoys/set_1/" + name,
				Status: decoys.StatusActive, CreatedAt: at, UpdatedAt: at},
			Template: "cloud/access", SHA256: strings.Repeat("ab", 32), Size: 10, Links: links,
		}
	}
	return Manifest{
		Version: Version, SetID: "set_1", ProjectID: "p1", Status: decoys.StatusActive, CreatedAt: at, UpdatedAt: at,
		Files: []File{file("res_a", "a", "res_b"), file("res_b", "b")},
		Canaries: []credentials.Canary{{ID: "can_1", ProjectID: "p1", ResourceID: "res_a", Type: credentials.TypeAPIToken,
			Status: credentials.StatusActive, Fingerprints: []string{strings.Repeat("cd", 32)}, CreatedAt: at, UpdatedAt: at}},
	}
}

func TestRoundTrip(t *testing.T) {
	data, err := Marshal(valid())
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Marshal(m)
	if err != nil || !bytes.Equal(data, again) {
		t.Errorf("round trip differs: %v", err)
	}
	clone := m.Clone()
	clone.Files[0].Links[0] = "x"
	clone.Canaries[0].Fingerprints[0] = "x"
	if m.Files[0].Links[0] == "x" || m.Canaries[0].Fingerprints[0] == "x" {
		t.Error("clone shares memory")
	}
}

func TestInvalidManifests(t *testing.T) {
	for name, mutate := range map[string]func(*Manifest){
		"version":          func(m *Manifest) { m.Version = "2.0" },
		"set id":           func(m *Manifest) { m.SetID = "../x" },
		"status":           func(m *Manifest) { m.Status = "" },
		"empty":            func(m *Manifest) { m.Files, m.Canaries = nil, nil },
		"traversal":        func(m *Manifest) { m.Files[0].Resource.Name = "decoys/set_1/../../etc/passwd" },
		"absolute":         func(m *Manifest) { m.Files[0].Resource.Name = "/etc/passwd" },
		"other set":        func(m *Manifest) { m.Files[0].Resource.Name = "decoys/set_2/a" },
		"manifest as file": func(m *Manifest) { m.Files[0].Resource.Name = "manifests/set_1.json" },
		"other project":    func(m *Manifest) { m.Files[0].Resource.ProjectID = "p2" },
		"repeated id":      func(m *Manifest) { m.Files[1].Resource.ID = "res_a"; m.Files[0].Links = nil },
		"checksum":         func(m *Manifest) { m.Files[0].SHA256 = "00" },
		"size":             func(m *Manifest) { m.Files[0].Size = MaxFileBytes + 1 },
		"dangling link":    func(m *Manifest) { m.Files[0].Links = []string{"res_z"} },
		"self link":        func(m *Manifest) { m.Files[0].Links = []string{"res_a"} },
		"repeated link":    func(m *Manifest) { m.Files[0].Links = []string{"res_b", "res_b"} },
		"canary project":   func(m *Manifest) { m.Canaries[0].ProjectID = "p2" },
		"canary resource":  func(m *Manifest) { m.Canaries[0].ResourceID = "res_z" },
	} {
		m := valid()
		mutate(&m)
		if _, err := Marshal(m); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseIsStrict(t *testing.T) {
	data, err := Marshal(valid())
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"unknown field": strings.Replace(string(data), `"set_id"`, `"extra": 1, "set_id"`, 1),
		"duplicate key": strings.Replace(string(data), `"set_id"`, `"set_id": "set_2", "set_id"`, 1),
		"trailing":      string(data) + "{}",
		"too large":     string(data) + strings.Repeat(" ", MaxBytes),
		"not json":      "manifest",
	} {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	data, err := Marshal(valid())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := Parse(raw)
		if err != nil {
			return
		}
		for _, file := range m.Files {
			if !strings.HasPrefix(file.Resource.Name, SetDir(m.SetID)+"/") || strings.Contains(file.Resource.Name, "..") &&
				strings.Contains("/"+file.Resource.Name+"/", "/../") {
				t.Fatalf("accepted a path outside its set: %q", file.Resource.Name)
			}
		}
	})
}
