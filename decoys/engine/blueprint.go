package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/security"
	"dsf.local/dsf/decoys/generators"
	"dsf.local/dsf/decoys/manifests"
)

const (
	maxBlueprintBytes  = 32 * 1024
	maxUserRecords     = 500
	defaultUserRecords = 50
)

// ErrInvalidBlueprint is returned for a set that cannot be built as described.
var ErrInvalidBlueprint = errors.New("engine: invalid blueprint")

// FileSpec is one decoy of a blueprint.
type FileSpec struct {
	Template string `json:"template"`
	// Path within the set; the template's default when empty.
	Path string `json:"path,omitempty"`
	// Links are the paths of other files in the blueprint that this one
	// mentions, forming the decoy maze.
	Links []string `json:"links,omitempty"`
}

// Blueprint describes a decoy set to create.
type Blueprint struct {
	Files []FileSpec `json:"files"`
	// UserRecords is the number of fictional accounts in database decoys.
	UserRecords int `json:"user_records,omitempty"`
}

// DefaultBlueprint is an environment file leading to three further trails.
func DefaultBlueprint() Blueprint {
	return Blueprint{Files: []FileSpec{
		{Template: "environment/app", Path: "fake.env",
			Links: []string{"database-backup.copy", "cloud-access.copy", "admin-config.copy"}},
		{Template: "database/dump", Path: "database-backup.copy", Links: []string{"fake-db-credentials.json"}},
		{Template: "credentials/database", Path: "fake-db-credentials.json"},
		{Template: "cloud/access", Path: "cloud-access.copy", Links: []string{"fake-cloud-config.json"}},
		{Template: "cloud/config", Path: "fake-cloud-config.json"},
		{Template: "configuration/admin", Path: "admin-config.copy", Links: []string{"synthetic-users.json"}},
		{Template: "database/users", Path: "synthetic-users.json"},
	}}
}

// ParseBlueprint decodes a blueprint strictly and checks it.
func ParseBlueprint(data []byte) (Blueprint, error) {
	if err := security.CheckJSON(data, maxBlueprintBytes, 8); err != nil {
		return Blueprint{}, fmt.Errorf("%w: %w", ErrInvalidBlueprint, err)
	}
	var b Blueprint
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return Blueprint{}, fmt.Errorf("%w: cannot be decoded", ErrInvalidBlueprint)
	}
	if _, err := b.resolve(); err != nil {
		return Blueprint{}, err
	}
	return b, nil
}

type plannedFile struct {
	template generators.Template
	path     string
	links    []int // positions in the plan
}

type plan struct {
	files       []plannedFile
	userRecords int
}

// resolve validates a blueprint and fills in its defaults.
func (b Blueprint) resolve() (plan, error) {
	fail := func(format string, args ...any) (plan, error) {
		return plan{}, fmt.Errorf("%w: "+format, append([]any{ErrInvalidBlueprint}, args...)...)
	}
	p := plan{userRecords: b.UserRecords}
	if p.userRecords == 0 {
		p.userRecords = defaultUserRecords
	}
	if p.userRecords < 1 || p.userRecords > maxUserRecords {
		return fail("user_records must be between 1 and %d", maxUserRecords)
	}
	if len(b.Files) == 0 || len(b.Files) > manifests.MaxFiles {
		return fail("a set has 1 to %d files", manifests.MaxFiles)
	}

	positions := make(map[string]int, len(b.Files))
	var lower []string // compared without case: some file systems ignore it
	for i, spec := range b.Files {
		template, ok := generators.Lookup(spec.Template)
		if !ok {
			return fail("file %d: unknown template", i)
		}
		name := spec.Path
		if name == "" {
			name = template.DefaultPath
		}
		if security.ValidateRelativePath(name) != nil || security.ContainsSecret(name) {
			return fail("file %d: unsafe path", i)
		}
		folded := strings.ToLower(name)
		for _, other := range lower {
			if folded == other || strings.HasPrefix(folded, other+"/") || strings.HasPrefix(other, folded+"/") {
				return fail("file %d: path collides with another", i)
			}
		}
		lower = append(lower, folded)
		positions[name] = i
		p.files = append(p.files, plannedFile{template: template, path: name})
	}
	for i, spec := range b.Files {
		if len(spec.Links) > decoys.MaxLinks {
			return fail("file %d: too many links", i)
		}
		for _, link := range spec.Links {
			target, ok := positions[link]
			if !ok || target == i || slices.Contains(p.files[i].links, target) {
				return fail("file %d: a link must name another file once", i)
			}
			p.files[i].links = append(p.files[i].links, target)
		}
	}
	return p, nil
}
