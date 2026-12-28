// Package manifests defines the record DSF keeps of each decoy set: which files
// it created, how they relate and which canaries they hold. Manifests contain no
// canary values.
package manifests

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/datadir"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/security"
)

// Version is the manifest format this build reads and writes.
const Version = "1.0"

// Limits of one set.
const (
	MaxBytes     = 256 * 1024
	MaxFiles     = 32
	MaxCanaries  = 64
	MaxFileBytes = 256 * 1024

	maxDepth = 8
)

// ErrInvalid is returned for a manifest that cannot be trusted.
var ErrInvalid = errors.New("manifests: invalid manifest")

// File is one decoy the set created.
type File struct {
	Resource decoys.Resource `json:"resource"`
	Template string          `json:"template"`
	SHA256   string          `json:"sha256"`
	Size     int64           `json:"size"`
	// Links are the IDs of the resources this file points to.
	Links []string `json:"links,omitempty"`
}

// Manifest describes one decoy set. A set without files records a canary the
// operator planted elsewhere.
type Manifest struct {
	Version   string               `json:"manifest_version"`
	SetID     string               `json:"set_id"`
	ProjectID string               `json:"project_id"`
	Status    decoys.Status        `json:"status"`
	CreatedAt time.Time            `json:"created_at"`
	UpdatedAt time.Time            `json:"updated_at"`
	Files     []File               `json:"files,omitempty"`
	Canaries  []credentials.Canary `json:"canaries,omitempty"`
}

// Path is where the manifest of a set lives in the data directory.
func Path(setID string) string {
	return datadir.ManifestDir + "/" + setID + ".json"
}

// SetDir is the directory holding the files of a set.
func SetDir(setID string) string {
	return datadir.DecoyDir + "/" + setID
}

func invalid(what string) error {
	return fmt.Errorf("%w: %s", ErrInvalid, what)
}

// Validate checks that a manifest is consistent and refers to nothing outside
// its own set.
func (m Manifest) Validate() error {
	switch {
	case m.Version != Version:
		return invalid("version")
	case !security.ValidIdentifier(m.SetID), !security.ValidIdentifier(m.ProjectID):
		return invalid("identifier")
	case m.Status != decoys.StatusActive && m.Status != decoys.StatusRetired:
		return invalid("status")
	case len(m.Files) > MaxFiles, len(m.Canaries) > MaxCanaries, len(m.Files)+len(m.Canaries) == 0:
		return invalid("number of entries")
	}
	ids := make(map[string]bool, len(m.Files))
	for _, f := range m.Files {
		if err := f.Resource.Validate(); err != nil {
			return invalid("resource")
		}
		sum, err := hex.DecodeString(f.SHA256)
		switch {
		case f.Resource.ProjectID != m.ProjectID:
			return invalid("resource of another project")
		case !strings.HasPrefix(f.Resource.Name, SetDir(m.SetID)+"/"):
			return invalid("file outside its set")
		case ids[f.Resource.ID]:
			return invalid("repeated resource")
		case err != nil || len(sum) != 32:
			return invalid("checksum")
		case f.Size < 0 || f.Size > MaxFileBytes:
			return invalid("size")
		case len(f.Links) > decoys.MaxLinks:
			return invalid("too many links")
		}
		ids[f.Resource.ID] = true
	}
	for _, f := range m.Files {
		for i, link := range f.Links {
			if !ids[link] || link == f.Resource.ID || slices.Contains(f.Links[:i], link) {
				return invalid("link")
			}
		}
	}
	for _, c := range m.Canaries {
		if c.ProjectID != m.ProjectID || (c.ResourceID != "" && !ids[c.ResourceID]) {
			return invalid("canary of another set")
		}
	}
	return nil
}

// Marshal encodes a valid manifest.
func Marshal(m Manifest) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("manifests: encode: %w", err)
	}
	if len(data) > MaxBytes {
		return nil, invalid("too large")
	}
	return data, nil
}

// Parse decodes and validates a manifest. It is strict: the file may have been
// edited by someone else.
func Parse(data []byte) (Manifest, error) {
	if err := security.CheckJSON(data, MaxBytes, maxDepth); err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, invalid("cannot be decoded")
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Clone returns a deep copy.
func (m Manifest) Clone() Manifest {
	m.Files = slices.Clone(m.Files)
	for i := range m.Files {
		m.Files[i].Links = slices.Clone(m.Files[i].Links)
	}
	m.Canaries = slices.Clone(m.Canaries)
	for i := range m.Canaries {
		m.Canaries[i].Fingerprints = slices.Clone(m.Canaries[i].Fingerprints)
	}
	return m
}
