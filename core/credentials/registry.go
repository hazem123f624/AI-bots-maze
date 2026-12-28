// Package credentials is the canary credential registry. Canary values are
// synthetic, identify themselves as such and cannot authenticate anywhere. Only
// their fingerprints are retained.
package credentials

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"dsf.local/dsf/core/security"
)

// ValuePrefix starts every canary value.
const ValuePrefix = "DSF_SYNTHETIC_"

const (
	// maxFingerprints is the current value plus the rotated ones still watched.
	maxFingerprints = 5
	// maxValueLength bounds what Match is willing to hash.
	maxValueLength = 128
)

// Type says what a canary pretends to be.
type Type string

// Canary types.
const (
	TypeDatabasePassword Type = "database_password"
	TypeCloudAccessKey   Type = "cloud_access_key"
	TypeAPIToken         Type = "api_token"
	TypeDeploymentToken  Type = "deployment_token"
	TypeSSHKey           Type = "ssh_key"
	TypeAdminAccess      Type = "admin_access"
)

var tags = map[Type]string{
	TypeDatabasePassword: "DBPASS",
	TypeCloudAccessKey:   "CLOUDKEY",
	TypeAPIToken:         "APITOKEN",
	TypeDeploymentToken:  "DEPLOY",
	TypeSSHKey:           "SSHKEY",
	TypeAdminAccess:      "ADMIN",
}

// Status is the lifecycle state of a canary.
type Status string

// Canary states. Revocation is permanent.
const (
	StatusActive  Status = "active"
	StatusRevoked Status = "revoked"
)

// Registry errors.
var (
	ErrInvalid      = errors.New("credentials: invalid canary")
	ErrNotFound     = errors.New("credentials: canary not found")
	ErrAlreadyKnown = errors.New("credentials: canary already registered")
	ErrRevoked      = errors.New("credentials: canary is revoked")
	ErrFull         = errors.New("credentials: registry capacity reached")
)

// Canary is one registered canary credential. It never holds the value.
type Canary struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	// ResourceID names the decoy that holds the value, if any.
	ResourceID string `json:"resource_id,omitempty"`
	Type       Type   `json:"type"`
	Status     Status `json:"status"`
	AlertOnUse bool   `json:"alert_on_use"`
	// Fingerprints are SHA-256 digests, current value first. Rotated values
	// stay watched: somebody may still hold one.
	Fingerprints []string  `json:"fingerprints"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`

	// Uses and LastUsedAt count matches since the process started. The durable
	// record of a use is its event.
	Uses       uint64    `json:"-"`
	LastUsedAt time.Time `json:"-"`
}

// Match is the result of recognising a canary value.
type Match struct {
	Canary Canary
	// Superseded is true when the value was rotated out.
	Superseded bool
}

type key struct{ project, value string }

// Registry is an in-memory, bounded and concurrency-safe canary store. Every
// operation is scoped to a project.
type Registry struct {
	mu       sync.Mutex
	capacity int
	byID     map[key]*Canary
	byPrint  map[key]string // fingerprint to canary ID
	now      func() time.Time
}

// NewRegistry returns a registry holding at most capacity canaries.
func NewRegistry(capacity int) (*Registry, error) {
	if capacity < 1 {
		return nil, errors.New("credentials: capacity must be positive")
	}
	return &Registry{
		capacity: capacity,
		byID:     make(map[key]*Canary),
		byPrint:  make(map[key]string),
		now:      time.Now,
	}, nil
}

func newValue(t Type) string {
	return security.NewID(ValuePrefix + tags[t] + "_")
}

func fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// Issue creates a canary and returns its value. The value cannot be recovered
// later. resourceID may be empty.
func (r *Registry) Issue(projectID, resourceID string, t Type) (Canary, string, error) {
	value := newValue(t)
	now := r.now().UTC()
	canary := Canary{
		ID: security.NewID("can_"), ProjectID: projectID, ResourceID: resourceID, Type: t,
		Status: StatusActive, AlertOnUse: true, Fingerprints: []string{fingerprint(value)},
		CreatedAt: now, UpdatedAt: now,
	}
	if err := r.Restore(canary); err != nil {
		return Canary{}, "", err
	}
	return canary, value, nil
}

func validate(c Canary) error {
	_, known := tags[c.Type]
	switch {
	case !security.ValidIdentifier(c.ID), !security.ValidIdentifier(c.ProjectID):
		return fmt.Errorf("%w: identifier", ErrInvalid)
	case c.ResourceID != "" && !security.ValidIdentifier(c.ResourceID):
		return fmt.Errorf("%w: resource id", ErrInvalid)
	case !known:
		return fmt.Errorf("%w: type", ErrInvalid)
	case c.Status != StatusActive && c.Status != StatusRevoked:
		return fmt.Errorf("%w: status", ErrInvalid)
	case len(c.Fingerprints) < 1 || len(c.Fingerprints) > maxFingerprints:
		return fmt.Errorf("%w: fingerprints", ErrInvalid)
	}
	for _, f := range c.Fingerprints {
		if sum, err := hex.DecodeString(f); err != nil || len(sum) != sha256.Size || f != strings.ToLower(f) {
			return fmt.Errorf("%w: fingerprint", ErrInvalid)
		}
	}
	return nil
}

// Restore registers a canary recorded earlier.
func (r *Registry) Restore(c Canary) error {
	if err := validate(c); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[key{c.ProjectID, c.ID}]; ok {
		return ErrAlreadyKnown
	}
	for i, f := range c.Fingerprints {
		if _, ok := r.byPrint[key{c.ProjectID, f}]; ok || slices.Contains(c.Fingerprints[:i], f) {
			return ErrAlreadyKnown
		}
	}
	if len(r.byID) >= r.capacity {
		return ErrFull
	}
	c.Fingerprints = slices.Clone(c.Fingerprints)
	r.byID[key{c.ProjectID, c.ID}] = &c
	for _, f := range c.Fingerprints {
		r.byPrint[key{c.ProjectID, f}] = c.ID
	}
	return nil
}

func snapshot(c *Canary) Canary {
	out := *c
	out.Fingerprints = slices.Clone(c.Fingerprints)
	return out
}

// Get returns a copy of one canary.
func (r *Registry) Get(projectID, id string) (Canary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.byID[key{projectID, id}]
	if !ok {
		return Canary{}, ErrNotFound
	}
	return snapshot(c), nil
}

// List returns a project's canaries, oldest first.
func (r *Registry) List(projectID string) []Canary {
	r.mu.Lock()
	var out []Canary
	for k, c := range r.byID {
		if k.project == projectID {
			out = append(out, snapshot(c))
		}
	}
	r.mu.Unlock()
	slices.SortFunc(out, func(a, b Canary) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// Rotate gives a canary a new value and returns it. Earlier values are still
// recognised, up to a fixed number.
func (r *Registry) Rotate(projectID, id string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.byID[key{projectID, id}]
	if !ok {
		return "", ErrNotFound
	}
	if c.Status == StatusRevoked {
		return "", ErrRevoked
	}
	value := newValue(c.Type)
	f := fingerprint(value)
	c.Fingerprints = slices.Insert(c.Fingerprints, 0, f)
	if len(c.Fingerprints) > maxFingerprints {
		delete(r.byPrint, key{projectID, c.Fingerprints[maxFingerprints]})
		c.Fingerprints = c.Fingerprints[:maxFingerprints]
	}
	r.byPrint[key{projectID, f}] = id
	c.UpdatedAt = r.now().UTC()
	return value, nil
}

// Revoke ends a canary's intended life. Its values are still recognised: use of
// a revoked canary is no less suspicious.
func (r *Registry) Revoke(projectID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.byID[key{projectID, id}]
	if !ok {
		return ErrNotFound
	}
	if c.Status != StatusRevoked {
		c.Status = StatusRevoked
		c.UpdatedAt = r.now().UTC()
	}
	return nil
}

// Remove forgets a canary. It undoes a registration whose creation failed;
// normal retirement uses Revoke.
func (r *Registry) Remove(projectID, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.byID[key{projectID, id}]
	if !ok {
		return
	}
	for _, f := range c.Fingerprints {
		delete(r.byPrint, key{projectID, f})
	}
	delete(r.byID, key{projectID, id})
}

// Match reports whether value is one of a project's canaries and counts the use.
// It is cheap for ordinary input, so it can sit on an authentication path.
func (r *Registry) Match(projectID, value string) (Match, bool) {
	if len(value) > maxValueLength || !strings.HasPrefix(value, ValuePrefix) {
		return Match{}, false
	}
	f := fingerprint(value)
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.byPrint[key{projectID, f}]
	if !ok {
		return Match{}, false
	}
	c := r.byID[key{projectID, id}]
	c.Uses++
	c.LastUsedAt = r.now().UTC()
	return Match{Canary: snapshot(c), Superseded: c.Fingerprints[0] != f}, true
}
