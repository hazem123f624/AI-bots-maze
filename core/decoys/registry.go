// Package decoys holds the registry of decoy resources. It records what exists;
// it does not create, read or delete any file.
package decoys

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"dsf.local/dsf/core/security"
)

// Kind classifies a decoy resource.
type Kind string

// Decoy kinds.
const (
	KindCredential    Kind = "credential"
	KindEnvironment   Kind = "environment"
	KindDatabase      Kind = "database"
	KindCloud         Kind = "cloud"
	KindArchive       Kind = "archive"
	KindConfiguration Kind = "configuration"
	KindNotice        Kind = "notice"
)

var kinds = []Kind{KindCredential, KindEnvironment, KindDatabase, KindCloud, KindArchive, KindConfiguration, KindNotice}

// Status is the lifecycle state of a resource.
type Status string

// Resource states. Retirement is permanent.
const (
	StatusActive  Status = "active"
	StatusRetired Status = "retired"
)

// Registry errors.
var (
	ErrInvalidResource = errors.New("decoys: invalid resource")
	ErrAlreadyExists   = errors.New("decoys: resource already exists")
	ErrNotFound        = errors.New("decoys: resource not found")
	ErrRegistryFull    = errors.New("decoys: registry capacity reached")
)

// Resource is one registered decoy.
type Resource struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Kind      Kind   `json:"kind"`
	// Name is the slash-separated path of the decoy, relative to the DSF decoy
	// directory.
	Name      string    `json:"name"`
	Status    Status    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Registration is the input of Register. An empty ID is generated.
type Registration struct {
	ID        string
	ProjectID string
	Kind      Kind
	Name      string
}

type resourceKey struct{ project, value string }

// Registry is an in-memory, bounded and concurrency-safe resource store. Every
// operation is scoped to a project.
type Registry struct {
	mu       sync.RWMutex
	capacity int
	byID     map[resourceKey]*Resource
	byName   map[resourceKey]string // active names only, to resource ID
	links    map[resourceKey][]string
	history  map[resourceKey][]Access
	now      func() time.Time
}

// NewRegistry returns a registry holding at most capacity resources, retired
// ones included.
func NewRegistry(capacity int) (*Registry, error) {
	if capacity < 1 {
		return nil, errors.New("decoys: capacity must be positive")
	}
	return &Registry{
		capacity: capacity,
		byID:     make(map[resourceKey]*Resource),
		byName:   make(map[resourceKey]string),
		links:    make(map[resourceKey][]string),
		history:  make(map[resourceKey][]Access),
		now:      time.Now,
	}, nil
}

// Register adds an active resource.
func (r *Registry) Register(reg Registration) (Resource, error) {
	if reg.ID == "" {
		reg.ID = security.NewID("res_")
	}
	now := r.now().UTC()
	resource := Resource{
		ID: reg.ID, ProjectID: reg.ProjectID, Kind: reg.Kind, Name: reg.Name,
		Status: StatusActive, CreatedAt: now, UpdatedAt: now,
	}
	if err := r.Restore(resource); err != nil {
		return Resource{}, err
	}
	return resource, nil
}

// Validate reports whether a resource record is well formed.
func (resource Resource) Validate() error {
	switch {
	case !security.ValidIdentifier(resource.ProjectID):
		return fmt.Errorf("%w: project id", ErrInvalidResource)
	case !security.ValidIdentifier(resource.ID):
		return fmt.Errorf("%w: resource id", ErrInvalidResource)
	case !slices.Contains(kinds, resource.Kind):
		return fmt.Errorf("%w: kind", ErrInvalidResource)
	case resource.Status != StatusActive && resource.Status != StatusRetired:
		return fmt.Errorf("%w: status", ErrInvalidResource)
	case security.ContainsSecret(resource.Name):
		return fmt.Errorf("%w: name looks like a secret", ErrInvalidResource)
	}
	if err := security.ValidateRelativePath(resource.Name); err != nil {
		return fmt.Errorf("%w: name: %w", ErrInvalidResource, err)
	}
	return nil
}

// Restore adds a resource recorded earlier, keeping its state and times.
func (r *Registry) Restore(resource Resource) error {
	if err := resource.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	idKey := resourceKey{resource.ProjectID, resource.ID}
	nameKey := resourceKey{resource.ProjectID, resource.Name}
	active := resource.Status == StatusActive
	if _, ok := r.byID[idKey]; ok {
		return fmt.Errorf("%w: id %s", ErrAlreadyExists, resource.ID)
	}
	if _, ok := r.byName[nameKey]; ok && active {
		return fmt.Errorf("%w: name is in use", ErrAlreadyExists)
	}
	if len(r.byID) >= r.capacity {
		return ErrRegistryFull
	}
	r.byID[idKey] = &resource
	if active {
		r.byName[nameKey] = resource.ID
	}
	return nil
}

// Remove forgets a resource. It undoes a registration whose creation failed;
// normal end of life is Retire.
func (r *Registry) Remove(projectID, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	idKey := resourceKey{projectID, id}
	resource, ok := r.byID[idKey]
	if !ok {
		return
	}
	if nameKey := (resourceKey{projectID, resource.Name}); r.byName[nameKey] == id {
		delete(r.byName, nameKey)
	}
	delete(r.byID, idKey)
	delete(r.links, idKey)
	delete(r.history, idKey)
}

// Get returns a copy of one resource of a project.
func (r *Registry) Get(projectID, id string) (Resource, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	resource, ok := r.byID[resourceKey{projectID, id}]
	if !ok {
		return Resource{}, ErrNotFound
	}
	return *resource, nil
}

// List returns a project's resources, oldest first.
func (r *Registry) List(projectID string) []Resource {
	r.mu.RLock()
	var out []Resource
	for key, resource := range r.byID {
		if key.project == projectID {
			out = append(out, *resource)
		}
	}
	r.mu.RUnlock()
	slices.SortFunc(out, func(a, b Resource) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// Retire deactivates a resource and frees its name. Retiring twice is not an
// error.
func (r *Registry) Retire(projectID, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	resource, ok := r.byID[resourceKey{projectID, id}]
	if !ok {
		return ErrNotFound
	}
	if resource.Status == StatusRetired {
		return nil
	}
	resource.Status = StatusRetired
	resource.UpdatedAt = r.now().UTC()
	delete(r.byName, resourceKey{projectID, resource.Name})
	return nil
}

// Lookup reports the kind of a registered resource. Retired resources still
// resolve: an interaction with one remains a signal worth attributing.
func (r *Registry) Lookup(projectID, id string) (string, bool) {
	resource, err := r.Get(projectID, id)
	if err != nil {
		return "", false
	}
	return string(resource.Kind), true
}
