package decoys

import (
	"errors"
	"slices"
	"time"

	"dsf.local/dsf/core/security"
)

// Bounds of the decoy graph and its access history.
const (
	MaxLinks   = 32
	MaxHistory = 100
)

// ErrLinkLimit is returned when a resource already has MaxLinks relationships.
var ErrLinkLimit = errors.New("decoys: too many relationships")

// Access is one observed interaction with a resource.
type Access struct {
	Action string    `json:"action"`
	At     time.Time `json:"at"`
	// ActorRef is empty when the observer cannot tell who acted.
	ActorRef string `json:"actor_ref,omitempty"`
}

// Link records that one decoy points to another. Both must belong to the
// project. The relationship is data only: nothing on disk is followed.
func (r *Registry) Link(projectID, fromID, toID string) error {
	if fromID == toID {
		return ErrInvalidResource
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	from, to := resourceKey{projectID, fromID}, resourceKey{projectID, toID}
	if r.byID[from] == nil || r.byID[to] == nil {
		return ErrNotFound
	}
	switch {
	case slices.Contains(r.links[from], toID):
		return nil
	case len(r.links[from]) >= MaxLinks:
		return ErrLinkLimit
	}
	r.links[from] = append(r.links[from], toID)
	return nil
}

// Related returns the IDs a resource points to, in the order they were linked.
func (r *Registry) Related(projectID, id string) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.links[resourceKey{projectID, id}])
}

// RecordAccess appends to a resource's history, discarding the oldest entry
// once MaxHistory is reached.
func (r *Registry) RecordAccess(projectID, id string, access Access) error {
	if !security.ValidIdentifier(access.Action) || (access.ActorRef != "" && !security.ValidIdentifier(access.ActorRef)) {
		return ErrInvalidResource
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := resourceKey{projectID, id}
	if r.byID[key] == nil {
		return ErrNotFound
	}
	history := r.history[key]
	if len(history) >= MaxHistory {
		history = slices.Delete(history, 0, len(history)-MaxHistory+1)
	}
	r.history[key] = append(history, access)
	return nil
}

// History returns a resource's recent interactions, oldest first. It is kept in
// memory only; the durable record is the event stream.
func (r *Registry) History(projectID, id string) []Access {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.history[resourceKey{projectID, id}])
}
