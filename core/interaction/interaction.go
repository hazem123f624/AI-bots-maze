// Package interaction is the boundary between whatever observes decoys and the
// event engine. Observers report only what they can actually see.
package interaction

import (
	"context"
	"slices"
	"time"
)

// Action is what was observed happening to a decoy.
type Action string

// Actions. An observer that cannot tell them apart reports ActionAccessed.
const (
	ActionDiscovered       Action = "discovered"
	ActionMetadataAccessed Action = "metadata_accessed"
	ActionAccessed         Action = "accessed"
	ActionOpened           Action = "opened"
	ActionRead             Action = "read"
	ActionModified         Action = "modified"
	ActionDeleted          Action = "deleted"
)

var actions = []Action{ActionDiscovered, ActionMetadataAccessed, ActionAccessed, ActionOpened, ActionRead,
	ActionModified, ActionDeleted}

// Valid reports whether a is one of the actions above.
func (a Action) Valid() bool {
	return slices.Contains(actions, a)
}

// Origin says who observed something.
type Origin struct {
	Integration string
	Process     string
	// ActorRef is an opaque reference to one actor context. Leave it empty
	// when the observer cannot attribute the action.
	ActorRef string
}

// Observation is one thing seen happening to a registered decoy.
type Observation struct {
	Origin
	ResourceID string
	Action     Action
	At         time.Time // zero means now
	// Repeated is how many further identical observations this one stands for,
	// when an observer summarises a burst.
	Repeated int
}

// Capabilities states what a watcher can observe on this host.
type Capabilities struct {
	Mechanism        string
	Actions          []Action
	ActorAttribution bool
}

// Missing lists the actions the watcher cannot observe.
func (c Capabilities) Missing() []Action {
	var missing []Action
	for _, a := range actions {
		// "accessed" is the absence of detail, not something to cover.
		if a != ActionAccessed && !slices.Contains(c.Actions, a) {
			missing = append(missing, a)
		}
	}
	return missing
}

// Target is one decoy file to watch.
type Target struct {
	ResourceID string
	// Path is relative to the data directory.
	Path string
}

// Watcher observes decoy files through a platform facility.
type Watcher interface {
	Capabilities() Capabilities
	// Add starts watching more files; files already watched are ignored. It
	// may be called while Run is running.
	Add(targets []Target) error
	// Run passes observations to report until ctx ends. report must return
	// quickly: recording an observation never waits for delivery.
	Run(ctx context.Context, report func(Observation)) error
	// Close releases the facility. Run must have returned.
	Close() error
}
