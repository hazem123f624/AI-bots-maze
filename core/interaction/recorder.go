package interaction

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/events"
	"dsf.local/dsf/core/security"
)

// ErrInvalidObservation is returned for an unknown action.
var ErrInvalidObservation = errors.New("interaction: invalid observation")

// Emitter accepts events; *events.Engine is one.
type Emitter interface {
	Emit(events.Draft) (string, error)
}

// Recorder turns observations about one project's decoys and canaries into
// events. It never blocks on delivery and is safe for concurrent use.
type Recorder struct {
	projectID string
	emitter   Emitter
	resources *decoys.Registry
	canaries  *credentials.Registry
	now       func() time.Time
	failed    atomic.Uint64
}

// NewRecorder wires the registries to an emitter for the same project.
func NewRecorder(projectID string, emitter Emitter, resources *decoys.Registry, canaries *credentials.Registry) (*Recorder, error) {
	if !security.ValidIdentifier(projectID) || emitter == nil || resources == nil || canaries == nil {
		return nil, errors.New("interaction: project, emitter and both registries are required")
	}
	return &Recorder{projectID: projectID, emitter: emitter, resources: resources, canaries: canaries, now: time.Now}, nil
}

// Failed counts observations that did not become events.
func (r *Recorder) Failed() uint64 {
	return r.failed.Load()
}

func (r *Recorder) emit(draft events.Draft) error {
	_, err := r.emitter.Emit(draft)
	if err != nil {
		r.failed.Add(1)
		return fmt.Errorf("interaction: %w", err)
	}
	return nil
}

var fileEvents = map[Action]struct {
	event    contracts.EventType
	severity contracts.Severity
}{
	ActionDiscovered:       {contracts.DecoyFileDiscovered, contracts.SeverityLow},
	ActionMetadataAccessed: {contracts.DecoyFileMetadataAccessed, contracts.SeverityLow},
	ActionAccessed:         {contracts.DecoyFileAccessed, contracts.SeverityMedium},
	ActionOpened:           {contracts.DecoyFileOpened, contracts.SeverityMedium},
	ActionRead:             {contracts.DecoyFileRead, contracts.SeverityHigh},
	ActionModified:         {contracts.DecoyFileModified, contracts.SeverityHigh},
	ActionDeleted:          {contracts.DecoyFileDeleted, contracts.SeverityHigh},
}

// Observe records one interaction with a registered decoy.
func (r *Recorder) Observe(o Observation) error {
	mapping, ok := fileEvents[o.Action]
	if !ok {
		r.failed.Add(1)
		return ErrInvalidObservation
	}
	resource, err := r.resources.Get(r.projectID, o.ResourceID)
	if err != nil {
		r.failed.Add(1)
		return fmt.Errorf("interaction: %w", err)
	}
	if o.At.IsZero() {
		o.At = r.now()
	}
	access := decoys.Access{Action: string(o.Action), At: o.At.UTC(), ActorRef: o.ActorRef}
	if err := r.resources.RecordAccess(r.projectID, o.ResourceID, access); err != nil {
		r.failed.Add(1)
		return fmt.Errorf("interaction: %w", err)
	}

	// Content access to archives and databases has its own event type; the
	// action is kept in the metadata.
	if o.Action == ActionAccessed || o.Action == ActionOpened || o.Action == ActionRead {
		switch resource.Kind {
		case decoys.KindArchive:
			mapping.event = contracts.DecoyArchiveAccessed
		case decoys.KindDatabase:
			mapping.event = contracts.DecoyDatabaseAccessed
		}
	}
	if resource.Kind == decoys.KindNotice {
		mapping.severity = contracts.SeverityInfo
	}
	metadata := map[string]any{"decoy_type": resource.Kind, "interaction": o.Action}
	if o.Repeated > 0 {
		metadata["repeated"] = o.Repeated
	}
	return r.emit(events.Draft{
		EventType:  mapping.event,
		Severity:   mapping.severity,
		ResourceID: resource.ID,
		Timestamp:  o.At,
		Source:     contracts.Source{Integration: o.Integration, Process: o.Process, ActorRef: o.ActorRef},
		Metadata:   metadata,
	})
}

func (r *Recorder) credentialEvent(c credentials.Canary, eventType contracts.EventType, severity contracts.Severity,
	origin Origin, superseded bool) error {
	// A canary planted by the operator has no decoy; it stands for itself.
	resourceID := c.ResourceID
	if resourceID == "" {
		resourceID = c.ID
	}
	return r.emit(events.Draft{
		EventType:  eventType,
		Severity:   severity,
		ResourceID: resourceID,
		Source:     contracts.Source{Integration: origin.Integration, Process: origin.Process, ActorRef: origin.ActorRef},
		Metadata: map[string]any{
			"credential_id": c.ID, "credential_type": c.Type, "canary_status": c.Status,
			"alert_on_use": c.AlertOnUse, "superseded": superseded,
		},
	})
}

func (r *Recorder) known(id string, eventType contracts.EventType, severity contracts.Severity, origin Origin) error {
	canary, err := r.canaries.Get(r.projectID, id)
	if err != nil {
		r.failed.Add(1)
		return fmt.Errorf("interaction: %w", err)
	}
	return r.credentialEvent(canary, eventType, severity, origin, false)
}

// CredentialDiscovered records that a canary was revealed to a caller.
func (r *Recorder) CredentialDiscovered(canaryID string, origin Origin) error {
	return r.known(canaryID, contracts.CredentialDiscovered, contracts.SeverityMedium, origin)
}

// CredentialRead records that a canary value was retrieved.
func (r *Recorder) CredentialRead(canaryID string, origin Origin) error {
	return r.known(canaryID, contracts.CredentialRead, contracts.SeverityHigh, origin)
}

func (r *Recorder) presented(value string, eventType contracts.EventType, origin Origin) (bool, error) {
	match, ok := r.canaries.Match(r.projectID, strings.TrimSpace(value))
	if !ok {
		return false, nil
	}
	return true, r.credentialEvent(match.Canary, eventType, contracts.SeverityCritical, origin, match.Superseded)
}

// CredentialPresented checks a value somebody submitted, for example in a login
// form or an API header. If it is a canary, a usage attempt is recorded. The
// value itself goes no further. Call it on any input: ordinary values cost
// almost nothing and record nothing.
func (r *Recorder) CredentialPresented(value string, origin Origin) (bool, error) {
	return r.presented(value, contracts.CredentialUsageAttempted, origin)
}

// CredentialUsed is for the code that actually evaluates a credential, such as
// an authentication routine: it confirms that a canary was processed as one.
// It never means that access was granted.
func (r *Recorder) CredentialUsed(value string, origin Origin) (bool, error) {
	return r.presented(value, contracts.CredentialUsageConfirmed, origin)
}

// Coverage records what a watcher cannot observe, so that silence is not read
// as safety. It records nothing when coverage is complete.
func (r *Recorder) Coverage(c Capabilities, origin Origin) error {
	missing := c.Missing()
	if len(missing) == 0 && c.ActorAttribution {
		return nil
	}
	names := make([]string, len(missing))
	for i, a := range missing {
		names[i] = string(a)
	}
	return r.emit(events.Draft{
		EventType: contracts.MonitoringCoverageUnavailable,
		Severity:  contracts.SeverityInfo,
		Source:    contracts.Source{Integration: origin.Integration, Process: origin.Process},
		Metadata: map[string]any{
			"mechanism": c.Mechanism, "missing": strings.Join(names, ","), "actor_attribution": c.ActorAttribution,
		},
	})
}

// Instrument reports the opening of a decoy now, and its reading once content
// has passed through. This is the one case where reading is reliably known.
// Failures to record never affect the reader; they are counted by Failed.
func (r *Recorder) Instrument(content io.ReadCloser, resourceID string, origin Origin) io.ReadCloser {
	reader := &instrumented{ReadCloser: content, recorder: r, origin: origin, resourceID: resourceID}
	reader.observe(ActionOpened)
	return reader
}

type instrumented struct {
	io.ReadCloser
	recorder   *Recorder
	origin     Origin
	resourceID string
	read       atomic.Bool
}

func (i *instrumented) observe(action Action) {
	// Observe counts its own failures, and the read must go on regardless.
	_ = i.recorder.Observe(Observation{Origin: i.origin, ResourceID: i.resourceID, Action: action})
}

func (i *instrumented) Read(p []byte) (int, error) {
	n, err := i.ReadCloser.Read(p)
	if n > 0 && i.read.CompareAndSwap(false, true) {
		i.observe(ActionRead)
	}
	return n, err
}
