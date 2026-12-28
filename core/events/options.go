package events

import (
	"errors"
	"log/slog"
	"time"

	"dsf.local/dsf/core/security"
)

// ResourceLookup resolves a resource ID to what the local registry knows.
type ResourceLookup interface {
	Lookup(projectID, resourceID string) (kind string, ok bool)
}

// Limits bounds the memory, latency and retry behaviour of an Engine.
type Limits struct {
	QueueSize      int           // events waiting for delivery
	BatchSize      int           // events per sink write
	FlushInterval  time.Duration // longest wait before a partial batch is written
	DedupWindow    int           // recently accepted event IDs remembered
	MaxAttempts    int           // sink writes per batch before it is dropped
	RetryBaseDelay time.Duration // first back-off, doubled after each failure
	RetryMaxDelay  time.Duration
	SinkTimeout    time.Duration // deadline of one sink write
}

// DefaultLimits returns conservative values for a single application.
func DefaultLimits() Limits {
	return Limits{
		QueueSize:      1024,
		BatchSize:      64,
		FlushInterval:  time.Second,
		DedupWindow:    8192,
		MaxAttempts:    5,
		RetryBaseDelay: 200 * time.Millisecond,
		RetryMaxDelay:  10 * time.Second,
		SinkTimeout:    5 * time.Second,
	}
}

// Validate reports the first limit that is out of range.
func (l Limits) Validate() error {
	switch {
	case l.QueueSize < 1 || l.QueueSize > 100_000:
		return errors.New("events: queue size must be between 1 and 100000")
	case l.BatchSize < 1 || l.BatchSize > 1000:
		return errors.New("events: batch size must be between 1 and 1000")
	case l.FlushInterval < 10*time.Millisecond || l.FlushInterval > time.Minute:
		return errors.New("events: flush interval must be between 10ms and 1m")
	case l.DedupWindow < l.QueueSize || l.DedupWindow > 1_000_000:
		return errors.New("events: dedup window must be between the queue size and 1000000")
	case l.MaxAttempts < 1 || l.MaxAttempts > 20:
		return errors.New("events: max attempts must be between 1 and 20")
	case l.RetryBaseDelay < time.Millisecond || l.RetryMaxDelay < l.RetryBaseDelay || l.RetryMaxDelay > 5*time.Minute:
		return errors.New("events: retry delays must satisfy 1ms <= base <= max <= 5m")
	case l.SinkTimeout < 10*time.Millisecond || l.SinkTimeout > time.Minute:
		return errors.New("events: sink timeout must be between 10ms and 1m")
	}
	return nil
}

// Options configures an Engine.
type Options struct {
	// ProjectID and AgentID are the identity this engine accepts events for.
	ProjectID string
	AgentID   string
	// Environment is applied to emitted events that do not name one.
	Environment string
	Limits      Limits
	Resources   ResourceLookup // optional
	Logger      *slog.Logger   // optional
	Now         func() time.Time
}

func (o Options) validate() error {
	if !security.ValidIdentifier(o.ProjectID) {
		return errors.New("events: invalid project id")
	}
	if !security.ValidIdentifier(o.AgentID) {
		return errors.New("events: invalid agent id")
	}
	if o.Environment != "" && !security.ValidIdentifier(o.Environment) {
		return errors.New("events: invalid environment")
	}
	return o.Limits.Validate()
}
