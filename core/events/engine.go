// Package events accepts, sanitises, deduplicates, enriches and delivers
// security events. Submitting never blocks on delivery, so a slow or failing
// destination cannot stall the protected application.
package events

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/security"
)

// Errors returned when an event is not accepted.
var (
	ErrDuplicate          = errors.New("events: duplicate event id")
	ErrQueueFull          = errors.New("events: queue full, event dropped")
	ErrClosed             = errors.New("events: engine is closed")
	ErrIdentityMismatch   = errors.New("events: event belongs to another project or agent")
	ErrSecretInIdentifier = errors.New("events: identifier looks like a secret")
)

// Draft is an event produced inside this process. The engine supplies the
// schema version and identity, and the ID and timestamp when left empty.
type Draft struct {
	EventID    string
	EventType  contracts.EventType
	Severity   contracts.Severity
	ResourceID string
	Timestamp  time.Time
	Source     contracts.Source
	Metadata   map[string]any
}

// Stats counts what happened to submitted events since the engine started.
type Stats struct {
	Accepted  uint64
	Duplicate uint64
	Rejected  uint64 // failed validation or identity checks
	QueueFull uint64
	Delivered uint64
	Failed    uint64 // accepted but never written by the sink
	Retries   uint64
}

// Engine is safe for concurrent use.
type Engine struct {
	options   Options
	validator *contracts.Validator
	sink      Sink
	log       *slog.Logger
	now       func() time.Time

	queue  chan Record
	done   chan struct{}
	ctx    context.Context // cancelled when Close gives up waiting
	cancel context.CancelFunc

	mu     sync.Mutex // guards closed, seen, stats and sends on queue
	closed bool
	seen   *window
	stats  Stats
}

// NewEngine validates options and starts the delivery worker. Call Close to
// flush and stop it.
func NewEngine(options Options, sink Sink) (*Engine, error) {
	if sink == nil {
		return nil, errors.New("events: a sink is required")
	}
	if err := options.validate(); err != nil {
		return nil, err
	}
	validator, err := contracts.NewValidator()
	if err != nil {
		return nil, err
	}
	e := &Engine{
		options:   options,
		validator: validator,
		sink:      sink,
		log:       options.Logger,
		now:       options.Now,
		queue:     make(chan Record, options.Limits.QueueSize),
		done:      make(chan struct{}),
		seen:      newWindow(options.Limits.DedupWindow),
	}
	if e.log == nil {
		e.log = slog.New(slog.DiscardHandler)
	}
	if e.now == nil {
		e.now = time.Now
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	go e.run()
	return e, nil
}

// Emit submits an event produced in this process and returns its ID.
func (e *Engine) Emit(draft Draft) (string, error) {
	metadata, err := scalarMetadata(draft.Metadata)
	if err != nil {
		return "", e.reject(err)
	}
	event := contracts.Event{
		EventID:       draft.EventID,
		SchemaVersion: contracts.SchemaVersion,
		ProjectID:     e.options.ProjectID,
		AgentID:       e.options.AgentID,
		EventType:     draft.EventType,
		Severity:      draft.Severity,
		ResourceID:    draft.ResourceID,
		Timestamp:     draft.Timestamp.UTC(),
		Source:        draft.Source,
		Metadata:      metadata,
	}
	if event.EventID == "" {
		event.EventID = security.NewID("evt_")
	}
	if draft.Timestamp.IsZero() {
		event.Timestamp = e.now().UTC()
	}
	if event.Source.Environment == "" {
		event.Source.Environment = e.options.Environment
	}
	// Redaction works on the decoded form: exactly what would be stored.
	_, canonical, err := e.validator.Validate(event)
	if err != nil {
		return "", e.reject(err)
	}
	return e.admit(canonical)
}

// Ingest submits an encoded event received from an integration. It must satisfy
// the schema as sent and carry this engine's project and agent.
func (e *Engine) Ingest(raw []byte) (string, error) {
	event, err := e.parse(raw)
	if err != nil {
		return "", err
	}
	return e.admit(event)
}

// Prepare checks, redacts and enriches an encoded event as Ingest does, but
// returns it instead of queueing it. It is for a caller that stores the event
// itself before acknowledging it, and that also handles duplicates.
func (e *Engine) Prepare(raw []byte) (Record, error) {
	event, err := e.parse(raw)
	if err != nil {
		return Record{}, err
	}
	return e.record(event)
}

func (e *Engine) parse(raw []byte) (contracts.Event, error) {
	event, err := e.validator.Parse(raw)
	if err != nil {
		return contracts.Event{}, e.reject(err)
	}
	if event.ProjectID != e.options.ProjectID || event.AgentID != e.options.AgentID {
		return contracts.Event{}, e.reject(ErrIdentityMismatch)
	}
	return event, nil
}

// record redacts an already validated event and adds what the engine knows.
// The event must not share memory with the caller.
func (e *Engine) record(event contracts.Event) (Record, error) {
	changed, err := sanitise(&event)
	if err != nil {
		return Record{}, e.reject(err)
	}
	if changed {
		// Redaction can lengthen a value past a limit, so check the result.
		if _, event, err = e.validator.Validate(event); err != nil {
			return Record{}, e.reject(err)
		}
	}
	record := Record{Event: event, ReceivedAt: e.now().UTC()}
	if e.options.Resources != nil && event.ResourceID != "" {
		record.ResourceKind, record.ResourceRegistered = e.options.Resources.Lookup(event.ProjectID, event.ResourceID)
	}
	return record, nil
}

// admit records an already validated event and enqueues it.
func (e *Engine) admit(event contracts.Event) (string, error) {
	record, err := e.record(event)
	if err != nil {
		return "", err
	}
	return record.Event.EventID, e.enqueue(record)
}

func (e *Engine) reject(err error) error {
	// Rejections are counted, not logged: a hostile producer must not be able
	// to fill the disk with log lines.
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stats.Rejected++
	return err
}

func (e *Engine) enqueue(record Record) error {
	key := dedupKey(record.Event)
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case e.closed:
		return ErrClosed
	case e.seen.has(key):
		e.stats.Duplicate++
		return ErrDuplicate
	}
	select {
	case e.queue <- record:
		e.seen.add(key)
		e.stats.Accepted++
		return nil
	default:
		e.stats.QueueFull++
		return ErrQueueFull
	}
}

// dedupKey scopes IDs to a project, so one project cannot suppress another's.
func dedupKey(event contracts.Event) string {
	return event.ProjectID + "\x00" + event.EventID
}

// Stats returns a snapshot of the counters.
func (e *Engine) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stats
}

// Close stops accepting events and waits for queued ones to be delivered. When
// ctx ends first, delivery is cancelled and the remaining events are lost: the
// queue is in memory only.
func (e *Engine) Close(ctx context.Context) error {
	e.mu.Lock()
	if !e.closed {
		e.closed = true
		close(e.queue)
	}
	failedBefore := e.stats.Failed
	e.mu.Unlock()

	select {
	case <-e.done:
	case <-ctx.Done():
		e.cancel()
		return fmt.Errorf("events: shutdown interrupted: %w", ctx.Err())
	}
	e.cancel()
	if lost := e.Stats().Failed - failedBefore; lost > 0 {
		return fmt.Errorf("events: %d events not delivered during shutdown", lost)
	}
	return nil
}

func (e *Engine) run() {
	defer close(e.done)
	ticker := time.NewTicker(e.options.Limits.FlushInterval)
	defer ticker.Stop()

	var batch []Record
	flush := func() {
		if len(batch) > 0 {
			e.deliver(batch)
			batch = nil
		}
	}
	for {
		select {
		case record, open := <-e.queue:
			if !open {
				flush()
				return
			}
			batch = append(batch, record)
			if len(batch) >= e.options.Limits.BatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// deliver writes one batch, backing off between attempts.
func (e *Engine) deliver(batch []Record) {
	limits := e.options.Limits
	delay := limits.RetryBaseDelay
	// Keys are taken up front in case a sink breaks the contract and modifies
	// the batch.
	keys := make([]string, len(batch))
	for i := range batch {
		keys[i] = dedupKey(batch[i].Event)
	}

	var err error
	for attempt := 1; e.ctx.Err() == nil; attempt++ {
		if err = e.write(batch); err == nil {
			e.mu.Lock()
			e.stats.Delivered += uint64(len(keys))
			e.mu.Unlock()
			return
		}
		if attempt >= limits.MaxAttempts {
			break
		}
		e.mu.Lock()
		e.stats.Retries++
		e.mu.Unlock()
		e.log.Warn("event delivery failed, retrying", "attempt", attempt, "error", err)

		select {
		case <-e.ctx.Done():
		case <-time.After(delay):
		}
		delay = min(delay*2, limits.RetryMaxDelay)
	}
	if err == nil {
		err = e.ctx.Err()
	}

	e.mu.Lock()
	e.stats.Failed += uint64(len(keys))
	for _, key := range keys {
		e.seen.forget(key) // the producer may submit these again
	}
	e.mu.Unlock()
	e.log.Error("events dropped after failed delivery", "count", len(keys), "error", err)
}

// write calls the sink once, turning a panic into an error so that a faulty
// integration cannot take the host process down.
func (e *Engine) write(batch []Record) (err error) {
	ctx, cancel := context.WithTimeout(e.ctx, e.options.Limits.SinkTimeout)
	defer cancel()
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("events: sink panicked: %T", recovered)
		}
	}()
	return e.sink.Write(ctx, batch)
}
