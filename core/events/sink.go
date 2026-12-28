package events

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"dsf.local/dsf/core/contracts"
)

// Record is an accepted event plus what the engine itself knows about it. The
// enrichment lives outside Event so that producers cannot forge it.
type Record struct {
	Event              contracts.Event `json:"event"`
	ReceivedAt         time.Time       `json:"received_at"`
	ResourceRegistered bool            `json:"resource_registered"`
	ResourceKind       string          `json:"resource_kind,omitempty"`
}

// Sink receives batches of accepted events.
//
// Write must honour ctx, must not retain or modify the batch, and should be
// idempotent by event ID: a batch that failed part-way is delivered again.
type Sink interface {
	Write(ctx context.Context, batch []Record) error
}

// WriterSink writes one JSON document per line to an io.Writer.
type WriterSink struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriterSink returns a sink that appends JSON lines to w.
func NewWriterSink(w io.Writer) *WriterSink {
	return &WriterSink{w: w}
}

// Write encodes the whole batch first, so that an encoding failure leaves no
// partial output, and then issues a single write.
func (s *WriterSink) Write(ctx context.Context, batch []Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for i := range batch {
		if err := enc.Encode(batch[i]); err != nil {
			return fmt.Errorf("events: encode record: %w", err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("events: write batch: %w", err)
	}
	return nil
}
