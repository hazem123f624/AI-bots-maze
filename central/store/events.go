package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Event is one stored security event.
type Event struct {
	OrganizationID string `db:"organization_id" json:"-"`
	GroupKey       string `db:"group_key" json:"group_key,omitempty"`
	// ProcessedAt is when the event was correlated.
	ProcessedAt  *time.Time      `db:"processed_at" json:"-"`
	ProjectID    string          `db:"project_id" json:"project_id"`
	EventID      string          `db:"event_id" json:"event_id"`
	AgentID      string          `db:"agent_id" json:"agent_id"`
	EventType    string          `db:"event_type" json:"event_type"`
	Severity     int             `db:"severity" json:"-"`
	SeverityName string          `db:"-" json:"severity"`
	ResourceID   string          `db:"resource_id" json:"resource_id,omitempty"`
	ResourceKind string          `db:"resource_kind" json:"resource_kind,omitempty"`
	ActorRef     string          `db:"actor_ref" json:"actor_ref,omitempty"`
	Integration  string          `db:"integration" json:"integration"`
	OccurredAt   time.Time       `db:"occurred_at" json:"occurred_at"`
	ObservedAt   time.Time       `db:"observed_at" json:"observed_at"`
	IngestedAt   time.Time       `db:"ingested_at" json:"ingested_at"`
	Raw          json.RawMessage `db:"event" json:"event"`
}

var severities = []string{"info", "low", "medium", "high", "critical"}

// SeverityRank orders severity names; unknown ones are -1.
func SeverityRank(name string) int {
	for i, s := range severities {
		if s == name {
			return i
		}
	}
	return -1
}

func named(events []Event) []Event {
	for i := range events {
		events[i].SeverityName = severities[min(max(events[i].Severity, 0), len(severities)-1)]
	}
	return events
}

// InsertEvents stores an agent's events and marks it seen. Events already
// stored are left alone, which makes delivery repeatable. It returns how many
// were new.
func (s *Store) InsertEvents(ctx context.Context, agent AgentIdentity, events []Event) (int, error) {
	batch := &pgx.Batch{}
	batch.Queue("UPDATE agents SET last_seen_at = now() WHERE id = $1", agent.AgentID)
	for _, e := range events {
		batch.Queue(`INSERT INTO security_events (project_id, organization_id, event_id, agent_id, event_type, severity,
			resource_id, resource_kind, actor_ref, integration, occurred_at, observed_at, event)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			ON CONFLICT (project_id, event_id) DO NOTHING`,
			agent.ProjectID, agent.OrganizationID, e.EventID, agent.AgentID, e.EventType, e.Severity,
			e.ResourceID, e.ResourceKind, e.ActorRef, e.Integration, e.OccurredAt, e.ObservedAt, e.Raw)
	}
	inserted := 0
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		results := tx.SendBatch(ctx, batch)
		for i := range batch.Len() {
			tag, err := results.Exec()
			if err != nil {
				_ = results.Close() // the first error is the one to report
				return err
			}
			if i > 0 {
				inserted += int(tag.RowsAffected())
			}
		}
		return results.Close()
	})
	if err != nil {
		return 0, fmt.Errorf("store: insert events: %w", err)
	}
	return inserted, nil
}

// EventFilter selects events; empty fields match everything.
type EventFilter struct {
	Type        string
	MinSeverity int
	AgentID     string
	ActorRef    string
	ResourceID  string
	// Search matches part of the type, resource, actor or integration.
	Search string
}

// Events lists a project's events, newest first.
func (s *Store) Events(ctx context.Context, orgID, projectID string, f EventFilter, after string, limit int) (Page[Event], error) {
	at, id, err := parseCursor(after)
	if err != nil {
		return Page[Event]{}, err
	}
	search := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(f.Search)
	rows, err := collect[Event](ctx, s.pool, `SELECT * FROM security_events
		WHERE project_id = $1 AND organization_id = $2
		AND ($3 = '' OR event_type = $3) AND severity >= $4 AND ($5 = '' OR agent_id = $5)
		AND ($6 = '' OR actor_ref = $6) AND ($7 = '' OR resource_id = $7)
		AND ($8 = '' OR event_type || ' ' || resource_id || ' ' || actor_ref || ' ' || integration ILIKE '%' || $8 || '%')
		AND (ingested_at, event_id) < ($9, $10)
		ORDER BY ingested_at DESC, event_id DESC LIMIT $11`,
		projectID, orgID, f.Type, f.MinSeverity, f.AgentID, f.ActorRef, f.ResourceID, search, at, id, limit+1)
	if err != nil {
		return Page[Event]{}, err
	}
	return page(named(rows), limit, func(e Event) (time.Time, string) { return e.IngestedAt, e.EventID }), nil
}
