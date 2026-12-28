package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// IncidentStatuses an analyst may set.
var IncidentStatuses = []string{"open", "acknowledged", "investigating", "resolved", "false_positive"}

// Incident is a group of related events worth looking at.
type Incident struct {
	OrganizationID string          `db:"organization_id" json:"-"`
	ID             string          `db:"id" json:"id"`
	ProjectID      string          `db:"project_id" json:"project_id"`
	GroupKey       string          `db:"group_key" json:"group_key"`
	Title          string          `db:"title" json:"title"`
	Status         string          `db:"status" json:"status"`
	Priority       string          `db:"priority" json:"priority"`
	Score          int             `db:"score" json:"score"`
	Assessment     json.RawMessage `db:"assessment" json:"assessment"`
	FirstEventAt   time.Time       `db:"first_event_at" json:"first_event_at"`
	LastEventAt    time.Time       `db:"last_event_at" json:"last_event_at"`
	CreatedAt      time.Time       `db:"created_at" json:"created_at"`
	UpdatedAt      time.Time       `db:"updated_at" json:"updated_at"`
	ResolvedAt     *time.Time      `db:"resolved_at" json:"resolved_at,omitempty"`
}

// IncidentFilter selects incidents; empty fields match everything.
type IncidentFilter struct {
	Status   string
	Priority string
}

// Incidents lists a project's incidents, latest activity first.
func (s *Store) Incidents(ctx context.Context, orgID, projectID string, f IncidentFilter, after string, limit int) (Page[Incident], error) {
	at, id, err := parseCursor(after)
	if err != nil {
		return Page[Incident]{}, err
	}
	rows, err := collect[Incident](ctx, s.pool, `SELECT * FROM incidents
		WHERE project_id = $1 AND organization_id = $2 AND ($3 = '' OR status = $3) AND ($4 = '' OR priority = $4)
		AND (last_event_at, id) < ($5, $6) ORDER BY last_event_at DESC, id DESC LIMIT $7`,
		projectID, orgID, f.Status, f.Priority, at, id, limit+1)
	if err != nil {
		return Page[Incident]{}, err
	}
	return page(rows, limit, func(i Incident) (time.Time, string) { return i.LastEventAt, i.ID }), nil
}

// Incident returns one incident of the organisation and its events in order.
func (s *Store) Incident(ctx context.Context, orgID, id string) (Incident, []Event, error) {
	incident, err := one[Incident](ctx, s.pool, "SELECT * FROM incidents WHERE id = $1 AND organization_id = $2", id, orgID)
	if err != nil {
		return Incident{}, nil, err
	}
	events, err := collect[Event](ctx, s.pool, `SELECT e.* FROM incident_events i
		JOIN security_events e ON e.project_id = i.project_id AND e.event_id = i.event_id
		WHERE i.incident_id = $1 AND e.organization_id = $2 ORDER BY e.observed_at, e.event_id LIMIT 1000`, id, orgID)
	if err != nil {
		return Incident{}, nil, err
	}
	return incident, named(events), nil
}

// SetIncidentStatus records an analyst's judgement and returns the project.
func (s *Store) SetIncidentStatus(ctx context.Context, orgID, id, status string) (string, error) {
	if !slices.Contains(IncidentStatuses, status) {
		return "", errors.New("store: unknown status")
	}
	var projectID string
	err := s.pool.QueryRow(ctx, `UPDATE incidents SET status = $3, updated_at = now(),
		resolved_at = CASE WHEN $3 IN ('resolved', 'false_positive') THEN now() END
		WHERE id = $1 AND organization_id = $2 RETURNING project_id`, id, orgID, status).Scan(&projectID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", ErrNotFound
	case err != nil:
		return "", fmt.Errorf("store: incident status: %w", err)
	}
	return projectID, nil
}

// Count is a name and how many.
type Count struct {
	Name  string `db:"name" json:"name"`
	Count int    `db:"count" json:"count"`
}

// Overview summarises an organisation, or one of its projects.
type Overview struct {
	Projects        int        `json:"projects"`
	Agents          int        `json:"agents"`
	AgentsOnline    int        `json:"agents_online"`
	Events24h       int        `json:"events_24h"`
	EventTypes      []Count    `json:"event_types_24h"`
	OpenIncidents   []Count    `json:"open_incidents_by_priority"`
	RecentIncidents []Incident `json:"recent_incidents"`
}

// OnlineWithin is how recently an agent must have been heard from to count as
// online.
const OnlineWithin = 3 * time.Minute

// Overview returns the summary; projectID "" means all of the organisation's.
func (s *Store) Overview(ctx context.Context, orgID, projectID string) (Overview, error) {
	var out Overview
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM projects WHERE organization_id = $1),
		(SELECT count(*) FROM agents WHERE organization_id = $1 AND ($2 = '' OR project_id = $2) AND revoked_at IS NULL),
		(SELECT count(*) FROM agents WHERE organization_id = $1 AND ($2 = '' OR project_id = $2) AND revoked_at IS NULL
			AND last_seen_at > now() - make_interval(secs => $3)),
		(SELECT count(*) FROM security_events WHERE organization_id = $1 AND ($2 = '' OR project_id = $2)
			AND ingested_at > now() - interval '24 hours')`,
		orgID, projectID, OnlineWithin.Seconds()).Scan(&out.Projects, &out.Agents, &out.AgentsOnline, &out.Events24h)
	if err != nil {
		return Overview{}, fmt.Errorf("store: overview: %w", err)
	}
	out.EventTypes, err = collect[Count](ctx, s.pool, `SELECT event_type AS name, count(*) AS count FROM security_events
		WHERE organization_id = $1 AND ($2 = '' OR project_id = $2) AND ingested_at > now() - interval '24 hours'
		GROUP BY event_type ORDER BY count DESC, name LIMIT 30`, orgID, projectID)
	if err != nil {
		return Overview{}, err
	}
	out.OpenIncidents, err = collect[Count](ctx, s.pool, `SELECT priority AS name, count(*) AS count FROM incidents
		WHERE organization_id = $1 AND ($2 = '' OR project_id = $2) AND status NOT IN ('resolved', 'false_positive')
		GROUP BY priority ORDER BY name`, orgID, projectID)
	if err != nil {
		return Overview{}, err
	}
	out.RecentIncidents, err = collect[Incident](ctx, s.pool, `SELECT * FROM incidents
		WHERE organization_id = $1 AND ($2 = '' OR project_id = $2) ORDER BY last_event_at DESC, id DESC LIMIT 10`,
		orgID, projectID)
	if err != nil {
		return Overview{}, err
	}
	return out, nil
}
