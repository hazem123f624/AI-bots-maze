package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/correlation"
	"dsf.local/dsf/core/security"
)

// processBatch bounds the events taken in one transaction. A group is evaluated
// once per batch, so a large batch costs a burst far less than many small ones.
const processBatch = 5000

// maxGroupSignals bounds the events one evaluation looks at.
const maxGroupSignals = 2000

// PendingProjects returns projects with events not yet correlated.
func (s *Store) PendingProjects(ctx context.Context) ([]string, error) {
	// Asked often: this stays cheap however many events wait.
	rows, err := s.pool.Query(ctx, `SELECT id FROM projects p WHERE EXISTS
		(SELECT 1 FROM security_events e WHERE e.project_id = p.id AND e.processed_at IS NULL)`)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return out, nil
}

// Processing is one project's correlation transaction. Only one server holds a
// project at a time.
type Processing struct {
	tx        pgx.Tx
	ProjectID string
	OrgID     string
	Policy    correlation.Policy
}

// Process runs fn holding the project. It returns false without calling fn if
// another server holds it.
func (s *Store) Process(ctx context.Context, projectID string, fn func(*Processing) error) (bool, error) {
	held := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('dsf.project'), hashtext($1))",
			projectID).Scan(&held); err != nil || !held {
			return err
		}
		p := &Processing{tx: tx, ProjectID: projectID}
		err := tx.QueryRow(ctx, "SELECT organization_id FROM projects WHERE id = $1", projectID).Scan(&p.OrgID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // deleted meanwhile
		} else if err != nil {
			return err
		}
		if p.Policy, err = policy(ctx, tx, projectID); err != nil {
			return err
		}
		return fn(p)
	})
	if err != nil {
		return held, fmt.Errorf("store: process: %w", err)
	}
	return held, nil
}

// Waiting is an event still to be grouped.
type Waiting struct {
	EventID    string    `db:"event_id"`
	AgentID    string    `db:"agent_id"`
	ResourceID string    `db:"resource_id"`
	ActorRef   string    `db:"actor_ref"`
	At         time.Time `db:"observed_at"`
	// SetID is the decoy set of the resource or canary, from the inventory.
	SetID string `db:"set_id"`
}

// Waiting returns the oldest events not yet grouped.
func (p *Processing) Waiting(ctx context.Context) ([]Waiting, error) {
	return collect[Waiting](ctx, p.tx, `SELECT e.event_id, e.agent_id, e.resource_id, e.actor_ref, e.observed_at,
		coalesce(nullif(d.set_id, ''), c.set_id, '') AS set_id
		FROM security_events e
		LEFT JOIN decoy_resources d ON d.project_id = e.project_id AND d.agent_id = e.agent_id AND d.resource_id = e.resource_id
		LEFT JOIN canary_credentials c ON c.project_id = e.project_id AND c.agent_id = e.agent_id AND c.canary_id = `+usedCanary+`
		WHERE e.project_id = $1 AND e.processed_at IS NULL ORDER BY e.observed_at, e.event_id LIMIT $2`,
		p.ProjectID, processBatch)
}

// Grouped records the group of each event and that it has been taken.
func (p *Processing) Grouped(ctx context.Context, eventIDs, groupKeys []string) error {
	_, err := p.tx.Exec(ctx, `UPDATE security_events e SET group_key = g.key, processed_at = now()
		FROM unnest($2::text[], $3::text[]) AS g(id, key)
		WHERE e.project_id = $1 AND e.event_id = g.id`, p.ProjectID, eventIDs, groupKeys)
	return err
}

type signalRow struct {
	EventID    string    `db:"event_id"`
	Type       string    `db:"event_type"`
	ResourceID string    `db:"resource_id"`
	Kind       string    `db:"kind"`
	At         time.Time `db:"observed_at"`
	Repeated   int       `db:"repeated"`
}

// usedCanary is the canary a credential event is about. Its resource_id is the
// decoy holding the value, when the value was planted in one.
const usedCanary = `coalesce(e.event->'metadata'->>'credential_id', e.resource_id)`

// canaryUses selects uses of a canary that the inventory places in a decoy set,
// by someone with an actor reference. Such a use ties the actor to that set.
const canaryUses = ` FROM security_events e
	JOIN canary_credentials c ON c.project_id = e.project_id AND c.agent_id = e.agent_id AND c.canary_id = ` + usedCanary + `
	WHERE e.project_id = $1 AND e.actor_ref <> '' AND c.set_id <> ''
	AND e.event_type IN ('credential.usage_attempted', 'credential.usage_confirmed')
	AND e.observed_at BETWEEN $2 AND $3 `

// ActorsUsingSet returns the actors who used a canary of the set (given as its
// group key) within the window of the span.
func (p *Processing) ActorsUsingSet(ctx context.Context, setKey string, from, to time.Time) ([]string, error) {
	window := p.Policy.Window()
	rows, err := p.tx.Query(ctx, "SELECT DISTINCT e.actor_ref"+canaryUses+
		"AND 'set:' || e.agent_id || '/' || c.set_id = $4 ORDER BY 1 LIMIT 20",
		p.ProjectID, from.Add(-window), to.Add(window), setKey)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SetsUsedBy returns the group keys of the sets whose canaries the actor used
// within the window of the span.
func (p *Processing) SetsUsedBy(ctx context.Context, actor string, from, to time.Time) ([]string, error) {
	window := p.Policy.Window()
	rows, err := p.tx.Query(ctx, "SELECT DISTINCT 'set:' || e.agent_id || '/' || c.set_id"+canaryUses+
		"AND e.actor_ref = $4 ORDER BY 1 LIMIT 20", p.ProjectID, from.Add(-window), to.Add(window), actor)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Signals returns the events of the groups between from and to, and every event
// of the incident, if one is given.
func (p *Processing) Signals(ctx context.Context, groupKeys []string, from, to time.Time, incidentID string) ([]correlation.Signal, error) {
	// Two indexed lookups, where one OR would scan the whole project.
	const columns = `SELECT e.event_id, e.event_type, e.resource_id,
		coalesce(nullif(d.kind, ''), e.resource_kind) AS kind, e.observed_at,
		CASE WHEN jsonb_typeof(e.event->'metadata'->'repeated') = 'number'
			THEN greatest(0, least((e.event->'metadata'->>'repeated')::numeric, 1000000))::int ELSE 0 END AS repeated
		FROM security_events e
		LEFT JOIN decoy_resources d ON d.project_id = e.project_id AND d.agent_id = e.agent_id AND d.resource_id = e.resource_id `
	const inGroups = `e.group_key = ANY($2) AND e.observed_at BETWEEN $3 AND $4`
	rows, err := collect[signalRow](ctx, p.tx, columns+`WHERE e.project_id = $1 AND `+inGroups+`
		UNION ALL `+columns+`JOIN incident_events i ON i.project_id = e.project_id AND i.event_id = e.event_id
		WHERE e.project_id = $1 AND i.incident_id = $5 AND NOT (`+inGroups+`)
		ORDER BY observed_at DESC, event_id LIMIT $6`,
		p.ProjectID, groupKeys, from, to, incidentID, maxGroupSignals)
	if err != nil {
		return nil, err
	}
	out := make([]correlation.Signal, len(rows))
	for i, r := range rows {
		out[i] = correlation.Signal{EventID: r.EventID, Type: eventType(r.Type), ResourceID: r.ResourceID,
			Kind: r.Kind, At: r.At, Repeated: r.Repeated}
	}
	return out, nil
}

// NearestIncident returns the latest incident of any of the groups whose events are within
// the window of the span from..to.
func (p *Processing) NearestIncident(ctx context.Context, groupKeys []string, from, to time.Time) (Incident, error) {
	window := p.Policy.Window()
	return one[Incident](ctx, p.tx, `SELECT * FROM incidents WHERE project_id = $1 AND group_key = ANY($2)
		AND last_event_at >= $3 AND first_event_at <= $4 ORDER BY last_event_at DESC, id DESC LIMIT 1`,
		p.ProjectID, groupKeys, from.Add(-window), to.Add(window))
}

// SaveIncident creates the incident (empty ID) or updates it, and links the
// events. It returns the ID.
func (p *Processing) SaveIncident(ctx context.Context, i Incident, eventIDs []string) (string, error) {
	if i.ID == "" {
		i.ID = security.NewID("inc_")
		if _, err := p.tx.Exec(ctx, `INSERT INTO incidents (id, project_id, organization_id, group_key, title, status,
			priority, score, assessment, first_event_at, last_event_at) VALUES ($1,$2,$3,$4,$5,'open',$6,$7,$8,$9,$10)`,
			i.ID, p.ProjectID, p.OrgID, i.GroupKey, i.Title, i.Priority, i.Score, i.Assessment,
			i.FirstEventAt, i.LastEventAt); err != nil {
			return "", err
		}
	} else if _, err := p.tx.Exec(ctx, `UPDATE incidents SET group_key = $10, title = $3, status = $4, priority = $5, score = $6,
		assessment = $7, first_event_at = least(first_event_at, $8), last_event_at = greatest(last_event_at, $9),
		resolved_at = CASE WHEN $4 IN ('resolved', 'false_positive') THEN resolved_at END, updated_at = now()
		WHERE id = $1 AND project_id = $2`, i.ID, p.ProjectID, i.Title, i.Status, i.Priority, i.Score, i.Assessment,
		i.FirstEventAt, i.LastEventAt, i.GroupKey); err != nil {
		return "", err
	}
	_, err := p.tx.Exec(ctx, `INSERT INTO incident_events (incident_id, project_id, event_id)
		SELECT $1, $2, unnest($3::text[]) ON CONFLICT DO NOTHING`, i.ID, p.ProjectID, eventIDs)
	return i.ID, err
}

// QueueNotifications creates one notification per enabled rule that the
// incident's priority reaches. A rule is told of an incident once per
// priority, so repeating this changes nothing.
func (p *Processing) QueueNotifications(ctx context.Context, incidentID string, priority correlation.Priority) error {
	rows, err := collect[Rule](ctx, p.tx, "SELECT * FROM alert_rules WHERE project_id = $1 AND enabled", p.ProjectID)
	if err != nil {
		return err
	}
	for _, rule := range rows {
		if priority.Rank() < correlation.Priority(rule.MinPriority).Rank() {
			continue
		}
		// The dashboard needs no delivery: the notification is the message.
		status := "pending"
		if rule.Channel == "dashboard" {
			status = "sent"
		}
		if _, err := p.tx.Exec(ctx, `INSERT INTO notifications (id, project_id, organization_id, incident_id, rule_id,
			channel, priority, status, sent_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $8 = 'sent' THEN now() END)
			ON CONFLICT (incident_id, rule_id, priority) DO NOTHING`,
			security.NewID("ntf_"), p.ProjectID, p.OrgID, incidentID, rule.ID, rule.Channel, priority, status); err != nil {
			return err
		}
	}
	return nil
}

// Assessment is what an incident stores about why it exists.
type Assessment struct {
	correlation.Assessment
	GroupedBy string `json:"grouped_by"`
}

// DecodeAssessment reads an incident's assessment.
func DecodeAssessment(data json.RawMessage) (Assessment, error) {
	var a Assessment
	if err := json.Unmarshal(data, &a); err != nil {
		return a, fmt.Errorf("store: assessment: %w", err)
	}
	return a, nil
}

func eventType(s string) contracts.EventType { return contracts.EventType(s) }
