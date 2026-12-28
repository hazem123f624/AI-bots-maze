package store

import (
	"context"
	"fmt"
	"time"

	"dsf.local/dsf/core/security"
)

// Rule sends a project's incidents of at least a priority somewhere. Target
// and Secret are ciphertext; they never appear in JSON.
type Rule struct {
	ID             string    `db:"id" json:"id"`
	ProjectID      string    `db:"project_id" json:"project_id"`
	OrganizationID string    `db:"organization_id" json:"-"`
	Name           string    `db:"name" json:"name"`
	Channel        string    `db:"channel" json:"channel"`
	Target         []byte    `db:"target" json:"-"`
	Secret         []byte    `db:"secret" json:"-"`
	MinPriority    string    `db:"min_priority" json:"min_priority"`
	Enabled        bool      `db:"enabled" json:"enabled"`
	CreatedAt      time.Time `db:"created_at" json:"created_at"`
}

// MaxRules per project.
const MaxRules = 50

// CreateRule adds a rule to a project of the organisation.
func (s *Store) CreateRule(ctx context.Context, orgID string, r Rule) (Rule, error) {
	id := security.NewID("rul_")
	tag, err := s.pool.Exec(ctx, `INSERT INTO alert_rules (id, project_id, organization_id, name, channel, target,
		secret, min_priority, enabled)
		SELECT $1, id, organization_id, $4, $5, $6, $7, $8, $9 FROM projects
		WHERE id = $2 AND organization_id = $3
		AND (SELECT count(*) FROM alert_rules WHERE project_id = $2) < $10`,
		id, r.ProjectID, orgID, r.Name, r.Channel, r.Target, r.Secret, r.MinPriority, r.Enabled, MaxRules)
	if err := affected(tag, err); err != nil {
		return Rule{}, err
	}
	return s.Rule(ctx, orgID, id)
}

// Rule returns one rule of the organisation.
func (s *Store) Rule(ctx context.Context, orgID, id string) (Rule, error) {
	return one[Rule](ctx, s.pool, "SELECT * FROM alert_rules WHERE id = $1 AND organization_id = $2", id, orgID)
}

// Rules lists a project's rules.
func (s *Store) Rules(ctx context.Context, orgID, projectID string) ([]Rule, error) {
	return collect[Rule](ctx, s.pool, `SELECT * FROM alert_rules WHERE project_id = $1 AND organization_id = $2
		ORDER BY created_at, id`, projectID, orgID)
}

// UpdateRule changes the name, threshold and whether the rule is on.
func (s *Store) UpdateRule(ctx context.Context, orgID string, r Rule) error {
	tag, err := s.pool.Exec(ctx, `UPDATE alert_rules SET name = $3, min_priority = $4, enabled = $5
		WHERE id = $1 AND organization_id = $2`, r.ID, orgID, r.Name, r.MinPriority, r.Enabled)
	return affected(tag, err)
}

// DeleteRule removes a rule and its notification history.
func (s *Store) DeleteRule(ctx context.Context, orgID, id string) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM alert_rules WHERE id = $1 AND organization_id = $2", id, orgID)
	return affected(tag, err)
}

// Notification is one alert about one incident.
type Notification struct {
	ID             string     `db:"id" json:"id"`
	ProjectID      string     `db:"project_id" json:"project_id"`
	IncidentID     string     `db:"incident_id" json:"incident_id"`
	RuleID         string     `db:"rule_id" json:"rule_id"`
	RuleName       string     `db:"rule_name" json:"rule_name"`
	Title          string     `db:"title" json:"title"`
	Channel        string     `db:"channel" json:"channel"`
	Priority       string     `db:"priority" json:"priority"`
	Status         string     `db:"status" json:"status"`
	Attempts       int        `db:"attempts" json:"attempts"`
	LastError      string     `db:"last_error" json:"last_error,omitempty"`
	CreatedAt      time.Time  `db:"created_at" json:"created_at"`
	SentAt         *time.Time `db:"sent_at" json:"sent_at,omitempty"`
	AcknowledgedAt *time.Time `db:"acknowledged_at" json:"acknowledged_at,omitempty"`
	AcknowledgedBy *string    `db:"acknowledged_by" json:"acknowledged_by,omitempty"`
}

const selectNotifications = `SELECT n.id, n.project_id, n.incident_id, n.rule_id, r.name AS rule_name, i.title,
	n.channel, n.priority, n.status, n.attempts, n.last_error, n.created_at, n.sent_at, n.acknowledged_at,
	n.acknowledged_by FROM notifications n
	JOIN alert_rules r ON r.id = n.rule_id JOIN incidents i ON i.id = n.incident_id `

// Notifications lists a project's notifications, newest first.
func (s *Store) Notifications(ctx context.Context, orgID, projectID, after string, limit int) (Page[Notification], error) {
	at, id, err := parseCursor(after)
	if err != nil {
		return Page[Notification]{}, err
	}
	rows, err := collect[Notification](ctx, s.pool, selectNotifications+`WHERE n.project_id = $1
		AND n.organization_id = $2 AND (n.created_at, n.id) < ($3, $4) ORDER BY n.created_at DESC, n.id DESC LIMIT $5`,
		projectID, orgID, at, id, limit+1)
	if err != nil {
		return Page[Notification]{}, err
	}
	return page(rows, limit, func(n Notification) (time.Time, string) { return n.CreatedAt, n.ID }), nil
}

// Acknowledge records that someone has seen a notification; the first counts.
// It returns the project.
func (s *Store) Acknowledge(ctx context.Context, orgID, id, by string) (string, error) {
	row, err := one[struct {
		ProjectID string `db:"project_id"`
	}](ctx, s.pool, `UPDATE notifications SET acknowledged_at = coalesce(acknowledged_at, now()),
		acknowledged_by = coalesce(acknowledged_by, $3) WHERE id = $1 AND organization_id = $2
		RETURNING project_id`, id, orgID, by)
	return row.ProjectID, err
}

// Delivery is a notification to be sent.
type Delivery struct {
	ID        string    `db:"id"`
	Attempts  int       `db:"attempts"`
	Channel   string    `db:"channel"`
	Priority  string    `db:"priority"`
	Target    []byte    `db:"target"`
	Secret    []byte    `db:"secret"`
	ProjectID string    `db:"project_id"`
	Project   string    `db:"project"`
	Incident  string    `db:"incident_id"`
	Title     string    `db:"title"`
	Score     int       `db:"score"`
	LastEvent time.Time `db:"last_event_at"`
}

// ClaimDeliveries takes due notifications for sending. Each is hidden for the
// lease, so another server does not send it too, and a crashed one is retried.
func (s *Store) ClaimDeliveries(ctx context.Context, limit int, lease time.Duration) ([]Delivery, error) {
	return collect[Delivery](ctx, s.pool, `WITH due AS (
			SELECT id FROM notifications WHERE status = 'pending' AND next_attempt_at <= now()
			ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT $1),
		claimed AS (
			UPDATE notifications n SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => $2)
			FROM due WHERE n.id = due.id RETURNING n.*)
		SELECT c.id, c.attempts, c.channel, c.priority, r.target, r.secret, c.project_id, p.name AS project,
			c.incident_id, i.title, i.score, i.last_event_at
		FROM claimed c JOIN alert_rules r ON r.id = c.rule_id JOIN incidents i ON i.id = c.incident_id
		JOIN projects p ON p.id = c.project_id`, limit, lease.Seconds())
}

// Delivered records success.
func (s *Store) Delivered(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "UPDATE notifications SET status = 'sent', sent_at = now(), last_error = '' WHERE id = $1", id)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// Failed records a failed attempt: retry after the delay, or give up if it is
// zero. The reason must hold no address or secret.
func (s *Store) Failed(ctx context.Context, id, reason string, retry time.Duration) error {
	status := "pending"
	if retry <= 0 {
		status = "failed"
	}
	_, err := s.pool.Exec(ctx, `UPDATE notifications SET status = $2, last_error = $3,
		next_attempt_at = now() + make_interval(secs => $4) WHERE id = $1`, id, status, reason, retry.Seconds())
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}
