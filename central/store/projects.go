package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"dsf.local/dsf/core/correlation"
	"dsf.local/dsf/core/security"
)

// Project groups the agents of one application or environment.
type Project struct {
	ID             string    `db:"id" json:"id"`
	OrganizationID string    `db:"organization_id" json:"organization_id"`
	Name           string    `db:"name" json:"name"`
	RetentionDays  int       `db:"retention_days" json:"retention_days"`
	CreatedAt      time.Time `db:"created_at" json:"created_at"`
}

// CreateProject adds a project.
func (s *Store) CreateProject(ctx context.Context, orgID, name string, retentionDays int) (Project, error) {
	id := security.NewID("prj_")
	_, err := s.pool.Exec(ctx, "INSERT INTO projects (id, organization_id, name, retention_days) VALUES ($1, $2, $3, $4)",
		id, orgID, name, retentionDays)
	if err != nil {
		return Project{}, conflict(err)
	}
	return s.Project(ctx, orgID, id)
}

// Project returns one project of the organisation.
func (s *Store) Project(ctx context.Context, orgID, id string) (Project, error) {
	return one[Project](ctx, s.pool, "SELECT * FROM projects WHERE id = $1 AND organization_id = $2", id, orgID)
}

// Projects lists an organisation's projects.
func (s *Store) Projects(ctx context.Context, orgID string) ([]Project, error) {
	return collect[Project](ctx, s.pool,
		"SELECT * FROM projects WHERE organization_id = $1 ORDER BY name, id LIMIT 1000", orgID)
}

// Policy returns a project's correlation policy, the default if none is set.
func (s *Store) Policy(ctx context.Context, orgID, projectID string) (correlation.Policy, error) {
	if _, err := s.Project(ctx, orgID, projectID); err != nil {
		return correlation.Policy{}, err
	}
	return policy(ctx, s.pool, projectID)
}

func policy(ctx context.Context, q querier, projectID string) (correlation.Policy, error) {
	var data []byte
	err := q.QueryRow(ctx, "SELECT policy FROM project_policies WHERE project_id = $1", projectID).Scan(&data)
	switch {
	case err == pgx.ErrNoRows:
		return correlation.Default(), nil
	case err != nil:
		return correlation.Policy{}, fmt.Errorf("store: policy: %w", err)
	}
	var out correlation.Policy
	if err := json.Unmarshal(data, &out); err != nil {
		return correlation.Policy{}, fmt.Errorf("store: policy: %w", err)
	}
	return out, nil
}

// SetPolicy replaces a project's policy, which the caller has validated.
func (s *Store) SetPolicy(ctx context.Context, orgID, projectID string, p correlation.Policy) error {
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("store: policy: %w", err)
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO project_policies (project_id, organization_id, policy)
		SELECT id, organization_id, $3 FROM projects WHERE id = $1 AND organization_id = $2
		ON CONFLICT (project_id) DO UPDATE SET policy = excluded.policy, updated_at = now()`,
		projectID, orgID, data)
	return affected(tag, err)
}
