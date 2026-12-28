package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"dsf.local/dsf/core/security"
)

// Agent is an installed Local Agent.
type Agent struct {
	ID             string           `db:"id" json:"id"`
	ProjectID      string           `db:"project_id" json:"project_id"`
	OrganizationID string           `db:"organization_id" json:"-"`
	Name           string           `db:"name" json:"name"`
	CreatedAt      time.Time        `db:"created_at" json:"created_at"`
	LastSeenAt     *time.Time       `db:"last_seen_at" json:"last_seen_at"`
	Version        string           `db:"version" json:"version"`
	Health         *json.RawMessage `db:"health" json:"health"`
	RevokedAt      *time.Time       `db:"revoked_at" json:"revoked_at,omitempty"`
}

// AgentIdentity is what a token proves.
type AgentIdentity struct {
	AgentID        string `db:"agent_id" json:"agent_id"`
	ProjectID      string `db:"project_id" json:"project_id"`
	OrganizationID string `db:"organization_id" json:"organization_id"`
}

// CreateEnrolmentToken stores the hash of a single-use registration token.
func (s *Store) CreateEnrolmentToken(ctx context.Context, orgID, projectID string, hash []byte, ttl time.Duration) error {
	tag, err := s.pool.Exec(ctx, `INSERT INTO agent_tokens (token_hash, kind, project_id, organization_id, expires_at)
		SELECT $3, 'enrolment', id, organization_id, $4 FROM projects WHERE id = $1 AND organization_id = $2`,
		projectID, orgID, hash, time.Now().Add(ttl))
	return affected(tag, err)
}

// RegisterAgent consumes an enrolment token and creates the agent.
func (s *Store) RegisterAgent(ctx context.Context, enrolmentHash []byte, name string, tokenHash []byte) (AgentIdentity, error) {
	identity := AgentIdentity{AgentID: security.NewID("agt_")}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Deleting is what makes the token single-use, even when raced.
		err := tx.QueryRow(ctx, `DELETE FROM agent_tokens WHERE token_hash = $1 AND kind = 'enrolment'
			AND revoked_at IS NULL AND expires_at > now() RETURNING project_id, organization_id`,
			enrolmentHash).Scan(&identity.ProjectID, &identity.OrganizationID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO agents (id, project_id, organization_id, name) VALUES ($1, $2, $3, $4)",
			identity.AgentID, identity.ProjectID, identity.OrganizationID, name); err != nil {
			return err
		}
		return insertAgentToken(ctx, tx, identity, tokenHash)
	})
	if err != nil {
		return AgentIdentity{}, err
	}
	return identity, nil
}

func insertAgentToken(ctx context.Context, tx pgx.Tx, identity AgentIdentity, hash []byte) error {
	_, err := tx.Exec(ctx, `INSERT INTO agent_tokens (token_hash, kind, project_id, organization_id, agent_id)
		VALUES ($1, 'agent', $2, $3, $4)`, hash, identity.ProjectID, identity.OrganizationID, identity.AgentID)
	return err
}

// AgentByToken authenticates an agent.
func (s *Store) AgentByToken(ctx context.Context, hash []byte) (AgentIdentity, error) {
	return one[AgentIdentity](ctx, s.pool, `SELECT t.agent_id, t.project_id, t.organization_id FROM agent_tokens t
		JOIN agents a ON a.id = t.agent_id
		WHERE t.token_hash = $1 AND t.kind = 'agent' AND t.revoked_at IS NULL AND a.revoked_at IS NULL`, hash)
}

// Agent returns one agent of the organisation.
func (s *Store) Agent(ctx context.Context, orgID, id string) (Agent, error) {
	return one[Agent](ctx, s.pool, "SELECT * FROM agents WHERE id = $1 AND organization_id = $2", id, orgID)
}

// Agents lists a project's agents.
func (s *Store) Agents(ctx context.Context, orgID, projectID string) ([]Agent, error) {
	return collect[Agent](ctx, s.pool, `SELECT * FROM agents WHERE project_id = $1 AND organization_id = $2
		ORDER BY created_at, id LIMIT 1000`, projectID, orgID)
}

// RevokeAgent ends an agent's access for good.
func (s *Store) RevokeAgent(ctx context.Context, orgID, agentID string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE agents SET revoked_at = now()
			WHERE id = $1 AND organization_id = $2 AND revoked_at IS NULL`, agentID, orgID)
		if err := affected(tag, err); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM agent_tokens WHERE agent_id = $1", agentID)
		return err
	})
}

// RotateAgentToken replaces an agent's token; the old one stops working now.
func (s *Store) RotateAgentToken(ctx context.Context, orgID, agentID string, hash []byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		identity := AgentIdentity{AgentID: agentID, OrganizationID: orgID}
		err := tx.QueryRow(ctx, `SELECT project_id FROM agents
			WHERE id = $1 AND organization_id = $2 AND revoked_at IS NULL FOR UPDATE`, agentID, orgID).Scan(&identity.ProjectID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM agent_tokens WHERE agent_id = $1", agentID); err != nil {
			return err
		}
		return insertAgentToken(ctx, tx, identity, hash)
	})
}

// Decoy is a decoy as its agent last reported it.
type Decoy struct {
	AgentID    string    `db:"agent_id" json:"agent_id"`
	ResourceID string    `db:"resource_id" json:"resource_id"`
	SetID      string    `db:"set_id" json:"set_id,omitempty"`
	Kind       string    `db:"kind" json:"kind"`
	Name       string    `db:"name" json:"name"`
	Status     string    `db:"status" json:"status"`
	UpdatedAt  time.Time `db:"updated_at" json:"updated_at"`
}

// Canary is a canary credential's identifiers and state.
type Canary struct {
	AgentID    string    `db:"agent_id" json:"agent_id"`
	CanaryID   string    `db:"canary_id" json:"id"`
	SetID      string    `db:"set_id" json:"set_id,omitempty"`
	ResourceID string    `db:"resource_id" json:"resource_id,omitempty"`
	Type       string    `db:"type" json:"type"`
	Status     string    `db:"status" json:"status"`
	UpdatedAt  time.Time `db:"updated_at" json:"updated_at"`
}

// Heartbeat is what an agent reports about itself. Decoys and Canaries are its
// whole inventory, or nil if it sent none.
type Heartbeat struct {
	Version  string
	Health   json.RawMessage
	Decoys   []Decoy
	Canaries []Canary
}

// SaveHeartbeat records a heartbeat and replaces the agent's inventory.
func (s *Store) SaveHeartbeat(ctx context.Context, agent AgentIdentity, h Heartbeat) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE agents SET last_seen_at = now(), version = $2, health = $3 WHERE id = $1",
			agent.AgentID, h.Version, h.Health); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		if h.Decoys != nil {
			batch.Queue("DELETE FROM decoy_resources WHERE project_id = $1 AND agent_id = $2", agent.ProjectID, agent.AgentID)
			for _, d := range h.Decoys {
				batch.Queue(`INSERT INTO decoy_resources (project_id, organization_id, agent_id, resource_id, set_id, kind, name, status)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`,
					agent.ProjectID, agent.OrganizationID, agent.AgentID, d.ResourceID, d.SetID, d.Kind, d.Name, d.Status)
			}
		}
		if h.Canaries != nil {
			batch.Queue("DELETE FROM canary_credentials WHERE project_id = $1 AND agent_id = $2", agent.ProjectID, agent.AgentID)
			for _, c := range h.Canaries {
				batch.Queue(`INSERT INTO canary_credentials (project_id, organization_id, agent_id, canary_id, set_id, resource_id, type, status)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`,
					agent.ProjectID, agent.OrganizationID, agent.AgentID, c.CanaryID, c.SetID, c.ResourceID, c.Type, c.Status)
			}
		}
		if batch.Len() == 0 {
			return nil
		}
		return tx.SendBatch(ctx, batch).Close()
	})
	if err != nil {
		return fmt.Errorf("store: heartbeat: %w", err)
	}
	return nil
}

// Decoys lists a project's decoys.
func (s *Store) Decoys(ctx context.Context, orgID, projectID string) ([]Decoy, error) {
	return collect[Decoy](ctx, s.pool, `SELECT agent_id, resource_id, set_id, kind, name, status, updated_at
		FROM decoy_resources WHERE project_id = $1 AND organization_id = $2
		ORDER BY agent_id, set_id, name, resource_id LIMIT 5000`, projectID, orgID)
}

// Canaries lists a project's canary credentials.
func (s *Store) Canaries(ctx context.Context, orgID, projectID string) ([]Canary, error) {
	return collect[Canary](ctx, s.pool, `SELECT agent_id, canary_id, set_id, resource_id, type, status, updated_at
		FROM canary_credentials WHERE project_id = $1 AND organization_id = $2
		ORDER BY agent_id, set_id, canary_id LIMIT 5000`, projectID, orgID)
}
