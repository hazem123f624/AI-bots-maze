package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"dsf.local/dsf/core/security"
)

// Role of a user.
type Role string

// Roles, least first.
const (
	RoleViewer  Role = "viewer"
	RoleAnalyst Role = "analyst"
	RoleAdmin   Role = "admin"
	RoleOwner   Role = "owner"
)

// Allows reports whether r may do what min may.
func (r Role) Allows(min Role) bool { return r.rank() >= min.rank() && r.rank() > 0 }

func (r Role) rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleAnalyst:
		return 2
	case RoleAdmin:
		return 3
	case RoleOwner:
		return 4
	}
	return 0
}

// Valid reports whether r is a role.
func (r Role) Valid() bool { return r.rank() > 0 }

// User of the dashboard.
type User struct {
	ID             string     `db:"id" json:"id"`
	OrganizationID string     `db:"organization_id" json:"organization_id"`
	Organization   string     `db:"organization" json:"organization"`
	Email          string     `db:"email" json:"email"`
	PasswordHash   string     `db:"password_hash" json:"-"`
	Role           Role       `db:"role" json:"role"`
	CreatedAt      time.Time  `db:"created_at" json:"created_at"`
	DisabledAt     *time.Time `db:"disabled_at" json:"disabled_at,omitempty"`
}

const selectUsers = `SELECT u.id, u.organization_id, o.name AS organization, u.email, u.password_hash,
	u.role, u.created_at, u.disabled_at FROM users u JOIN organizations o ON o.id = u.organization_id `

// CreateOrganizationOwner creates an organisation and its first user.
func (s *Store) CreateOrganizationOwner(ctx context.Context, organization, email, passwordHash string) (User, error) {
	orgID, userID := security.NewID("org_"), security.NewID("usr_")
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO organizations (id, name) VALUES ($1, $2)", orgID, organization); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO users (id, organization_id, email, password_hash, role)
			VALUES ($1, $2, $3, $4, 'owner')`, userID, orgID, email, passwordHash)
		return err
	})
	if err != nil {
		return User{}, conflict(err)
	}
	return s.user(ctx, userID)
}

// CreateUser adds a user to an organisation.
func (s *Store) CreateUser(ctx context.Context, orgID, email, passwordHash string, role Role) (User, error) {
	id := security.NewID("usr_")
	_, err := s.pool.Exec(ctx, `INSERT INTO users (id, organization_id, email, password_hash, role)
		VALUES ($1, $2, $3, $4, $5)`, id, orgID, email, passwordHash, role)
	if err != nil {
		return User{}, conflict(err)
	}
	return s.user(ctx, id)
}

func (s *Store) user(ctx context.Context, id string) (User, error) {
	return one[User](ctx, s.pool, selectUsers+"WHERE u.id = $1", id)
}

// UserByEmail finds a user who may sign in.
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	return one[User](ctx, s.pool, selectUsers+"WHERE lower(u.email) = lower($1) AND u.disabled_at IS NULL", email)
}

// Users lists an organisation's users.
func (s *Store) Users(ctx context.Context, orgID string) ([]User, error) {
	return collect[User](ctx, s.pool, selectUsers+"WHERE u.organization_id = $1 ORDER BY u.created_at, u.id LIMIT 1000", orgID)
}

// SetPassword replaces a user's password hash and ends their sessions except
// the one given, if any.
func (s *Store) SetPassword(ctx context.Context, userID, passwordHash string, keep []byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE users SET password_hash = $2 WHERE id = $1", userID, passwordHash)
		if err := affected(tag, err); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1 AND token_hash IS DISTINCT FROM $2", userID, keep)
		return err
	})
}

// DisableUser ends a user's access and sessions. An owner cannot be disabled.
func (s *Store) DisableUser(ctx context.Context, orgID, userID string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE users SET disabled_at = now()
			WHERE id = $1 AND organization_id = $2 AND role <> 'owner'`, userID, orgID)
		if err := affected(tag, err); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", userID)
		return err
	})
}

// CreateSession records a session by the hash of its token.
func (s *Store) CreateSession(ctx context.Context, tokenHash []byte, userID string, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)",
		tokenHash, userID, time.Now().Add(ttl))
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// SessionUser returns the user of an unexpired session.
func (s *Store) SessionUser(ctx context.Context, tokenHash []byte) (User, error) {
	return one[User](ctx, s.pool, selectUsers+`JOIN sessions s ON s.user_id = u.id
		WHERE s.token_hash = $1 AND s.expires_at > now() AND u.disabled_at IS NULL`, tokenHash)
}

// DeleteSession signs out.
func (s *Store) DeleteSession(ctx context.Context, tokenHash []byte) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM sessions WHERE token_hash = $1", tokenHash)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	return nil
}

// AuditEntry records who did what.
type AuditEntry struct {
	ID             int64     `db:"id" json:"id"`
	OrganizationID string    `db:"organization_id" json:"-"`
	ProjectID      *string   `db:"project_id" json:"project_id,omitempty"`
	Actor          string    `db:"actor" json:"actor"`
	Action         string    `db:"action" json:"action"`
	Target         string    `db:"target" json:"target,omitempty"`
	IP             string    `db:"ip" json:"ip,omitempty"`
	CreatedAt      time.Time `db:"created_at" json:"created_at"`
}

// Audit appends an entry. Entries are never changed.
func (s *Store) Audit(ctx context.Context, e AuditEntry) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO audit_logs (organization_id, project_id, actor, action, target, ip)
		VALUES ($1, $2, $3, $4, $5, $6)`, e.OrganizationID, e.ProjectID, e.Actor, e.Action, e.Target, e.IP)
	if err != nil {
		return fmt.Errorf("store: audit: %w", err)
	}
	return nil
}

// AuditLog lists entries, newest first.
func (s *Store) AuditLog(ctx context.Context, orgID, after string, limit int) (Page[AuditEntry], error) {
	before := int64(1<<63 - 1)
	if after != "" {
		if _, err := fmt.Sscan(after, &before); err != nil {
			return Page[AuditEntry]{}, ErrCursor
		}
	}
	rows, err := collect[AuditEntry](ctx, s.pool, `SELECT * FROM audit_logs
		WHERE organization_id = $1 AND id < $2 ORDER BY id DESC LIMIT $3`, orgID, before, limit+1)
	if err != nil {
		return Page[AuditEntry]{}, err
	}
	out := Page[AuditEntry]{Items: rows}
	if len(rows) > limit {
		out = Page[AuditEntry]{Items: rows[:limit], Next: fmt.Sprint(rows[limit-1].ID)}
	}
	return out, nil
}

// Prune deletes what has outlived its retention: expired sessions and tokens,
// and each project's old events and incidents.
func (s *Store) Prune(ctx context.Context) error {
	for _, statement := range []string{
		`DELETE FROM sessions WHERE expires_at <= now()`,
		`DELETE FROM agent_tokens WHERE kind = 'enrolment' AND expires_at <= now()`,
		`DELETE FROM security_events e USING projects p
			WHERE p.id = e.project_id AND e.observed_at < now() - make_interval(days => p.retention_days)`,
		`DELETE FROM incidents i USING projects p
			WHERE p.id = i.project_id AND i.last_event_at < now() - make_interval(days => p.retention_days)`,
		`DELETE FROM audit_logs WHERE created_at < now() - interval '400 days'`,
	} {
		if _, err := s.pool.Exec(ctx, statement); err != nil {
			return fmt.Errorf("store: prune: %w", err)
		}
	}
	return nil
}
