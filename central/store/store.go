// Package store is the central server's PostgreSQL access. All SQL lives here.
//
// Tenant isolation: every method that serves a user takes the organisation of
// the authenticated principal and filters by it. A row of another organisation
// is indistinguishable from a missing one.
package store

import (
	"context"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Errors.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
	ErrCursor   = errors.New("invalid cursor")
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store is a pool of connections.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects. The URL may hold a password, so errors never quote it.
func Open(ctx context.Context, url string) (*Store, error) {
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errors.New("store: invalid database URL")
	}
	config.ConnConfig.RuntimeParams["timezone"] = "UTC"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close releases the connections.
func (s *Store) Close() { s.pool.Close() }

// Ping checks the database is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Migrate applies the migrations not yet applied, each in its own transaction.
// Servers starting together take turns.
func (s *Store) Migrate(ctx context.Context) error {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	slices.Sort(names)
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock(hashtext('dsf.migrate'))"); err != nil {
		return fmt.Errorf("store: lock: %w", err)
	}
	// The connection returns to the pool, so the lock must be released.
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock(hashtext('dsf.migrate'))")
	}()
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	var newest string
	if err := conn.QueryRow(ctx, "SELECT coalesce(max(name), '') FROM schema_migrations").Scan(&newest); err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if len(names) > 0 && newest > names[len(names)-1] {
		return fmt.Errorf("store: the database is newer than this server (%s)", newest)
	}
	for _, name := range names {
		var applied bool
		err := conn.QueryRow(ctx, "SELECT exists(SELECT 1 FROM schema_migrations WHERE name = $1)", name).Scan(&applied)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		if applied {
			continue
		}
		script, err := migrations.ReadFile(name)
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
		err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(script)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO schema_migrations (name) VALUES ($1)", name)
			return err
		})
		if err != nil {
			return fmt.Errorf("store: migration %s: %w", name, err)
		}
	}
	return nil
}

// querier is a pool, connection or transaction.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// collect runs a query and scans the rows into structs by column name.
func collect[T any](ctx context.Context, q querier, sql string, args ...any) ([]T, error) {
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByNameLax[T])
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if out == nil {
		out = []T{} // so that JSON says [] and not null
	}
	return out, nil
}

// one is collect for exactly one row.
func one[T any](ctx context.Context, q querier, sql string, args ...any) (T, error) {
	var zero T
	out, err := collect[T](ctx, q, sql, args...)
	switch {
	case err != nil:
		return zero, err
	case len(out) == 0:
		return zero, ErrNotFound
	}
	return out[0], nil
}

// conflict turns a unique violation into ErrConflict.
func conflict(err error) error {
	if pg := new(pgconn.PgError); errors.As(err, &pg) && pg.Code == "23505" {
		return ErrConflict
	}
	return fmt.Errorf("store: %w", err)
}

// affected requires a statement to have changed something.
func affected(tag pgconn.CommandTag, err error) error {
	switch {
	case err != nil:
		return conflict(err)
	case tag.RowsAffected() == 0:
		return ErrNotFound
	}
	return nil
}

// cursor marks a position in a newest-first list.
func cursor(at time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(at.UTC().Format(time.RFC3339Nano) + "|" + id))
}

// parseCursor returns the position, or one before everything for "".
func parseCursor(c string) (time.Time, string, error) {
	if c == "" {
		return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), "", nil
	}
	data, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil || len(data) > 200 {
		return time.Time{}, "", ErrCursor
	}
	text, id, found := strings.Cut(string(data), "|")
	at, err := time.Parse(time.RFC3339Nano, text)
	if !found || err != nil || strings.ContainsRune(id, 0) {
		return time.Time{}, "", ErrCursor
	}
	return at, id, nil
}

// Page is part of a list; Next is empty on the last one.
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next_cursor,omitempty"`
}

// page trims a result fetched with one row more than asked for.
func page[T any](rows []T, limit int, position func(T) (time.Time, string)) Page[T] {
	if len(rows) <= limit {
		return Page[T]{Items: rows}
	}
	at, id := position(rows[limit-1])
	return Page[T]{Items: rows[:limit], Next: cursor(at, id)}
}
