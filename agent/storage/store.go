// Package storage is the agent's durable event queue, one SQLite database.
//
// The database is opened with an exclusive lock, so it also guarantees that a
// data directory has one agent only.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"modernc.org/sqlite"
	lib "modernc.org/sqlite/lib"

	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/events"
)

// FileName is the database file inside the state directory.
const FileName = "dsf.db"

const (
	schemaVersion = 1
	pageSize      = 4096

	statePending  = 0
	stateSent     = 1
	stateRejected = 2
)

// Errors returned by this package.
var (
	ErrLocked = errors.New("storage: the database is in use by another agent")
	ErrNewer  = errors.New("storage: the database was written by a newer version")
)

// Options bounds the queue.
type Options struct {
	MaxEvents     int
	MaxBytes      int64 // of stored event bodies
	Retention     time.Duration
	SentRetention time.Duration
	Now           func() time.Time
}

// Outcome is what happened to one added record.
type Outcome int

// Outcomes of Add.
const (
	Stored    Outcome = iota
	Duplicate         // already queued or recently delivered
	Full              // dropped: nothing of lower value could make room
)

// Item is a queued event, encoded as it will be sent.
type Item struct {
	Seq     int64
	EventID string
	Body    json.RawMessage
}

// Stats describes the queue. The drop counters survive restarts.
type Stats struct {
	Pending  int   `json:"pending"`
	Sent     int   `json:"sent"`
	Rejected int   `json:"rejected"`
	Bytes    int64 `json:"bytes"`

	DroppedFull    int64 `json:"dropped_full"`    // never stored, the queue was full
	DroppedEvicted int64 `json:"dropped_evicted"` // undelivered, removed to make room for more severe ones
	DroppedExpired int64 `json:"dropped_expired"` // undelivered, older than the retention period
}

// Store is safe for concurrent use.
type Store struct {
	options Options
	db      *sql.DB
	// Recovered is set when a damaged database was set aside at Open.
	Recovered bool

	mu    sync.Mutex // serialises writes and guards the totals
	count int
	bytes int64
}

// Open opens or creates the queue in dir, which must be private to the agent.
// A damaged database is renamed with the suffix ".damaged" and replaced, so
// that monitoring goes on and the evidence remains.
func Open(dir string, options Options) (*Store, error) {
	if options.MaxEvents < 1 || options.MaxBytes < 1 || options.Retention <= 0 {
		return nil, errors.New("storage: limits must be positive")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	name := filepath.Join(dir, FileName)
	s, err := open(name, options)
	if err == nil || !damaged(err) {
		return s, err
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if rerr := os.Rename(name+suffix, name+".damaged"+suffix); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return nil, errors.Join(err, fmt.Errorf("storage: set aside damaged database: %w", rerr))
		}
	}
	if s, err = open(name, options); err != nil {
		return nil, err
	}
	s.Recovered = true
	return s, nil
}

var errQuickCheck = errors.New("storage: integrity check failed")

func damaged(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		code := se.Code() & 0xff
		return code == lib.SQLITE_CORRUPT || code == lib.SQLITE_NOTADB
	}
	return errors.Is(err, errQuickCheck)
}

func open(name string, options Options) (*Store, error) {
	// Created here so that SQLite, which copies the mode to its other files,
	// never makes them readable by others.
	file, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	switch {
	case err == nil:
		if err := file.Close(); err != nil {
			return nil, fmt.Errorf("storage: create: %w", err)
		}
	case !errors.Is(err, fs.ErrExist):
		return nil, fmt.Errorf("storage: create: %w", err)
	}
	info, err := os.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("storage: the database is not a regular file")
	}

	// The page limit is a backstop for the disk quota; indexes and free pages
	// need room beyond the bodies.
	maxPages := (2*options.MaxBytes + 8<<20) / pageSize
	query := url.Values{"_txlock": {"immediate"}, "_pragma": {
		"busy_timeout(1000)",
		"locking_mode(EXCLUSIVE)",
		"journal_mode(WAL)",
		"synchronous(FULL)",
		"journal_size_limit(4194304)",
		"max_page_count(" + strconv.FormatInt(maxPages, 10) + ")",
	}}
	path := filepath.ToSlash(name)
	if path[0] != '/' { // Windows drive letter
		path = "/" + path
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: query.Encode()}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("storage: open: %w", err)
	}
	// One connection: it holds the exclusive lock.
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	s := &Store{options: options, db: db}
	if err := s.prepare(); err != nil {
		var se *sqlite.Error
		if errors.As(err, &se) && se.Code()&0xff == lib.SQLITE_BUSY {
			err = ErrLocked
		}
		return nil, errors.Join(err, db.Close())
	}
	return s, nil
}

func (s *Store) prepare() error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("storage: read version: %w", err)
	}
	if version > schemaVersion {
		return ErrNewer
	}
	var check string
	if err := s.db.QueryRow("PRAGMA quick_check(1)").Scan(&check); err != nil {
		return fmt.Errorf("storage: check: %w", err)
	}
	if check != "ok" {
		return errQuickCheck
	}
	// Writing takes the exclusive lock now, not at the first event.
	err := s.transaction(context.Background(), func(tx *sql.Tx) error {
		for _, statement := range []string{
			`CREATE TABLE IF NOT EXISTS events (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				project_id TEXT NOT NULL,
				event_id TEXT NOT NULL,
				priority INTEGER NOT NULL,
				state INTEGER NOT NULL,
				created INTEGER NOT NULL,
				updated INTEGER NOT NULL,
				body BLOB NOT NULL,
				UNIQUE (project_id, event_id))`,
			`CREATE INDEX IF NOT EXISTS events_by_state ON events (state, seq)`,
			`CREATE INDEX IF NOT EXISTS events_by_value ON events (state, priority, seq)`,
			`CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS resources (
				id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, created INTEGER NOT NULL)`,
			fmt.Sprintf("PRAGMA user_version = %d", schemaVersion),
		} {
			if _, err := tx.Exec(statement); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("storage: create schema: %w", err)
	}
	return s.db.QueryRow("SELECT count(*), coalesce(sum(length(body)), 0) FROM events").Scan(&s.count, &s.bytes)
}

// Close releases the database.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) transaction(ctx context.Context, do func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := do(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

func priority(severity contracts.Severity) int {
	switch severity {
	case contracts.SeverityCritical:
		return 4
	case contracts.SeverityHigh:
		return 3
	case contracts.SeverityMedium:
		return 2
	case contracts.SeverityLow:
		return 1
	}
	return 0
}

func count(tx *sql.Tx, name string, n int64) error {
	if n == 0 {
		return nil
	}
	_, err := tx.Exec(`INSERT INTO counters (name, value) VALUES (?, ?)
		ON CONFLICT (name) DO UPDATE SET value = value + excluded.value`, name, n)
	return err
}

// Add stores records durably: they are on disk when it returns. Either all
// outcomes apply or, with an error, nothing changed.
func (s *Store) Add(ctx context.Context, records []events.Record) ([]Outcome, error) {
	bodies := make([][]byte, len(records))
	for i := range records {
		body, err := json.Marshal(records[i])
		if err != nil {
			return nil, fmt.Errorf("storage: encode: %w", err)
		}
		bodies[i] = body
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	outcomes := make([]Outcome, len(records))
	rows, size := s.count, s.bytes
	now := s.options.Now().UnixMilli()

	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var full, evicted int64
		for i, record := range records {
			event := record.Event
			var exists int
			err := tx.QueryRow("SELECT 1 FROM events WHERE project_id = ? AND event_id = ?",
				event.ProjectID, event.EventID).Scan(&exists)
			if err == nil {
				outcomes[i] = Duplicate
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			level, length := priority(event.Severity), int64(len(bodies[i]))
			for rows >= s.options.MaxEvents || size+length > s.options.MaxBytes {
				// Delivered events go first, then the least severe and oldest.
				var freed int64
				var state int
				err := tx.QueryRow(`DELETE FROM events WHERE seq = coalesce(
					(SELECT seq FROM events WHERE state <> 0 ORDER BY state, seq LIMIT 1),
					(SELECT seq FROM events WHERE state = 0 AND priority < ? ORDER BY priority, seq LIMIT 1))
					RETURNING length(body), state`, level).Scan(&freed, &state)
				if errors.Is(err, sql.ErrNoRows) {
					break
				}
				if err != nil {
					return err
				}
				rows, size = rows-1, size-freed
				if state == statePending {
					evicted++
				}
			}
			if rows >= s.options.MaxEvents || size+length > s.options.MaxBytes {
				outcomes[i] = Full
				full++
				continue
			}
			if _, err := tx.Exec(`INSERT INTO events (project_id, event_id, priority, state, created, updated, body)
				VALUES (?, ?, ?, 0, ?, ?, ?)`, event.ProjectID, event.EventID, level, now, now, bodies[i]); err != nil {
				return err
			}
			outcomes[i] = Stored
			rows, size = rows+1, size+length
		}
		return errors.Join(count(tx, "full", full), count(tx, "evicted", evicted))
	})
	if err != nil {
		return nil, fmt.Errorf("storage: add: %w", err)
	}
	s.count, s.bytes = rows, size
	return outcomes, nil
}

// Write implements events.Sink. Events that do not fit are counted in Stats,
// not reported as errors: retrying would not make room.
func (s *Store) Write(ctx context.Context, batch []events.Record) error {
	_, err := s.Add(ctx, batch)
	return err
}

// Pending returns up to limit undelivered events, oldest first, whose bodies
// total at most maxBytes (but always at least one).
func (s *Store) Pending(ctx context.Context, limit int, maxBytes int) ([]Item, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT seq, event_id, body FROM events WHERE state = 0 ORDER BY seq LIMIT ?", limit)
	if err != nil {
		return nil, fmt.Errorf("storage: pending: %w", err)
	}
	defer rows.Close() // rows.Err below reports what matters
	var items []Item
	var total int
	for rows.Next() {
		var item Item
		var body []byte
		if err := rows.Scan(&item.Seq, &item.EventID, &body); err != nil {
			return nil, fmt.Errorf("storage: pending: %w", err)
		}
		if total += len(body); total > maxBytes && len(items) > 0 {
			break
		}
		item.Body = body
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: pending: %w", err)
	}
	return items, nil
}

// Settle records the result of a delivery.
func (s *Store) Settle(ctx context.Context, sent, rejected []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.options.Now().UnixMilli()
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		for state, list := range map[int][]int64{stateSent: sent, stateRejected: rejected} {
			for _, seq := range list {
				if _, err := tx.Exec("UPDATE events SET state = ?, updated = ? WHERE seq = ?", state, now, seq); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("storage: settle: %w", err)
	}
	return nil
}

// Purge enforces the retention periods.
func (s *Store) Purge(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.options.Now()
	old, delivered := now.Add(-s.options.Retention).UnixMilli(), now.Add(-s.options.SentRetention).UnixMilli()
	var rows int
	var size int64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		result, err := tx.Exec("DELETE FROM events WHERE state = 0 AND created < ?", old)
		if err != nil {
			return err
		}
		expired, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM events WHERE (state = 1 AND updated <= ?) OR (state = 2 AND updated < ?)",
			delivered, old); err != nil {
			return err
		}
		if err := count(tx, "expired", expired); err != nil {
			return err
		}
		return tx.QueryRow("SELECT count(*), coalesce(sum(length(body)), 0) FROM events").Scan(&rows, &size)
	})
	if err != nil {
		return fmt.Errorf("storage: purge: %w", err)
	}
	s.count, s.bytes = rows, size
	return nil
}

// Stats returns a snapshot of the queue.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Stats{Bytes: s.bytes}
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM events WHERE state = 0),
		(SELECT count(*) FROM events WHERE state = 1),
		(SELECT count(*) FROM events WHERE state = 2),
		coalesce((SELECT value FROM counters WHERE name = 'full'), 0),
		coalesce((SELECT value FROM counters WHERE name = 'evicted'), 0),
		coalesce((SELECT value FROM counters WHERE name = 'expired'), 0)`).Scan(
		&out.Pending, &out.Sent, &out.Rejected, &out.DroppedFull, &out.DroppedEvicted, &out.DroppedExpired)
	if err != nil {
		return Stats{}, fmt.Errorf("storage: stats: %w", err)
	}
	return out, nil
}

// SaveResource records a decoy an application declared. Saving it again changes
// nothing. The caller bounds how many there are.
func (s *Store) SaveResource(ctx context.Context, r decoys.Resource) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, "INSERT OR IGNORE INTO resources (id, kind, name, created) VALUES (?, ?, ?, ?)",
		r.ID, string(r.Kind), r.Name, r.CreatedAt.UnixMilli())
	if err != nil {
		return fmt.Errorf("storage: save resource: %w", err)
	}
	return nil
}

// Resources returns the declared decoys of one project.
func (s *Store) Resources(ctx context.Context, projectID string) ([]decoys.Resource, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, kind, name, created FROM resources ORDER BY created, id")
	if err != nil {
		return nil, fmt.Errorf("storage: resources: %w", err)
	}
	defer rows.Close() // rows.Err below reports what matters
	var out []decoys.Resource
	for rows.Next() {
		var r decoys.Resource
		var created int64
		if err := rows.Scan(&r.ID, &r.Kind, &r.Name, &created); err != nil {
			return nil, fmt.Errorf("storage: resources: %w", err)
		}
		r.ProjectID, r.Status = projectID, decoys.StatusActive
		r.CreatedAt = time.UnixMilli(created).UTC()
		r.UpdatedAt = r.CreatedAt
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("storage: resources: %w", err)
	}
	return out, nil
}
