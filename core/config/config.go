// Package config loads and validates the DSF configuration file. The file holds
// no secrets.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"dsf.local/dsf/core/events"
	"dsf.local/dsf/core/logging"
	"dsf.local/dsf/core/security"
)

const (
	maxFileBytes = 64 * 1024
	maxDepth     = 8
	maxResources = 100_000
	maxSets      = 1000
	minDataBytes = 256 * 1024
	maxDataBytes = 1 << 30
)

// Duration is a time.Duration written as a string such as "500ms".
type Duration time.Duration

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return errors.New(`duration must be a string such as "500ms"`)
	}
	parsed, err := time.ParseDuration(text)
	if err != nil {
		return errors.New("invalid duration")
	}
	*d = Duration(parsed)
	return nil
}

// Config is the whole configuration file.
type Config struct {
	ProjectID   string   `json:"project_id"`
	AgentID     string   `json:"agent_id"`
	Environment string   `json:"environment"`
	Logging     Logging  `json:"logging"`
	Events      Events   `json:"events"`
	Registry    Registry `json:"registry"`
	Decoys      Decoys   `json:"decoys"`
	Agent       Agent    `json:"agent"`
	Storage     Storage  `json:"storage"`
	Sync        Sync     `json:"sync"`
}

// Logging configures the structured logger.
type Logging struct {
	Level  string `json:"level"`
	Format string `json:"format"`
}

// Events mirrors events.Limits.
type Events struct {
	QueueSize      int      `json:"queue_size"`
	BatchSize      int      `json:"batch_size"`
	FlushInterval  Duration `json:"flush_interval"`
	DedupWindow    int      `json:"dedup_window"`
	MaxAttempts    int      `json:"max_attempts"`
	RetryBaseDelay Duration `json:"retry_base_delay"`
	RetryMaxDelay  Duration `json:"retry_max_delay"`
	SinkTimeout    Duration `json:"sink_timeout"`
}

// Registry bounds the in-memory registries.
type Registry struct {
	MaxResources int `json:"max_resources"`
	MaxCanaries  int `json:"max_canaries"`
}

// Decoys configures the decoy engine.
type Decoys struct {
	// DataDir is the directory DSF owns. Empty disables the decoy engine.
	DataDir  string `json:"data_dir"`
	MaxBytes int64  `json:"max_bytes"`
	MaxSets  int    `json:"max_sets"`
}

// Agent configures the Local Agent. The agent also needs decoys.data_dir.
type Agent struct {
	// Socket is where integrations connect. Empty means run/agent.sock in the
	// data directory, which only the agent's user can reach.
	Socket string `json:"socket"`
	// SocketMode is "0600" (same user) or "0660" (same group).
	SocketMode string `json:"socket_mode"`
	// Watch turns file monitoring of the decoys on.
	Watch        bool     `json:"watch"`
	PollInterval Duration `json:"poll_interval"` // used where inotify is not
	// FloodWindow is how long repeats of one observation are summarised.
	FloodWindow Duration `json:"flood_window"`
}

// Storage bounds the agent's event queue.
type Storage struct {
	MaxEvents     int      `json:"max_events"`
	MaxBytes      int64    `json:"max_bytes"`
	Retention     Duration `json:"retention"`      // undelivered events
	SentRetention Duration `json:"sent_retention"` // delivered events
}

// Sync configures delivery to the central server. An empty ServerURL keeps the
// agent local.
type Sync struct {
	ServerURL string `json:"server_url"`
	// TokenFile holds the agent's token. The token itself is never part of the
	// configuration.
	TokenFile         string   `json:"token_file"`
	CAFile            string   `json:"ca_file"` // empty means the system roots
	Interval          Duration `json:"interval"`
	BatchSize         int      `json:"batch_size"`
	Timeout           Duration `json:"timeout"`
	RetryBaseDelay    Duration `json:"retry_base_delay"`
	RetryMaxDelay     Duration `json:"retry_max_delay"`
	HeartbeatInterval Duration `json:"heartbeat_interval"`
}

// SocketPermissions returns the parsed socket mode.
func (a Agent) SocketPermissions() os.FileMode {
	if a.SocketMode == "0660" {
		return 0o660
	}
	return 0o600
}

// Default returns the settings used for anything a file leaves out. It has no
// project or agent identity, so it does not validate on its own.
func Default() Config {
	limits := events.DefaultLimits()
	return Config{
		Environment: "development",
		Logging:     Logging{Level: "info", Format: logging.FormatJSON},
		Events: Events{
			QueueSize:      limits.QueueSize,
			BatchSize:      limits.BatchSize,
			FlushInterval:  Duration(limits.FlushInterval),
			DedupWindow:    limits.DedupWindow,
			MaxAttempts:    limits.MaxAttempts,
			RetryBaseDelay: Duration(limits.RetryBaseDelay),
			RetryMaxDelay:  Duration(limits.RetryMaxDelay),
			SinkTimeout:    Duration(limits.SinkTimeout),
		},
		Registry: Registry{MaxResources: 10_000, MaxCanaries: 10_000},
		Decoys:   Decoys{MaxBytes: 16 << 20, MaxSets: 64},
		Agent: Agent{SocketMode: "0600", Watch: true,
			PollInterval: Duration(30 * time.Second), FloodWindow: Duration(time.Minute)},
		Storage: Storage{MaxEvents: 50_000, MaxBytes: 64 << 20,
			Retention: Duration(7 * 24 * time.Hour), SentRetention: Duration(24 * time.Hour)},
		Sync: Sync{Interval: Duration(5 * time.Second), BatchSize: 100, Timeout: Duration(15 * time.Second),
			RetryBaseDelay: Duration(time.Second), RetryMaxDelay: Duration(5 * time.Minute),
			HeartbeatInterval: Duration(time.Minute)},
	}
}

// Load reads and validates a configuration file.
func Load(path string) (Config, error) {
	// Checked before opening: opening a named pipe would block.
	info, err := os.Stat(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Config{}, errors.New("config: not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	defer file.Close() // read-only: nothing can be lost on close
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	return Parse(data)
}

// Parse decodes a configuration over the defaults and validates it. Unknown
// fields are errors, so that a misspelled setting is not silently ignored.
func Parse(data []byte) (Config, error) {
	if err := security.CheckJSON(data, maxFileBytes, maxDepth); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	config := Default()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

// Validate checks every setting.
func (c Config) Validate() error {
	if !security.ValidIdentifier(c.ProjectID) {
		return errors.New("config: project_id is missing or invalid")
	}
	if !security.ValidIdentifier(c.AgentID) {
		return errors.New("config: agent_id is missing or invalid")
	}
	if !security.ValidIdentifier(c.Environment) {
		return errors.New("config: environment is invalid")
	}
	if _, err := logging.ParseLevel(c.Logging.Level); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if c.Logging.Format != logging.FormatJSON && c.Logging.Format != logging.FormatText {
		return errors.New("config: logging.format must be json or text")
	}
	if err := c.EventLimits().Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if c.Registry.MaxResources < 1 || c.Registry.MaxResources > maxResources {
		return fmt.Errorf("config: registry.max_resources must be between 1 and %d", maxResources)
	}
	if c.Registry.MaxCanaries < 1 || c.Registry.MaxCanaries > maxResources {
		return fmt.Errorf("config: registry.max_canaries must be between 1 and %d", maxResources)
	}
	if d := c.Decoys.DataDir; d != "" && (!filepath.IsAbs(d) || filepath.Clean(d) != d) {
		return errors.New("config: decoys.data_dir must be an absolute, clean path")
	}
	if c.Decoys.MaxBytes < minDataBytes || c.Decoys.MaxBytes > maxDataBytes {
		return fmt.Errorf("config: decoys.max_bytes must be between %d and %d", minDataBytes, maxDataBytes)
	}
	if c.Decoys.MaxSets < 1 || c.Decoys.MaxSets > maxSets {
		return fmt.Errorf("config: decoys.max_sets must be between 1 and %d", maxSets)
	}
	if err := c.validateAgent(); err != nil {
		return err
	}
	if err := c.validateStorage(); err != nil {
		return err
	}
	return c.validateSync()
}

// maxSocketPath is the shortest limit among supported platforms.
const maxSocketPath = 103

func (c Config) validateAgent() error {
	a := c.Agent
	if s := a.Socket; s != "" && (!cleanAbsolute(s) || len(s) > maxSocketPath) {
		return fmt.Errorf("config: agent.socket must be an absolute, clean path of at most %d bytes", maxSocketPath)
	}
	if a.SocketMode != "0600" && a.SocketMode != "0660" {
		return errors.New(`config: agent.socket_mode must be "0600" or "0660"`)
	}
	// The default socket sits in a directory only its owner can enter.
	if a.SocketMode == "0660" && a.Socket == "" {
		return errors.New(`config: agent.socket_mode "0660" needs agent.socket in a directory the group can enter`)
	}
	if !between(a.PollInterval, time.Second, time.Hour) {
		return errors.New("config: agent.poll_interval must be between 1s and 1h")
	}
	if !between(a.FloodWindow, time.Second, time.Hour) {
		return errors.New("config: agent.flood_window must be between 1s and 1h")
	}
	return nil
}

func (c Config) validateStorage() error {
	s := c.Storage
	switch {
	case s.MaxEvents < 100 || s.MaxEvents > 1_000_000:
		return errors.New("config: storage.max_events must be between 100 and 1000000")
	case s.MaxBytes < 1<<20 || s.MaxBytes > 4<<30:
		return errors.New("config: storage.max_bytes must be between 1 MiB and 4 GiB")
	case !between(s.Retention, time.Minute, 366*24*time.Hour):
		return errors.New("config: storage.retention must be between 1m and 8784h")
	case !between(s.SentRetention, 0, time.Duration(s.Retention)):
		return errors.New("config: storage.sent_retention must be between 0s and storage.retention")
	}
	return nil
}

func (c Config) validateSync() error {
	s := c.Sync
	switch {
	case !between(s.Interval, 100*time.Millisecond, time.Hour):
		return errors.New("config: sync.interval must be between 100ms and 1h")
	case s.BatchSize < 1 || s.BatchSize > 500:
		return errors.New("config: sync.batch_size must be between 1 and 500")
	case !between(s.Timeout, time.Second, 5*time.Minute):
		return errors.New("config: sync.timeout must be between 1s and 5m")
	case !between(s.RetryBaseDelay, 100*time.Millisecond, time.Hour) ||
		!between(s.RetryMaxDelay, time.Duration(s.RetryBaseDelay), time.Hour):
		return errors.New("config: sync retry delays must satisfy 100ms <= base <= max <= 1h")
	case !between(s.HeartbeatInterval, time.Second, time.Hour):
		return errors.New("config: sync.heartbeat_interval must be between 1s and 1h")
	case s.CAFile != "" && !cleanAbsolute(s.CAFile):
		return errors.New("config: sync.ca_file must be an absolute, clean path")
	}
	if s.ServerURL == "" {
		return nil
	}
	if !cleanAbsolute(s.TokenFile) {
		return errors.New("config: sync.token_file must be an absolute, clean path")
	}
	// The URL is not echoed: a mistaken one may hold a password.
	u, err := url.Parse(s.ServerURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: sync.server_url must be a plain https URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return errors.New("config: sync.server_url must use https (http only to a loopback address)")
	}
	return nil
}

func cleanAbsolute(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p
}

func between(d Duration, low, high time.Duration) bool {
	return time.Duration(d) >= low && time.Duration(d) <= high
}

// isLoopback accepts literal addresses only: a name could resolve anywhere.
func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// EventLimits converts the events section for the engine.
func (c Config) EventLimits() events.Limits {
	return events.Limits{
		QueueSize:      c.Events.QueueSize,
		BatchSize:      c.Events.BatchSize,
		FlushInterval:  time.Duration(c.Events.FlushInterval),
		DedupWindow:    c.Events.DedupWindow,
		MaxAttempts:    c.Events.MaxAttempts,
		RetryBaseDelay: time.Duration(c.Events.RetryBaseDelay),
		RetryMaxDelay:  time.Duration(c.Events.RetryMaxDelay),
		SinkTimeout:    time.Duration(c.Events.SinkTimeout),
	}
}
