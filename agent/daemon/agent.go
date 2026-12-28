// Package daemon is the Local Agent: it hosts the core and the decoy engine,
// watches the decoys, serves integrations over local sockets and delivers
// events to the central server when one is configured.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"dsf.local/dsf/agent/filesystem"
	"dsf.local/dsf/agent/storage"
	"dsf.local/dsf/agent/syncer"
	"dsf.local/dsf/core/config"
	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/datadir"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/events"
	"dsf.local/dsf/core/interaction"
	"dsf.local/dsf/decoys/engine"
)

// Version of the agent.
const Version = "1.0.0-rc.1"

// Socket file names inside the run directory.
const (
	IntegrationSocket = "agent.sock"
	AdminSocket       = "admin.sock"
)

const (
	purgeInterval   = time.Minute
	shutdownTimeout = 10 * time.Second
)

// Agent is a running Local Agent. Create it with Start and end it with Close.
type Agent struct {
	config    config.Config
	log       *slog.Logger
	dir       *datadir.Dir
	store     *storage.Store
	events    *events.Engine
	decoys    *engine.Engine
	resources *decoys.Registry
	canaries  *credentials.Registry
	recorder  *interaction.Recorder
	watcher   interaction.Watcher // nil when watching is off or impossible
	limiter   *filesystem.Limiter
	syncer    *syncer.Syncer // nil without a server

	servers []*http.Server
	cancel  context.CancelFunc
	running sync.WaitGroup
	problem problems
	closing sync.Once
	// declaring serialises registration of application resources.
	declaring sync.Mutex
}

// problems are conditions that health reports until restart.
type problems struct {
	mu   sync.Mutex
	list []string
	seen map[string]bool
}

func (p *problems) add(text string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen[text] || len(p.list) >= 32 {
		return false
	}
	if p.seen == nil {
		p.seen = make(map[string]bool)
	}
	p.seen[text] = true
	p.list = append(p.list, text)
	return true
}

func (p *problems) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.list...)
}

// Start opens the data directory, restores what an earlier run left and begins
// watching and serving. Only a failure that leaves the agent unable to record
// is fatal; lesser ones appear in Health.
func Start(cfg config.Config, log *slog.Logger) (agent *Agent, err error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("agent: %w", err)
	}
	if cfg.Decoys.DataDir == "" {
		return nil, errors.New("agent: decoys.data_dir is required")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	a := &Agent{config: cfg, log: log}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	defer func() {
		if err != nil {
			err = errors.Join(err, a.Close())
			agent = nil
		}
	}()

	if a.dir, err = datadir.Open(cfg.Decoys.DataDir); err != nil {
		return nil, err
	}
	stateDir, err := a.dir.Private(datadir.StateDir)
	if err != nil {
		return nil, err
	}
	// The database lock also ensures there is one agent only, so it comes
	// before anything touches sockets or decoys.
	a.store, err = storage.Open(stateDir, storage.Options{
		MaxEvents: cfg.Storage.MaxEvents, MaxBytes: cfg.Storage.MaxBytes,
		Retention:     time.Duration(cfg.Storage.Retention),
		SentRetention: time.Duration(cfg.Storage.SentRetention),
	})
	if err != nil {
		return nil, err
	}
	if a.store.Recovered {
		a.problem.add("the event database was damaged and has been replaced; see state/" + storage.FileName + ".damaged")
		log.Error("damaged event database set aside")
	}

	resources, err := decoys.NewRegistry(cfg.Registry.MaxResources)
	if err != nil {
		return nil, err
	}
	a.resources = resources
	if a.canaries, err = credentials.NewRegistry(cfg.Registry.MaxCanaries); err != nil {
		return nil, err
	}
	a.events, err = events.NewEngine(events.Options{
		ProjectID: cfg.ProjectID, AgentID: cfg.AgentID, Environment: cfg.Environment,
		Limits: cfg.EventLimits(), Resources: resources, Logger: log,
	}, a.store)
	if err != nil {
		return nil, err
	}
	if a.recorder, err = interaction.NewRecorder(cfg.ProjectID, a.events, resources, a.canaries); err != nil {
		return nil, err
	}
	a.decoys, err = engine.New(engine.Options{ProjectID: cfg.ProjectID, Dir: a.dir, Resources: resources,
		Canaries: a.canaries, MaxSets: cfg.Decoys.MaxSets, MaxBytes: cfg.Decoys.MaxBytes})
	if err != nil {
		return nil, err
	}
	if _, err := a.decoys.Load(); err != nil {
		a.problem.add("some decoy sets could not be restored")
		log.Error("restoring decoy sets", "error", err)
	}

	declared, err := a.store.Resources(ctx, cfg.ProjectID)
	if err != nil {
		return nil, err
	}
	for _, r := range declared {
		if err := resources.Restore(r); err != nil {
			a.problem.add("some declared resources could not be restored")
			log.Error("restoring a declared resource", "resource_id", r.ID, "error", err)
		}
	}

	a.limiter = filesystem.NewLimiter(time.Duration(cfg.Agent.FloodWindow), a.observe)
	// Changes made while the agent was down are found by reading the files,
	// which must happen before they are watched.
	a.verify()
	a.startWatching(ctx)

	if cfg.Sync.ServerURL != "" {
		if err = a.startSyncing(ctx); err != nil {
			return nil, err
		}
	}
	a.run(func() { a.maintain(ctx) })
	if err = a.serve(); err != nil {
		return nil, err
	}
	log.Info("agent started", "version", Version, "project_id", cfg.ProjectID, "agent_id", cfg.AgentID)
	return a, nil
}

func (a *Agent) run(task func()) {
	a.running.Add(1)
	go func() {
		defer a.running.Done()
		task()
	}()
}

// observe turns one collector observation into an event.
func (a *Agent) observe(o interaction.Observation) {
	if err := a.recorder.Observe(o); err != nil {
		a.log.Debug("observation not recorded", "error", err)
	}
}

// verify reports what happened to active sets while nothing was watching. It
// says so again at each start until the set is retired.
func (a *Agent) verify() {
	for _, set := range a.decoys.Sets() {
		if set.Status != decoys.StatusActive {
			continue
		}
		findings, err := a.decoys.Verify(set.SetID)
		if err != nil {
			a.problem.add("some decoys could not be verified")
			a.log.Error("verifying decoys", "set_id", set.SetID, "error", err)
		}
		for _, f := range findings {
			a.observe(interaction.Observation{
				Origin:     interaction.Origin{Integration: "agent", Process: "startup-verification"},
				ResourceID: f.ResourceID, Action: f.Action,
			})
		}
	}
}

// targets lists every decoy file. Those of retired sets are still evidence, but
// the operator may remove them, so only the ones still there are listed.
func (a *Agent) targets() []interaction.Target {
	var targets []interaction.Target
	for _, set := range a.decoys.Sets() {
		for _, f := range set.Files {
			if _, err := a.dir.Stat(f.Resource.Name); err != nil && set.Status != decoys.StatusActive {
				continue
			}
			targets = append(targets, interaction.Target{ResourceID: f.Resource.ID, Path: f.Resource.Name})
		}
	}
	return targets
}

func (a *Agent) startWatching(ctx context.Context) {
	if !a.config.Agent.Watch {
		a.coverage(interaction.Capabilities{Mechanism: "disabled"})
		return
	}
	interval := time.Duration(a.config.Agent.PollInterval)
	watcher, err := filesystem.New(a.dir, interval, a.coverageLost)
	if err != nil {
		a.log.Warn("platform file watcher unavailable", "error", err)
		a.coverageLost("platform file watcher unavailable, polling instead")
		watcher = filesystem.NewPoller(a.dir, interval)
	}
	a.watcher = watcher
	a.watch()
	a.coverage(watcher.Capabilities())
	a.run(func() {
		err := watcher.Run(ctx, func(o interaction.Observation) { a.limiter.Observe(o) })
		if err != nil {
			a.log.Error("file watcher stopped", "error", err)
			a.coverageLost("file watcher stopped")
		}
	})
}

// watch adds any new decoys to the watcher.
func (a *Agent) watch() {
	if a.watcher == nil {
		return
	}
	if err := a.watcher.Add(a.targets()); err != nil {
		a.log.Error("watching decoys", "error", err)
		a.coverageLost("some decoys are not watched")
	}
}

func (a *Agent) coverage(c interaction.Capabilities) {
	if err := a.recorder.Coverage(c, interaction.Origin{Integration: "agent"}); err != nil {
		a.log.Warn("coverage not recorded", "error", err)
	}
}

// coverageLost records, once per reason, that observations are missing.
func (a *Agent) coverageLost(reason string) {
	if a.problem.add("monitoring: " + reason) {
		a.log.Warn("monitoring coverage lost", "reason", reason)
		a.emit(contracts.MonitoringCoverageUnavailable, contracts.SeverityMedium, map[string]any{"mechanism": reason})
	}
}

func (a *Agent) emit(eventType contracts.EventType, severity contracts.Severity, metadata map[string]any) {
	_, err := a.events.Emit(events.Draft{EventType: eventType, Severity: severity,
		Source: contracts.Source{Integration: "agent"}, Metadata: metadata})
	if err != nil {
		a.log.Warn("agent event not recorded", "event_type", string(eventType), "error", err)
	}
}

func (a *Agent) startSyncing(ctx context.Context) error {
	s := a.config.Sync
	client, err := syncer.New(syncer.Options{
		ServerURL: s.ServerURL, TokenFile: s.TokenFile, CAFile: s.CAFile,
		ProjectID: a.config.ProjectID, AgentID: a.config.AgentID, Version: Version,
		Interval: time.Duration(s.Interval), Timeout: time.Duration(s.Timeout),
		RetryBaseDelay: time.Duration(s.RetryBaseDelay), RetryMaxDelay: time.Duration(s.RetryMaxDelay),
		Heartbeat: time.Duration(s.HeartbeatInterval), BatchSize: s.BatchSize,
		Queue: a.store, Logger: a.log, Report: a.report,
		Changed: func(failure syncer.Failure) {
			if failure == syncer.FailureNone {
				a.emit(contracts.AgentConnected, contracts.SeverityInfo, nil)
				return
			}
			a.emit(contracts.AgentSyncFailed, contracts.SeverityMedium, map[string]any{"reason": string(failure)})
		},
	})
	if err != nil {
		return err
	}
	a.syncer = client
	a.run(func() { client.Run(ctx) })
	return nil
}

// maintain reports finished bursts and enforces retention.
func (a *Agent) maintain(ctx context.Context) {
	flush := time.NewTicker(min(time.Duration(a.config.Agent.FloodWindow), time.Second))
	defer flush.Stop()
	purge := time.NewTicker(purgeInterval)
	defer purge.Stop()
	a.purge(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-flush.C:
			a.limiter.Flush(false)
		case <-purge.C:
			a.purge(ctx)
		}
	}
}

func (a *Agent) purge(ctx context.Context) {
	if err := a.store.Purge(ctx); err != nil && ctx.Err() == nil {
		a.log.Error("enforcing retention", "error", err)
	}
}

// socketPaths returns where integrations and the operator connect.
func socketPaths(cfg config.Config) (integration, admin string) {
	run := filepath.Join(cfg.Decoys.DataDir, datadir.RunDir)
	integration = cfg.Agent.Socket
	if integration == "" {
		integration = filepath.Join(run, IntegrationSocket)
	}
	return integration, filepath.Join(run, AdminSocket)
}

// AdminSocketPath is where the command line reaches a running agent.
func AdminSocketPath(cfg config.Config) string {
	_, admin := socketPaths(cfg)
	return admin
}

func (a *Agent) serve() error {
	if _, err := a.dir.Private(datadir.RunDir); err != nil {
		return err
	}
	integration, admin := socketPaths(a.config)
	for _, s := range []struct {
		path    string
		mode    os.FileMode
		handler http.Handler
	}{
		{integration, a.config.Agent.SocketPermissions(), a.integrationAPI()},
		{admin, 0o600, a.adminAPI()},
	} {
		listener, err := listen(s.path, s.mode)
		if err != nil {
			return err
		}
		server := &http.Server{
			Handler:           s.handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
			ErrorLog:          slog.NewLogLogger(a.log.Handler(), slog.LevelDebug),
		}
		a.servers = append(a.servers, server)
		a.run(func() {
			if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.log.Error("local API stopped", "error", err)
				a.problem.add("local API stopped")
			}
		})
	}
	return nil
}

// listen creates a Unix socket. A socket left by a killed agent is removed, but
// nothing else is: the path comes from the configuration and may be mistaken.
func listen(path string, mode os.FileMode) (net.Listener, error) {
	if len(path) > 103 {
		return nil, errors.New("agent: socket path is longer than 103 bytes; set agent.socket or use a shorter data_dir")
	}
	// Somebody who can write to the directory could put their own file in the
	// socket's place.
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("agent: socket directory: %w", err)
	}
	if runtime.GOOS != "windows" && parent.Mode().Perm()&0o002 != 0 {
		return nil, fmt.Errorf("agent: socket directory %s is writable by everyone", filepath.Dir(path))
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("agent: socket: %w", err)
	case runtime.GOOS != "windows" && info.Mode()&fs.ModeSocket == 0:
		return nil, fmt.Errorf("agent: %s exists and is not a socket", path)
	default:
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			return nil, errors.Join(fmt.Errorf("agent: something is already listening on %s", path), conn.Close())
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("agent: remove stale socket: %w", err)
		}
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("agent: listen: %w", err)
	}
	if err := os.Chmod(path, mode); err != nil && runtime.GOOS != "windows" {
		return nil, errors.Join(fmt.Errorf("agent: socket permissions: %w", err), listener.Close())
	}
	return listener, nil
}

// Close stops the agent, keeping what it has recorded. It is safe on an agent
// that only partly started, and calls after the first do nothing.
func (a *Agent) Close() (err error) {
	a.closing.Do(func() { err = a.shutdown() })
	return err
}

func (a *Agent) shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	var failures []error
	// Stop taking input first.
	for _, server := range a.servers {
		if err := server.Shutdown(ctx); err != nil {
			failures = append(failures, server.Close())
		}
	}
	a.cancel()
	a.running.Wait()
	if a.watcher != nil {
		failures = append(failures, a.watcher.Close())
	}
	// Then write out what is still in memory.
	if a.limiter != nil {
		a.limiter.Flush(true)
	}
	if a.events != nil {
		if a.syncer != nil && a.syncer.Status().Connected {
			a.emit(contracts.AgentDisconnected, contracts.SeverityInfo, map[string]any{"reason": "shutdown"})
		}
		failures = append(failures, a.events.Close(ctx))
	}
	if a.store != nil {
		failures = append(failures, a.store.Close())
	}
	if a.dir != nil {
		failures = append(failures, a.dir.Close())
	}
	return errors.Join(failures...)
}

type inventoryDecoy struct {
	ResourceID string        `json:"resource_id"`
	SetID      string        `json:"set_id,omitempty"`
	Kind       decoys.Kind   `json:"kind"`
	Name       string        `json:"name"`
	Status     decoys.Status `json:"status"`
}

type inventoryCanary struct {
	ID         string             `json:"id"`
	SetID      string             `json:"set_id,omitempty"`
	ResourceID string             `json:"resource_id,omitempty"`
	Type       credentials.Type   `json:"type"`
	Status     credentials.Status `json:"status"`
}

type inventory struct {
	Decoys   []inventoryDecoy  `json:"decoys"`
	Canaries []inventoryCanary `json:"canaries"`
}

// report is what a heartbeat tells the server. It holds identifiers and state,
// never a canary's value or fingerprint.
func (a *Agent) report(ctx context.Context) (health, list any) {
	sets := make(map[string]string) // resource or canary ID to set ID
	for _, set := range a.decoys.Sets() {
		for _, f := range set.Files {
			sets[f.Resource.ID] = set.SetID
		}
		for _, c := range set.Canaries {
			sets[c.ID] = set.SetID
		}
	}
	out := inventory{Decoys: []inventoryDecoy{}, Canaries: []inventoryCanary{}}
	for _, r := range a.resources.List(a.config.ProjectID) {
		out.Decoys = append(out.Decoys, inventoryDecoy{r.ID, sets[r.ID], r.Kind, r.Name, r.Status})
	}
	for _, c := range a.canaries.List(a.config.ProjectID) {
		out.Canaries = append(out.Canaries, inventoryCanary{c.ID, sets[c.ID], c.ResourceID, c.Type, c.Status})
	}
	return a.Health(ctx), out
}

// changedInventory tells the server soon.
func (a *Agent) changedInventory() {
	if a.syncer != nil {
		a.syncer.Beat()
	}
}
