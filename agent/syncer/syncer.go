// Package syncer delivers queued events to the central server. Delivery is at
// least once: the server must ignore an event ID it has already accepted.
//
// The protocol is described in docs/api/AGENT_API.md.
package syncer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"dsf.local/dsf/agent/storage"
)

// ProtocolVersion is the version of the upload protocol.
const ProtocolVersion = "1.0"

const (
	maxBodyBytes     = 1 << 20
	maxResponseBytes = 256 << 10
	maxTokenBytes    = 4096
)

// Queue is where events wait; *storage.Store is one.
type Queue interface {
	Pending(ctx context.Context, limit, maxBytes int) ([]storage.Item, error)
	Settle(ctx context.Context, sent, rejected []int64) error
}

// Failure says in one word why delivery fails.
type Failure string

// Failures.
const (
	FailureNone     Failure = ""
	FailureNetwork  Failure = "network"
	FailureAuth     Failure = "authentication"
	FailureServer   Failure = "server"
	FailureProtocol Failure = "protocol"
	FailureToken    Failure = "token_file"
	FailureQueue    Failure = "local_queue"
)

// Options configures a Syncer.
type Options struct {
	ServerURL string // validated by core/config
	TokenFile string
	CAFile    string
	ProjectID string
	AgentID   string
	Version   string

	Interval       time.Duration
	Timeout        time.Duration
	RetryBaseDelay time.Duration
	RetryMaxDelay  time.Duration
	Heartbeat      time.Duration
	BatchSize      int

	Queue Queue
	// Report, if set, supplies what heartbeats say about the agent.
	Report func(context.Context) (health, inventory any)
	// Changed, if set, is called when delivery starts working (with
	// FailureNone) and when it stops working.
	Changed func(Failure)
	Logger  *slog.Logger
}

// Status describes delivery.
type Status struct {
	Connected   bool      `json:"connected"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Failure     Failure   `json:"failure,omitempty"`
	Failures    int       `json:"consecutive_failures"`
}

// Syncer uploads events. Create it with New and drive it with Run.
type Syncer struct {
	options Options
	client  *http.Client
	log     *slog.Logger

	mu     sync.Mutex
	status Status
	// single is set after the server refuses a batch, to find the culprit.
	single   int
	lastBeat time.Time
}

// New returns a syncer.
func New(options Options) (*Syncer, error) {
	switch {
	case options.ServerURL == "" || options.TokenFile == "" || options.Queue == nil:
		return nil, errors.New("syncer: server, token file and queue are required")
	case options.BatchSize < 1 || options.Interval <= 0 || options.Timeout <= 0 || options.RetryBaseDelay <= 0:
		return nil, errors.New("syncer: limits must be positive")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if options.CAFile != "" {
		pem, err := os.ReadFile(options.CAFile)
		if err != nil {
			return nil, fmt.Errorf("syncer: CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("syncer: CA file holds no certificate")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	s := &Syncer{options: options, log: options.Logger, client: &http.Client{
		Transport: transport,
		Timeout:   options.Timeout,
		// A redirect could take the token somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	return s, nil
}

// Status returns a snapshot.
func (s *Syncer) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Beat makes the next cycle start with a heartbeat. Call it when the decoys or
// canaries change, so the server knows them before events about them arrive.
func (s *Syncer) Beat() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastBeat = time.Time{}
}

// Run delivers until ctx ends. It never blocks producers of events.
func (s *Syncer) Run(ctx context.Context) {
	for {
		wait := s.options.Interval
		more, retryAfter, failure := s.cycle(ctx)
		if ctx.Err() != nil {
			return
		}
		switch {
		case failure != FailureNone:
			wait = s.backoff(failure, retryAfter)
		case more:
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// backoff doubles the delay with each failure and adds jitter, so that many
// agents do not return at the same moment.
func (s *Syncer) backoff(failure Failure, retryAfter time.Duration) time.Duration {
	s.mu.Lock()
	failures := s.status.Failures
	s.mu.Unlock()
	delay := s.options.RetryBaseDelay
	for i := 1; i < failures && delay < s.options.RetryMaxDelay; i++ {
		delay *= 2
	}
	delay = min(delay, s.options.RetryMaxDelay)
	// Retrying bad credentials quickly helps nobody.
	if failure == FailureAuth {
		delay = s.options.RetryMaxDelay
	}
	delay = delay/2 + rand.N(delay/2+1)
	return max(delay, min(retryAfter, s.options.RetryMaxDelay))
}

type envelope struct {
	ProtocolVersion string `json:"protocol_version"`
	ProjectID       string `json:"project_id"`
	AgentID         string `json:"agent_id"`
}

type upload struct {
	envelope
	Events []json.RawMessage `json:"events"`
}

type heartbeat struct {
	envelope
	Version   string `json:"version"`
	Health    any    `json:"health,omitempty"`
	Inventory any    `json:"inventory,omitempty"`
}

type reply struct {
	ProtocolVersion string `json:"protocol_version"`
	Rejected        []struct {
		EventID string `json:"event_id"`
	} `json:"rejected"`
}

// Paths of the server's agent interface.
const (
	eventsPath    = "/api/v1/events/batch"
	heartbeatPath = "/api/v1/agents/heartbeat"
)

// refusedContent reports an answer that says the message itself is at fault.
func refusedContent(code int, answer reply) bool {
	// Only an answer in this protocol proves anything.
	return answer.ProtocolVersion == ProtocolVersion && (code == http.StatusBadRequest ||
		code == http.StatusRequestEntityTooLarge || code == http.StatusUnprocessableEntity)
}

// classify names what is wrong with an answer. Only an answer in this protocol
// is a success: a wrong URL that says 200 to everything must not make events
// disappear.
func classify(code int, answer reply) Failure {
	switch {
	case (code == http.StatusOK || code == http.StatusAccepted) && answer.ProtocolVersion == ProtocolVersion:
		return FailureNone
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return FailureAuth
	case code >= 500 || code == http.StatusTooManyRequests || code == http.StatusRequestTimeout:
		return FailureServer
	}
	return FailureProtocol
}

func (s *Syncer) envelope() envelope {
	return envelope{ProtocolVersion: ProtocolVersion, ProjectID: s.options.ProjectID, AgentID: s.options.AgentID}
}

// beat sends a heartbeat.
func (s *Syncer) beat(ctx context.Context) (time.Duration, Failure) {
	message := heartbeat{envelope: s.envelope(), Version: s.options.Version}
	if s.options.Report != nil {
		message.Health, message.Inventory = s.options.Report(ctx)
	}
	code, answer, retryAfter, failure, err := s.post(ctx, heartbeatPath, message)
	if failure == FailureNone && refusedContent(code, answer) {
		// The server is there but dislikes the report: events must still flow.
		s.log.Warn("server refused the heartbeat", "status", code)
	} else if failure == FailureNone {
		if failure = classify(code, answer); failure != FailureNone {
			err = fmt.Errorf("server answered %d to a heartbeat", code)
		}
	}
	if failure != FailureNone {
		return retryAfter, s.failed(ctx, failure, err)
	}
	s.mu.Lock()
	s.lastBeat = time.Now()
	s.mu.Unlock()
	s.succeeded(0)
	return 0, FailureNone
}

// cycle sends a heartbeat when one is due, then one batch. more reports that
// further events are probably waiting.
func (s *Syncer) cycle(ctx context.Context) (more bool, retryAfter time.Duration, failure Failure) {
	s.mu.Lock()
	due := !s.status.Connected || time.Since(s.lastBeat) >= s.options.Heartbeat
	s.mu.Unlock()
	if due {
		if retryAfter, failure = s.beat(ctx); failure != FailureNone {
			return false, retryAfter, failure
		}
	}

	limit := s.options.BatchSize
	s.mu.Lock()
	if s.single > 0 {
		limit = 1
	}
	s.mu.Unlock()
	items, err := s.options.Queue.Pending(ctx, limit, maxBodyBytes-1024)
	if err != nil {
		return false, 0, s.failed(ctx, FailureQueue, err)
	}
	if len(items) == 0 {
		return false, 0, FailureNone
	}
	batch := upload{envelope: s.envelope(), Events: make([]json.RawMessage, len(items))}
	for i, item := range items {
		batch.Events[i] = item.Body
	}
	code, answer, retryAfter, failure, err := s.post(ctx, eventsPath, batch)
	if failure != FailureNone {
		return false, 0, s.failed(ctx, failure, err)
	}
	var sent, rejected []int64
	if refusedContent(code, answer) {
		if len(items) > 1 {
			// Retry one at a time, so one bad event cannot hold up the rest.
			s.mu.Lock()
			s.single = len(items)
			s.mu.Unlock()
			return true, 0, FailureNone
		}
		rejected = []int64{items[0].Seq}
	} else {
		if failure = classify(code, answer); failure != FailureNone {
			return false, retryAfter, s.failed(ctx, failure, fmt.Errorf("server answered %d", code))
		}
		refused := make(map[string]bool, len(answer.Rejected))
		for _, r := range answer.Rejected {
			refused[r.EventID] = true
		}
		for _, item := range items {
			if refused[item.EventID] {
				rejected = append(rejected, item.Seq)
			} else {
				sent = append(sent, item.Seq)
			}
		}
	}

	if err := s.options.Queue.Settle(ctx, sent, rejected); err != nil {
		return false, 0, s.failed(ctx, FailureQueue, err)
	}
	if len(rejected) > 0 {
		s.log.Warn("server rejected events", "count", len(rejected))
	}
	s.succeeded(len(items))
	return len(items) == limit, 0, FailureNone
}

func (s *Syncer) post(ctx context.Context, path string, message any) (int, reply, time.Duration, Failure, error) {
	token, err := readToken(s.options.TokenFile)
	if err != nil {
		return 0, reply{}, 0, FailureToken, err
	}
	encoded, err := json.Marshal(message)
	if err != nil {
		return 0, reply{}, 0, FailureQueue, fmt.Errorf("encode message: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(s.options.ServerURL, "/")+path, bytes.NewReader(encoded))
	if err != nil {
		return 0, reply{}, 0, FailureProtocol, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "dsf-agent/"+s.options.Version)

	response, err := s.client.Do(request)
	if err != nil {
		return 0, reply{}, 0, FailureNetwork, err
	}
	defer response.Body.Close() // the status is already known
	var answer reply
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return 0, reply{}, 0, FailureNetwork, err
	}
	if len(data) <= maxResponseBytes {
		// Anything else than a reply leaves answer empty, which is treated as
		// not understood.
		if err := json.Unmarshal(data, &answer); err != nil {
			answer = reply{}
		}
	}
	var retryAfter time.Duration
	if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && seconds > 0 {
		retryAfter = time.Duration(min(seconds, 86_400)) * time.Second
	}
	return response.StatusCode, answer, retryAfter, FailureNone, nil
}

// readToken reads the token anew each time, so that it can be rotated without a
// restart. Errors never quote the content.
func readToken(name string) (string, error) {
	info, err := os.Stat(name)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("token file: not a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token file: %w: only its owner may access it (chmod 600)", fs.ErrPermission)
	}
	file, err := os.Open(name)
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	defer file.Close() // read-only
	data, err := io.ReadAll(io.LimitReader(file, maxTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" || len(data) > maxTokenBytes ||
		strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errors.New("token file: it must hold one token of printable characters")
	}
	return token, nil
}

func (s *Syncer) succeeded(sent int) {
	s.mu.Lock()
	recovered := !s.status.Connected
	s.status = Status{Connected: true, LastSuccess: time.Now().UTC()}
	s.single = max(0, s.single-sent)
	s.mu.Unlock()
	if recovered {
		s.log.Info("server reachable")
		s.changed(FailureNone)
	}
}

func (s *Syncer) failed(ctx context.Context, failure Failure, err error) Failure {
	if ctx.Err() != nil {
		return failure // shutting down, not a fault
	}
	s.mu.Lock()
	first := s.status.Failure == FailureNone
	s.status.Connected, s.status.Failure = false, failure
	s.status.Failures++
	s.mu.Unlock()
	// Once per outage: retries must not fill the log or the queue.
	if first {
		s.log.Warn("delivery failing, events are kept", "reason", string(failure), "error", err)
		s.changed(failure)
	}
	return failure
}

func (s *Syncer) changed(failure Failure) {
	if s.options.Changed != nil {
		s.options.Changed(failure)
	}
}
