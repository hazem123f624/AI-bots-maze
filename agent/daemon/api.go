package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"dsf.local/dsf/agent/storage"
	"dsf.local/dsf/agent/syncer"
	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/events"
	"dsf.local/dsf/core/interaction"
	"dsf.local/dsf/core/security"
	"dsf.local/dsf/decoys/engine"
	"dsf.local/dsf/decoys/manifests"
)

// Limits of the local API, documented in docs/api/AGENT_API.md.
const (
	MaxRequestBytes  = 512 << 10
	MaxEventsPerCall = 100
	maxConcurrent    = 32
	maxDepth         = 16
)

// Event results of POST /v1/events.
const (
	ResultAccepted  = "accepted"
	ResultDuplicate = "duplicate"
	ResultRejected  = "rejected" // invalid: do not send it again
	ResultDropped   = "dropped"  // the queue is full
)

// EventResult is the fate of one submitted event.
type EventResult struct {
	EventID string `json:"event_id,omitempty"`
	Status  string `json:"status"`
	Error   string `json:"error,omitempty"`
}

// Health describes the agent.
type Health struct {
	Status    string   `json:"status"` // ok or degraded
	Problems  []string `json:"problems,omitempty"`
	Version   string   `json:"version"`
	ProjectID string   `json:"project_id"`
	AgentID   string   `json:"agent_id"`

	Queue      storage.Stats  `json:"queue"`
	Sync       *syncer.Status `json:"sync,omitempty"` // absent without a server
	Monitoring Monitoring     `json:"monitoring"`
	DecoySets  int            `json:"decoy_sets"`
	// LostEvents counts events accepted in memory that never reached disk.
	LostEvents uint64 `json:"lost_events"`
}

// Monitoring says what the file watcher can see.
type Monitoring struct {
	Mechanism string               `json:"mechanism"`
	Observes  []interaction.Action `json:"observes,omitempty"`
}

// Health returns the current state.
func (a *Agent) Health(ctx context.Context) Health {
	stats := a.events.Stats()
	h := Health{
		Status: "ok", Version: Version, ProjectID: a.config.ProjectID, AgentID: a.config.AgentID,
		Problems: a.problem.all(), DecoySets: len(a.decoys.Sets()),
		Monitoring: Monitoring{Mechanism: "none"},
		LostEvents: stats.Failed + stats.QueueFull,
	}
	if a.watcher != nil {
		c := a.watcher.Capabilities()
		h.Monitoring = Monitoring{Mechanism: c.Mechanism, Observes: c.Actions}
	}
	queue, err := a.store.Stats(ctx)
	if err != nil {
		h.Problems = append(h.Problems, "the event database cannot be read")
	}
	h.Queue = queue
	if a.syncer != nil {
		status := a.syncer.Status()
		h.Sync = &status
		if status.Failure != syncer.FailureNone {
			h.Problems = append(h.Problems, "delivery to the server is failing: "+string(status.Failure))
		}
	}
	if queue.DroppedFull+queue.DroppedEvicted+queue.DroppedExpired > 0 || h.LostEvents > 0 {
		h.Problems = append(h.Problems, "events have been lost")
	}
	if len(h.Problems) > 0 {
		h.Status = "degraded"
	}
	return h
}

// integrationAPI is what applications use: submit events and check credentials.
func (a *Agent) integrationAPI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", a.getHealth)
	mux.HandleFunc("POST /v1/events", a.postEvents)
	mux.HandleFunc("POST /v1/canaries/check", a.checkCanary)
	mux.HandleFunc("POST /v1/resources", a.declareResource)
	mux.HandleFunc("POST /v1/interactions", a.postInteraction)
	return guard(mux)
}

// adminAPI manages decoys and canaries. Only the agent's user can reach it.
func (a *Agent) adminAPI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", a.getHealth)
	mux.HandleFunc("GET /v1/decoys", a.listDecoys)
	mux.HandleFunc("POST /v1/decoys", a.createDecoys)
	mux.HandleFunc("POST /v1/decoys/{set}/retire", a.retireDecoys)
	mux.HandleFunc("POST /v1/canaries", a.issueCanary)
	mux.HandleFunc("POST /v1/canaries/{id}/rotate", a.rotateCanary)
	mux.HandleFunc("POST /v1/canaries/{id}/revoke", a.revokeCanary)
	return guard(mux)
}

// guard bounds concurrent requests and keeps a failing handler to itself.
func guard(next http.Handler) http.Handler {
	slots := make(chan struct{}, maxConcurrent)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			reply(w, http.StatusServiceUnavailable, errorBody("busy"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
		next.ServeHTTP(w, r) // net/http recovers panics per connection
	})
}

func reply(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	// The client has gone if this fails; there is nobody left to tell.
	_ = json.NewEncoder(w).Encode(body)
}

func errorBody(message string) map[string]string {
	return map[string]string{"error": message}
}

// read decodes a JSON body strictly. It answers and returns false on failure.
func read(w http.ResponseWriter, r *http.Request, into any) bool {
	data, err := io.ReadAll(r.Body)
	if err == nil {
		err = security.CheckJSON(data, MaxRequestBytes, maxDepth)
	}
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		err = dec.Decode(into)
	}
	if err != nil {
		// Details could repeat what was sent, which may be a secret.
		reply(w, http.StatusBadRequest, errorBody("invalid request body"))
		return false
	}
	return true
}

func (a *Agent) getHealth(w http.ResponseWriter, r *http.Request) {
	reply(w, http.StatusOK, a.Health(r.Context()))
}

func (a *Agent) postEvents(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Events []json.RawMessage `json:"events"`
	}
	if !read(w, r, &request) {
		return
	}
	if len(request.Events) == 0 || len(request.Events) > MaxEventsPerCall {
		reply(w, http.StatusBadRequest, errorBody("between 1 and 100 events per request"))
		return
	}
	results := make([]EventResult, len(request.Events))
	var records []events.Record
	var positions []int
	for i, raw := range request.Events {
		record, err := a.events.Prepare(raw)
		if err == nil && strings.HasPrefix(string(record.Event.EventType), "agent.") {
			err = errors.New("agent events cannot be submitted")
		}
		if err != nil {
			results[i] = EventResult{Status: ResultRejected, Error: security.RedactString(err.Error())}
			continue
		}
		if record.Event.Source.Environment == "" {
			record.Event.Source.Environment = a.config.Environment
		}
		results[i] = EventResult{EventID: record.Event.EventID}
		records, positions = append(records, record), append(positions, i)
	}
	// On disk before the answer: an accepted event survives a crash.
	outcomes, err := a.store.Add(r.Context(), records)
	if err != nil {
		a.log.Error("storing events", "error", err)
		reply(w, http.StatusServiceUnavailable, errorBody("events could not be stored; send them again"))
		return
	}
	for n, outcome := range outcomes {
		results[positions[n]].Status = map[storage.Outcome]string{
			storage.Stored: ResultAccepted, storage.Duplicate: ResultDuplicate, storage.Full: ResultDropped,
		}[outcome]
	}
	reply(w, http.StatusOK, map[string]any{"results": results})
}

// checkCanary recognises a value an application received. The value goes no
// further than this function and is never logged.
func (a *Agent) checkCanary(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Value string `json:"value"`
		// Used says the application evaluated the value as a credential.
		Used   bool             `json:"used"`
		Source contracts.Source `json:"source"`
	}
	if !read(w, r, &request) {
		return
	}
	if !validSource(request.Source) {
		reply(w, http.StatusBadRequest, errorBody("invalid source"))
		return
	}
	origin := interaction.Origin{Integration: request.Source.Integration, Process: request.Source.Process,
		ActorRef: request.Source.ActorRef}
	check := a.recorder.CredentialPresented
	if request.Used {
		check = a.recorder.CredentialUsed
	}
	matched, err := check(request.Value, origin)
	if err != nil {
		a.log.Error("canary use not recorded", "error", err)
	}
	reply(w, http.StatusOK, map[string]bool{"match": matched, "recorded": matched && err == nil})
}

// declaredID derives the ID of an application's decoy from its kind and name,
// so that declaring it again, even after a restart, gives the same one.
func declaredID(projectID string, kind decoys.Kind, name string) string {
	sum := sha256.Sum256([]byte(projectID + "\x00" + string(kind) + "\x00" + name))
	return "app_" + hex.EncodeToString(sum[:16])
}

// declareResource registers something of an application as a decoy.
func (a *Agent) declareResource(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Kind decoys.Kind `json:"kind"`
		Name string      `json:"name"`
	}
	if !read(w, r, &request) {
		return
	}
	id := declaredID(a.config.ProjectID, request.Kind, request.Name)
	a.declaring.Lock()
	defer a.declaring.Unlock()
	if _, err := a.resources.Get(a.config.ProjectID, id); err == nil {
		reply(w, http.StatusOK, map[string]string{"resource_id": id})
		return
	}
	// The prefix keeps applications out of the names DSF gives its own files.
	resource, err := a.resources.Register(decoys.Registration{
		ID: id, ProjectID: a.config.ProjectID, Kind: request.Kind, Name: "app/" + request.Name,
	})
	switch {
	case errors.Is(err, decoys.ErrRegistryFull), errors.Is(err, decoys.ErrAlreadyExists):
		reply(w, http.StatusConflict, errorBody(err.Error()))
		return
	case err != nil:
		reply(w, http.StatusBadRequest, errorBody("invalid kind or name"))
		return
	}
	if err := a.store.SaveResource(r.Context(), resource); err != nil {
		a.resources.Remove(a.config.ProjectID, id)
		a.log.Error("saving a declared resource", "error", err)
		reply(w, http.StatusServiceUnavailable, errorBody("the resource could not be stored"))
		return
	}
	a.changedInventory()
	reply(w, http.StatusOK, map[string]string{"resource_id": id})
}

// postInteraction records what an application saw happening to a decoy. The
// agent, not the application, decides the event type and severity.
func (a *Agent) postInteraction(w http.ResponseWriter, r *http.Request) {
	var request struct {
		ResourceID string             `json:"resource_id"`
		Action     interaction.Action `json:"action"`
		Source     contracts.Source   `json:"source"`
	}
	if !read(w, r, &request) {
		return
	}
	s := request.Source
	if !request.Action.Valid() || !validSource(s) {
		reply(w, http.StatusBadRequest, errorBody("invalid action or source"))
		return
	}
	if _, err := a.resources.Get(a.config.ProjectID, request.ResourceID); err != nil {
		reply(w, http.StatusNotFound, errorBody("unknown resource"))
		return
	}
	a.limiter.Observe(interaction.Observation{
		Origin:     interaction.Origin{Integration: s.Integration, Process: s.Process, ActorRef: s.ActorRef},
		ResourceID: request.ResourceID, Action: request.Action,
	})
	reply(w, http.StatusOK, map[string]bool{"recorded": true})
}

var integrationName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// validSource applies the event contract's rules before anything is recorded,
// so that a bad source is told to the caller and not lost later.
func validSource(s contracts.Source) bool {
	return integrationName.MatchString(s.Integration) && utf8.RuneCountInString(s.Process) <= 256 &&
		(s.ActorRef == "" || security.ValidIdentifier(s.ActorRef))
}

// setSummary describes a decoy set without its fingerprints.
type setSummary struct {
	SetID    string          `json:"set_id"`
	Status   string          `json:"status"`
	Files    []fileSummary   `json:"files"`
	Canaries []canarySummary `json:"canaries"`
}

type fileSummary struct {
	ResourceID string `json:"resource_id"`
	Path       string `json:"path"`
}

type canarySummary struct {
	ID     string             `json:"id"`
	Type   credentials.Type   `json:"type"`
	Status credentials.Status `json:"status"`
}

func summarise(m manifests.Manifest) setSummary {
	s := setSummary{SetID: m.SetID, Status: string(m.Status), Files: []fileSummary{}, Canaries: []canarySummary{}}
	for _, f := range m.Files {
		s.Files = append(s.Files, fileSummary{f.Resource.ID, f.Resource.Name})
	}
	for _, c := range m.Canaries {
		s.Canaries = append(s.Canaries, canarySummary{c.ID, c.Type, c.Status})
	}
	return s
}

func (a *Agent) listDecoys(w http.ResponseWriter, _ *http.Request) {
	sets := []setSummary{}
	for _, m := range a.decoys.Sets() {
		sets = append(sets, summarise(m))
	}
	reply(w, http.StatusOK, map[string]any{"sets": sets})
}

// failure maps an engine error to an answer.
func (a *Agent) failure(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, engine.ErrUnknownSet), errors.Is(err, credentials.ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, engine.ErrInvalidBlueprint), errors.Is(err, credentials.ErrInvalid):
		code = http.StatusBadRequest
	case errors.Is(err, engine.ErrSetLimit), errors.Is(err, engine.ErrQuota), errors.Is(err, credentials.ErrRevoked),
		errors.Is(err, credentials.ErrFull):
		code = http.StatusConflict
	default:
		a.log.Error("request failed", "error", err)
	}
	reply(w, code, errorBody(security.RedactString(err.Error())))
}

func (a *Agent) createDecoys(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		reply(w, http.StatusBadRequest, errorBody("invalid request body"))
		return
	}
	blueprint := engine.DefaultBlueprint()
	if len(bytes.TrimSpace(data)) > 0 {
		if blueprint, err = engine.ParseBlueprint(data); err != nil {
			a.failure(w, err)
			return
		}
	}
	set, err := a.decoys.Create(blueprint)
	if err != nil {
		a.failure(w, err)
		return
	}
	// Watched only once written, so the agent does not observe itself.
	a.watch()
	a.changedInventory()
	reply(w, http.StatusCreated, summarise(set))
}

func (a *Agent) retireDecoys(w http.ResponseWriter, r *http.Request) {
	if err := a.decoys.Retire(r.PathValue("set")); err != nil {
		a.failure(w, err)
		return
	}
	a.changedInventory()
	reply(w, http.StatusOK, map[string]string{"status": "retired"})
}

func (a *Agent) issueCanary(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Type credentials.Type `json:"type"`
	}
	if !read(w, r, &request) {
		return
	}
	canary, value, err := a.decoys.IssueCanary(request.Type)
	if err != nil {
		a.failure(w, err)
		return
	}
	a.changedInventory()
	reply(w, http.StatusCreated, map[string]any{"id": canary.ID, "type": canary.Type, "value": value})
}

func (a *Agent) rotateCanary(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	value, err := a.decoys.RotateCanary(id)
	if err != nil {
		a.failure(w, err)
		return
	}
	a.changedInventory()
	reply(w, http.StatusOK, map[string]any{"id": id, "value": value})
}

func (a *Agent) revokeCanary(w http.ResponseWriter, r *http.Request) {
	if err := a.decoys.RevokeCanary(r.PathValue("id")); err != nil {
		a.failure(w, err)
		return
	}
	a.changedInventory()
	reply(w, http.StatusOK, map[string]string{"status": "revoked"})
}
