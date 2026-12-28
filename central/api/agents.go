package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"dsf.local/dsf/central/auth"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/events"
	"dsf.local/dsf/core/security"
)

const (
	protocolVersion = "1.0"
	maxInventory    = 5000
	maxHealthBytes  = 64 << 10
)

// register exchanges a single-use enrolment token for an agent token.
func (a *API) register(w http.ResponseWriter, r *http.Request) error {
	token, found := bearer(r, auth.EnrolmentPrefix)
	if !found {
		return errUnauthorised
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	label, err := name(in.Name)
	if err != nil {
		return err
	}
	agentToken, hash := auth.NewToken(auth.AgentPrefix)
	identity, err := a.store.RegisterAgent(r.Context(), auth.HashToken(token), label, hash)
	if errors.Is(err, store.ErrNotFound) {
		return errUnauthorised
	} else if err != nil {
		return err
	}
	entry := store.AuditEntry{OrganizationID: identity.OrganizationID, ProjectID: &identity.ProjectID,
		Actor: "agent:" + identity.AgentID, Action: "agent.register", Target: identity.AgentID, IP: a.clientIP(r)}
	if err := a.store.Audit(r.Context(), entry); err != nil {
		a.log.Error("writing the audit log", "error", err)
	}
	write(w, http.StatusCreated, map[string]string{
		"agent_id": identity.AgentID, "project_id": identity.ProjectID, "token": agentToken,
	})
	return nil
}

// envelope is what every message of an agent carries.
type envelope struct {
	ProtocolVersion string `json:"protocol_version"`
	ProjectID       string `json:"project_id"`
	AgentID         string `json:"agent_id"`
}

// check requires the message to speak for the agent the token belongs to.
func (e envelope) check(identity store.AgentIdentity) error {
	switch {
	case e.ProtocolVersion != protocolVersion:
		return invalid("unsupported protocol_version")
	case e.ProjectID != identity.ProjectID || e.AgentID != identity.AgentID:
		return &apiError{status: 403, code: "wrong_identity", message: "project_id or agent_id does not match the token"}
	}
	return nil
}

func (a *API) agentMessage(r *http.Request, out any) error {
	data, err := readBody(r)
	if err != nil {
		return err
	}
	if err := security.CheckJSON(data, maxAgentBody, 16); err != nil {
		return invalid("invalid JSON")
	}
	// Unknown fields are ignored: newer agents may say more.
	if err := json.Unmarshal(data, out); err != nil {
		return invalid("invalid JSON")
	}
	return nil
}

// label bounds text an agent supplies and removes what looks like a secret.
func label(s string, limit int) (string, bool) {
	if len(s) > limit || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return "", false
	}
	return security.RedactString(s), true
}

func optionalID(s string) bool { return s == "" || security.ValidIdentifier(s) }

func (a *API) heartbeat(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		envelope
		Version   string          `json:"version"`
		Health    json.RawMessage `json:"health"`
		Inventory *struct {
			Decoys   []store.Decoy `json:"decoys"`
			Canaries []struct {
				ID         string `json:"id"`
				SetID      string `json:"set_id"`
				ResourceID string `json:"resource_id"`
				Type       string `json:"type"`
				Status     string `json:"status"`
			} `json:"canaries"`
		} `json:"inventory"`
	}
	if err := a.agentMessage(r, &in); err != nil {
		return err
	}
	identity := agentFrom(r)
	if err := in.check(identity); err != nil {
		return err
	}
	version, valid := label(in.Version, 64)
	if !valid {
		return invalid("invalid version")
	}
	beat := store.Heartbeat{Version: version}
	if len(in.Health) > 0 {
		if len(in.Health) > maxHealthBytes || in.Health[0] != '{' || strings.Contains(string(in.Health), `\u0000`) {
			return invalid("health must be a small object")
		}
		beat.Health = json.RawMessage(security.RedactString(string(in.Health)))
		if !json.Valid(beat.Health) {
			beat.Health = nil
		}
	}
	if in.Inventory != nil {
		if len(in.Inventory.Decoys) > maxInventory || len(in.Inventory.Canaries) > maxInventory {
			return invalid("inventory too large")
		}
		beat.Decoys, beat.Canaries = []store.Decoy{}, []store.Canary{}
		for _, d := range in.Inventory.Decoys {
			name, valid := label(d.Name, 512)
			if !valid || !security.ValidIdentifier(d.ResourceID) || !optionalID(d.SetID) ||
				!security.ValidIdentifier(d.Kind) || !security.ValidIdentifier(d.Status) {
				return invalid("invalid decoy in inventory")
			}
			d.Name = name
			beat.Decoys = append(beat.Decoys, d)
		}
		for _, c := range in.Inventory.Canaries {
			if !security.ValidIdentifier(c.ID) || !optionalID(c.SetID) || !optionalID(c.ResourceID) ||
				!security.ValidIdentifier(c.Type) || !security.ValidIdentifier(c.Status) {
				return invalid("invalid canary in inventory")
			}
			beat.Canaries = append(beat.Canaries, store.Canary{CanaryID: c.ID, SetID: c.SetID,
				ResourceID: c.ResourceID, Type: c.Type, Status: c.Status})
		}
	}
	if err := a.store.SaveHeartbeat(r.Context(), identity, beat); err != nil {
		return err
	}
	return ok(w, map[string]string{"protocol_version": protocolVersion})
}

// Rejection names an event the server will never accept.
type Rejection struct {
	EventID string `json:"event_id"`
	Reason  string `json:"reason"`
}

// ingest stores a batch. Accepting an event twice changes nothing.
func (a *API) ingest(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		envelope
		Events []struct {
			Event        json.RawMessage `json:"event"`
			ResourceKind string          `json:"resource_kind"`
		} `json:"events"`
	}
	if err := a.agentMessage(r, &in); err != nil {
		return err
	}
	identity := agentFrom(r)
	if err := in.check(identity); err != nil {
		return err
	}
	if len(in.Events) == 0 || len(in.Events) > maxBatch {
		return invalid("events must hold 1 to 500 records")
	}
	now := time.Now().UTC()
	rows := make([]store.Event, 0, len(in.Events))
	rejected := []Rejection{}
	for _, record := range in.Events {
		row, rejection := a.accept(record.Event, record.ResourceKind, identity, now)
		if rejection != nil {
			rejected = append(rejected, *rejection)
			continue
		}
		rows = append(rows, row)
	}
	inserted, err := a.store.InsertEvents(r.Context(), identity, rows)
	// A value the database refuses must not make the agent retry for ever: tell
	// it the batch is at fault, so that it sends one at a time.
	if pg := new(pgconn.PgError); errors.As(err, &pg) && strings.HasPrefix(pg.Code, "22") {
		return &apiError{status: 422, code: "unstorable", message: "an event holds a value that cannot be stored"}
	} else if err != nil {
		return err
	}
	if inserted > 0 && a.options.EventsStored != nil {
		a.options.EventsStored()
	}
	write(w, http.StatusOK, map[string]any{"protocol_version": protocolVersion, "accepted": inserted,
		"duplicates": len(rows) - inserted, "rejected": rejected})
	return nil
}

var eventID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

// accept validates and redacts one event: what an agent sends is not trusted.
func (a *API) accept(raw json.RawMessage, kind string, identity store.AgentIdentity, now time.Time) (store.Event, *Rejection) {
	var named struct {
		EventID string `json:"event_id"`
	}
	_ = json.Unmarshal(raw, &named) // Parse reports what is wrong
	reject := func(reason string) (store.Event, *Rejection) {
		// The agent matches rejections by ID, so it is echoed if it could be one.
		id := named.EventID
		if !eventID.MatchString(id) {
			id = ""
		}
		return store.Event{}, &Rejection{id, reason}
	}
	event, err := a.validator.Parse(raw)
	if err != nil {
		return reject("invalid event")
	}
	if event.ProjectID != identity.ProjectID || event.AgentID != identity.AgentID {
		return reject("wrong identity")
	}
	if _, err := events.Sanitise(&event); err != nil {
		return reject("secret in identifier")
	}
	canonical, event, err := a.validator.Validate(event)
	if err != nil {
		return reject("invalid event")
	}
	if holdsNUL(event) {
		return reject("NUL character")
	}
	if !optionalID(kind) {
		return reject("invalid resource_kind")
	}
	observed := event.Timestamp.UTC()
	if observed.After(now) {
		observed = now // a fast clock must not place events in the future
	}
	return store.Event{EventID: event.EventID, EventType: string(event.EventType),
		Severity: store.SeverityRank(string(event.Severity)), ResourceID: event.ResourceID, ResourceKind: kind,
		ActorRef: event.Source.ActorRef, Integration: event.Source.Integration,
		OccurredAt: event.Timestamp.UTC(), ObservedAt: observed, Raw: canonical}, nil
}

// holdsNUL finds the one character PostgreSQL cannot keep in text.
func holdsNUL(event contracts.Event) bool {
	has := func(s string) bool { return strings.ContainsRune(s, 0) }
	if has(event.Source.Process) || has(event.Source.Environment) {
		return true
	}
	for key, value := range event.Metadata {
		if text, isText := value.(string); has(key) || isText && has(text) {
			return true
		}
	}
	return false
}
