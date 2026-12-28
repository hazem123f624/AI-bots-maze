// Package api is the server's HTTP interface, described in
// docs/api/openapi.json.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"dsf.local/dsf/central/auth"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/security"
)

const (
	sessionCookie = "dsf_session"
	csrfHeader    = "X-DSF-CSRF"
	maxUserBody   = 64 << 10
	maxAgentBody  = 1 << 20
	maxBatch      = 500
)

// Options configures the API.
type Options struct {
	Store  *store.Store
	Sealer *auth.Sealer
	Log    *slog.Logger
	// TrustProxy takes the client address from the last X-Forwarded-For entry.
	// Set it only behind a proxy that writes that header.
	TrustProxy bool
	// HSTS tells browsers to use TLS only.
	HSTS bool
	// SessionTTL defaults to 12 hours.
	SessionTTL time.Duration
	// Iterations of password hashing; zero means auth.Iterations.
	Iterations int
	// CheckTarget validates an alert destination.
	CheckTarget func(channel, target string) error
	// EventsStored is called after new events arrive.
	EventsStored func()
	// Version of the server.
	Version string
}

// API serves the routes.
type API struct {
	options   Options
	store     *store.Store
	log       *slog.Logger
	validator *contracts.Validator
	// Limits: sign-in attempts by address and by account, everything else by
	// principal.
	loginByIP, loginByAccount, users, agents, anonymous *auth.Limiter
	// dummyHash is checked for unknown accounts, so that they take as long.
	dummyHash string
	// hashing bounds password checks in progress: each costs real CPU time.
	hashing chan struct{}
}

// New returns the API.
func New(options Options) (*API, error) {
	if options.SessionTTL <= 0 {
		options.SessionTTL = 12 * time.Hour
	}
	if options.Iterations <= 0 {
		options.Iterations = auth.Iterations
	}
	if options.Log == nil {
		options.Log = slog.New(slog.DiscardHandler)
	}
	validator, err := contracts.NewValidator()
	if err != nil {
		return nil, err
	}
	dummy, err := auth.HashPassword("no such account here", options.Iterations)
	if err != nil {
		return nil, err
	}
	return &API{
		options: options, store: options.Store, log: options.Log, validator: validator, dummyHash: dummy,
		hashing:   make(chan struct{}, max(2, runtime.GOMAXPROCS(0)/2)),
		loginByIP: auth.NewLimiter(20, 20), loginByAccount: auth.NewLimiter(5, 10),
		users: auth.NewLimiter(600, 200), agents: auth.NewLimiter(600, 100), anonymous: auth.NewLimiter(30, 30),
	}, nil
}

// Route is one method and pattern, and who may use it.
type Route struct {
	Method, Pattern string
	// Access is "public", "agent", "enrolment" or a user role.
	Access string
}

type handler func(w http.ResponseWriter, r *http.Request) error

type route struct {
	Route
	handle handler
}

const (
	public    = "public"
	agentOnly = "agent"
	enrolment = "enrolment"
)

func (a *API) routes() []route {
	viewer, analyst := string(store.RoleViewer), string(store.RoleAnalyst)
	admin, owner := string(store.RoleAdmin), string(store.RoleOwner)
	r := func(method, pattern, access string, h handler) route {
		return route{Route{method, pattern, access}, h}
	}
	return []route{
		r("GET", "/healthz", public, a.health),
		r("POST", "/api/v1/auth/login", public, a.login),
		r("POST", "/api/v1/auth/logout", viewer, a.logout),
		r("GET", "/api/v1/auth/me", viewer, a.me),
		r("POST", "/api/v1/auth/password", viewer, a.changePassword),

		r("GET", "/api/v1/overview", viewer, a.overview),
		r("GET", "/api/v1/projects", viewer, a.listProjects),
		r("POST", "/api/v1/projects", admin, a.createProject),
		r("GET", "/api/v1/projects/{id}", viewer, a.getProject),
		r("GET", "/api/v1/projects/{id}/events", viewer, a.listEvents),
		r("GET", "/api/v1/projects/{id}/incidents", viewer, a.listIncidents),
		r("GET", "/api/v1/projects/{id}/agents", viewer, a.listAgents),
		r("GET", "/api/v1/projects/{id}/decoys", viewer, a.listDecoys),
		r("GET", "/api/v1/projects/{id}/canaries", viewer, a.listCanaries),
		r("GET", "/api/v1/projects/{id}/policies", viewer, a.getPolicy),
		r("POST", "/api/v1/projects/{id}/policies", admin, a.setPolicy),
		r("POST", "/api/v1/projects/{id}/enrolment-tokens", admin, a.createEnrolmentToken),
		r("GET", "/api/v1/projects/{id}/alert-rules", viewer, a.listRules),
		r("POST", "/api/v1/projects/{id}/alert-rules", admin, a.createRule),
		r("GET", "/api/v1/projects/{id}/notifications", viewer, a.listNotifications),

		r("GET", "/api/v1/incidents/{id}", viewer, a.getIncident),
		r("PATCH", "/api/v1/incidents/{id}", analyst, a.patchIncident),
		r("PATCH", "/api/v1/alert-rules/{id}", admin, a.patchRule),
		r("DELETE", "/api/v1/alert-rules/{id}", admin, a.deleteRule),
		r("POST", "/api/v1/notifications/{id}/acknowledge", analyst, a.acknowledge),

		r("GET", "/api/v1/agents/{id}/health", viewer, a.agentHealth),
		r("POST", "/api/v1/agents/{id}/rotate-token", admin, a.rotateToken),
		r("DELETE", "/api/v1/agents/{id}", admin, a.revokeAgent),

		r("GET", "/api/v1/users", admin, a.listUsers),
		r("POST", "/api/v1/users", owner, a.createUser),
		r("DELETE", "/api/v1/users/{id}", owner, a.disableUser),
		r("GET", "/api/v1/audit-logs", admin, a.auditLog),
		r("GET", "/api/v1/system", viewer, a.system),

		r("POST", "/api/v1/agents/register", enrolment, a.register),
		r("POST", "/api/v1/agents/heartbeat", agentOnly, a.heartbeat),
		r("POST", "/api/v1/events/batch", agentOnly, a.ingest),
	}
}

// Routes lists the routes, for documentation and tests.
func (a *API) Routes() []Route {
	var out []Route
	for _, r := range a.routes() {
		out = append(out, r.Route)
	}
	return out
}

// Handler returns the API. Paths under /api it does not know get a JSON 404;
// other paths go to fallback, if set.
func (a *API) Handler(fallback http.Handler) http.Handler {
	mux := http.NewServeMux()
	for _, r := range a.routes() {
		mux.Handle(r.Method+" "+r.Pattern, a.guard(r))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		a.fail(w, errNotFound, false)
	})
	if fallback != nil {
		mux.Handle("/", fallback)
	}
	return a.headers(mux)
}

func (a *API) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy",
			"default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if a.options.HSTS {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type contextKey int

const (
	userKey contextKey = iota
	agentKey
)

func userFrom(r *http.Request) store.User {
	u, _ := r.Context().Value(userKey).(store.User)
	return u
}

func agentFrom(r *http.Request) store.AgentIdentity {
	i, _ := r.Context().Value(agentKey).(store.AgentIdentity)
	return i
}

// apiError is an error the caller is told about.
type apiError struct {
	status        int
	code, message string
	retry         time.Duration
}

func (e *apiError) Error() string { return e.message }

var (
	errNotFound     = &apiError{status: 404, code: "not_found", message: "not found"}
	errUnauthorised = &apiError{status: 401, code: "unauthorised", message: "sign in or send a valid token"}
	errForbidden    = &apiError{status: 403, code: "forbidden", message: "your role does not allow this"}
	errCSRF         = &apiError{status: 403, code: "csrf", message: "missing " + csrfHeader + " header or foreign origin"}
	errConflict     = &apiError{status: 409, code: "conflict", message: "already exists"}
)

func invalid(message string) *apiError {
	return &apiError{status: 400, code: "invalid_request", message: message}
}

func tooMany(retry time.Duration) *apiError {
	return &apiError{status: 429, code: "rate_limited", message: "too many requests", retry: retry}
}

func (a *API) fail(w http.ResponseWriter, err error, toAgent bool) {
	var e *apiError
	switch {
	case errors.As(err, &e):
	case errors.Is(err, store.ErrNotFound):
		e = errNotFound
	case errors.Is(err, store.ErrConflict):
		e = errConflict
	case errors.Is(err, store.ErrCursor):
		e = invalid("invalid cursor")
	default:
		// The cause stays in the log; callers learn nothing of the internals.
		a.log.Error("request failed", "error", err)
		e = &apiError{status: 500, code: "internal", message: "something went wrong"}
	}
	if e.retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(e.retry.Seconds()))))
	}
	body := map[string]any{"error": map[string]string{"code": e.code, "message": e.message}}
	if toAgent {
		body["protocol_version"] = protocolVersion
	}
	write(w, e.status, body)
}

func write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body) // the client has gone if this fails
	}
}

func ok(w http.ResponseWriter, body any) error {
	write(w, http.StatusOK, body)
	return nil
}

func (a *API) clientIP(r *http.Request) string {
	if a.options.TrustProxy {
		forwarded := r.Header.Values("X-Forwarded-For")
		if len(forwarded) > 0 {
			parts := strings.Split(forwarded[len(forwarded)-1], ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// sameOrigin protects cookie sessions from other sites. A foreign page cannot
// set a custom header without a preflight, which is never granted.
func sameOrigin(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	if r.Header.Get(csrfHeader) == "" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

func bearer(r *http.Request, prefix string) (string, bool) {
	token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token, found && strings.HasPrefix(token, prefix) && len(token) <= 128
}

// guard authenticates, authorises and limits before the handler runs.
func (a *API) guard(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r, err := a.admit(rt, r)
		if err == nil {
			limit := int64(maxUserBody)
			if rt.Access == agentOnly {
				limit = maxAgentBody
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			err = rt.handle(w, r)
		}
		if err != nil {
			// Agents act only on answers of their protocol.
			a.fail(w, err, rt.Access == agentOnly)
		}
	})
}

func (a *API) admit(rt route, r *http.Request) (*http.Request, error) {
	limit := func(l *auth.Limiter, key string) error {
		if ok, retry := l.Allow(key); !ok {
			return tooMany(retry)
		}
		return nil
	}
	switch rt.Access {
	case public:
		if rt.Pattern == "/healthz" {
			return r, nil
		}
		return r, limit(a.loginByIP, a.clientIP(r))
	case enrolment:
		return r, limit(a.anonymous, a.clientIP(r))
	case agentOnly:
		token, found := bearer(r, auth.AgentPrefix)
		if !found {
			return r, errors.Join(limit(a.anonymous, a.clientIP(r)), errUnauthorised)
		}
		identity, err := a.store.AgentByToken(r.Context(), auth.HashToken(token))
		if errors.Is(err, store.ErrNotFound) {
			if err := limit(a.anonymous, a.clientIP(r)); err != nil {
				return r, err
			}
			return r, errUnauthorised
		} else if err != nil {
			return r, err
		}
		return r.WithContext(context.WithValue(r.Context(), agentKey, identity)), limit(a.agents, identity.AgentID)
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || len(cookie.Value) > 128 {
		return r, errUnauthorised
	}
	user, err := a.store.SessionUser(r.Context(), auth.HashToken(cookie.Value))
	if errors.Is(err, store.ErrNotFound) {
		return r, errUnauthorised
	} else if err != nil {
		return r, err
	}
	switch {
	case !sameOrigin(r):
		return r, errCSRF
	case !user.Role.Allows(store.Role(rt.Access)):
		return r, errForbidden
	}
	return r.WithContext(context.WithValue(r.Context(), userKey, user)), limit(a.users, user.ID)
}

// decode reads a JSON body with known fields only.
func decode(r *http.Request, out any) error {
	if kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(kind) != "application/json" {
		return &apiError{status: 415, code: "unsupported_media_type", message: "send application/json"}
	}
	data, err := readBody(r)
	if err != nil {
		return err
	}
	if err := security.CheckJSON(data, maxAgentBody, 16); err != nil {
		return invalid("invalid JSON")
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return invalid("invalid JSON or unknown field")
	}
	return nil
}

func readBody(r *http.Request) ([]byte, error) {
	data, err := io.ReadAll(r.Body)
	if tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {
		return nil, &apiError{status: 413, code: "too_large", message: "request body too large"}
	} else if err != nil {
		return nil, invalid("the body could not be read")
	}
	return data, nil
}

// name checks a label a person chose.
func name(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || utf8.RuneCountInString(value) > 100 || strings.ContainsFunc(value, unicode.IsControl) {
		return "", invalid("a name needs 1 to 100 printable characters")
	}
	return value, nil
}

func pageSize(r *http.Request) (int, error) {
	text := r.URL.Query().Get("limit")
	if text == "" {
		return 50, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > 200 {
		return 0, invalid("limit must be between 1 and 200")
	}
	return n, nil
}

// query returns a parameter of bounded length without control characters.
func query(r *http.Request, key string) (string, error) {
	value := r.URL.Query().Get(key)
	if len(value) > 256 || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return "", invalid("invalid parameter " + key)
	}
	return value, nil
}

// id returns the path's ID; anything malformed is simply not found.
func id(r *http.Request) (string, error) {
	value := r.PathValue("id")
	if !security.ValidIdentifier(value) {
		return "", errNotFound
	}
	return value, nil
}

// audit records a change. A failure is logged and does not undo the change.
func (a *API) audit(r *http.Request, user store.User, project, action, target string) {
	entry := store.AuditEntry{OrganizationID: user.OrganizationID, Actor: user.Email, Action: action,
		Target: target, IP: a.clientIP(r)}
	if project != "" {
		entry.ProjectID = &project
	}
	if err := a.store.Audit(context.WithoutCancel(r.Context()), entry); err != nil {
		a.log.Error("writing the audit log", "action", action, "error", err)
	}
}
