// Package servertest starts a central server on a throwaway database and
// talks to it, for tests.
package servertest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/central/auth"
	"dsf.local/dsf/central/server"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/central/testdb"
)

// Password of every test user.
const Password = "a long test password"

// iterations keeps test sign-ins quick.
const iterations = 1000

// Server is a running server and direct access to its database.
type Server struct {
	T     testing.TB
	URL   string
	Store *store.Store
}

// Start runs a server; configure may change its settings.
func Start(t testing.TB, configure func(*server.Config)) *Server {
	t.Helper()
	database := testdb.New(t)
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	config := server.Config{
		Listen: "127.0.0.1:0", DatabaseURLFile: write("database", database),
		SecretKeyFile: write("key", strings.Repeat("ab", 32)),
	}
	if configure != nil {
		configure(&config)
	}
	log := slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelError}))
	s, err := server.Start(context.Background(), config, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	db, err := store.Open(context.Background(), database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return &Server{T: t, URL: "http://" + s.Address(), Store: db}
}

type testWriter struct{ t testing.TB }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

// Client calls the API as one user or agent.
type Client struct {
	T      testing.TB
	URL    string
	Cookie string // session cookie value
	Token  string // bearer token
	// Header is added to every request; X-DSF-CSRF is set by default.
	Header http.Header
}

// Anonymous returns a client with no credentials.
func (s *Server) Anonymous() *Client {
	return &Client{T: s.T, URL: s.URL, Header: http.Header{"X-Dsf-Csrf": {"1"}}}
}

// Owner creates an organisation and returns its owner, signed in.
func (s *Server) Owner(organization, email string) (*Client, store.User) {
	s.T.Helper()
	hash, err := auth.HashPassword(Password, iterations)
	if err != nil {
		s.T.Fatal(err)
	}
	user, err := s.Store.CreateOrganizationOwner(context.Background(), organization, email, hash)
	if err != nil {
		s.T.Fatal(err)
	}
	return s.Login(email), user
}

// User adds a user with a role to the owner's organisation and signs in.
func (s *Server) User(orgID, email string, role store.Role) *Client {
	s.T.Helper()
	hash, err := auth.HashPassword(Password, iterations)
	if err != nil {
		s.T.Fatal(err)
	}
	if _, err := s.Store.CreateUser(context.Background(), orgID, email, hash, role); err != nil {
		s.T.Fatal(err)
	}
	return s.Login(email)
}

// Login signs in with Password.
func (s *Server) Login(email string) *Client {
	s.T.Helper()
	c := s.Anonymous()
	response := c.Send("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": Password})
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		s.T.Fatalf("login %s: %s", email, response.Status)
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == "dsf_session" {
			if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
				s.T.Error("the session cookie is not protected")
			}
			c.Cookie = cookie.Value
		}
	}
	return c
}

// Send makes a request; the caller closes the body. body may be a string, to
// send as it is, or anything to encode.
func (c *Client) Send(method, path string, body any) *http.Response {
	c.T.Helper()
	var reader io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		reader = strings.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			c.T.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	request, err := http.NewRequest(method, c.URL+path, reader)
	if err != nil {
		c.T.Fatal(err)
	}
	for key, values := range c.Header {
		request.Header[key] = values
	}
	if body != nil && request.Header.Get("Content-Type") == "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if c.Cookie != "" {
		request.AddCookie(&http.Cookie{Name: "dsf_session", Value: c.Cookie})
	}
	if c.Token != "" {
		request.Header.Set("Authorization", "Bearer "+c.Token)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		c.T.Fatal(err)
	}
	return response
}

// Do sends a request, requires the status and decodes the answer into out,
// which may be nil. It returns the raw answer.
func (c *Client) Do(method, path string, body any, status int, out any) string {
	c.T.Helper()
	response := c.Send(method, path, body)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		c.T.Fatal(err)
	}
	if response.StatusCode != status {
		c.T.Fatalf("%s %s: %d, want %d: %s", method, path, response.StatusCode, status, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			c.T.Fatalf("%s %s: %v: %s", method, path, err, data)
		}
	}
	return string(data)
}

// Project creates a project.
func (c *Client) Project(name string) store.Project {
	c.T.Helper()
	var p store.Project
	c.Do("POST", "/api/v1/projects", map[string]any{"name": name}, 201, &p)
	return p
}

// Agent is an enrolled agent.
type Agent struct {
	*Client
	AgentID   string `json:"agent_id"`
	ProjectID string `json:"project_id"`
}

// Enrol registers an agent in a project.
func (c *Client) Enrol(projectID, name string) Agent {
	c.T.Helper()
	var enrolment struct{ Token string }
	c.Do("POST", "/api/v1/projects/"+projectID+"/enrolment-tokens", nil, 201, &enrolment)
	agent := Agent{Client: &Client{T: c.T, URL: c.URL, Token: enrolment.Token}}
	var registered struct {
		AgentID   string `json:"agent_id"`
		ProjectID string `json:"project_id"`
		Token     string `json:"token"`
	}
	agent.Do("POST", "/api/v1/agents/register", map[string]string{"name": name}, 201, &registered)
	agent.AgentID, agent.ProjectID, agent.Token = registered.AgentID, registered.ProjectID, registered.Token
	return agent
}

// Event builds an upload record. Zero values are filled in.
func (a Agent) Event(id, eventType, resourceID, actor string, at time.Time) map[string]any {
	source := map[string]any{"integration": "test"}
	if actor != "" {
		source["actor_ref"] = actor
	}
	event := map[string]any{"event_id": id, "schema_version": "1.0", "project_id": a.ProjectID, "agent_id": a.AgentID,
		"event_type": eventType, "severity": "high", "timestamp": at.UTC().Format(time.RFC3339Nano), "source": source}
	if resourceID != "" {
		event["resource_id"] = resourceID
	}
	return map[string]any{"event": event}
}

// Upload sends records and returns the answer.
func (a Agent) Upload(records ...map[string]any) (answer struct {
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
	Rejected   []struct {
		EventID string `json:"event_id"`
		Reason  string `json:"reason"`
	} `json:"rejected"`
}) {
	a.T.Helper()
	a.Do("POST", "/api/v1/events/batch", a.Envelope(map[string]any{"events": records}), 200, &answer)
	return answer
}

// Envelope adds the protocol fields to a message.
func (a Agent) Envelope(fields map[string]any) map[string]any {
	out := map[string]any{"protocol_version": "1.0", "project_id": a.ProjectID, "agent_id": a.AgentID}
	for k, v := range fields {
		out[k] = v
	}
	return out
}

// Eventually waits for the condition.
func Eventually(t testing.TB, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !condition(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}
