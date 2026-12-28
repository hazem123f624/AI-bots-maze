package server_test

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/central/api"
	"dsf.local/dsf/central/servertest"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/central/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

type incidentList struct {
	Items []store.Incident
}

func incidents(c *servertest.Client, project string) []store.Incident {
	var out incidentList
	c.Do("GET", "/api/v1/projects/"+project+"/incidents", nil, 200, &out)
	return out.Items
}

// From sign-in to a resolved incident.
func TestIncidentLifecycle(t *testing.T) {
	s := servertest.Start(t, nil)
	owner, _ := s.Owner("Acme", "owner@example.invalid")
	project := owner.Project("shop")
	agent := owner.Enrol(project.ID, "web-1")

	var rule struct{ ID, Destination string }
	owner.Do("POST", "/api/v1/projects/"+project.ID+"/alert-rules",
		map[string]any{"name": "screen", "channel": "dashboard", "min_priority": "medium"}, 201, &rule)

	agent.Do("POST", "/api/v1/agents/heartbeat", agent.Envelope(map[string]any{
		"version": "test", "health": map[string]any{"status": "ok"},
		"inventory": map[string]any{
			"decoys": []any{
				map[string]any{"resource_id": "r1", "set_id": "s1", "kind": "database", "name": "db/a.sql", "status": "active"},
				map[string]any{"resource_id": "r2", "set_id": "s1", "kind": "cloud", "name": "cloud/b.ini", "status": "active"},
			},
			"canaries": []any{map[string]any{"id": "c1", "set_id": "s1", "type": "api_token", "status": "active"}},
		},
	}), 200, nil)

	now := time.Now()
	first := agent.Event("evt_00001", "decoy.file.read", "r1", "", now.Add(-3*time.Second))
	answer := agent.Upload(first,
		agent.Event("evt_00002", "decoy.file.read", "r2", "", now.Add(-2*time.Second)),
		agent.Event("evt_00003", "credential.usage_attempted", "c1", "", now.Add(-time.Second)))
	if answer.Accepted != 3 || answer.Duplicates != 0 || len(answer.Rejected) != 0 {
		t.Fatalf("%+v", answer)
	}
	if again := agent.Upload(first); again.Accepted != 0 || again.Duplicates != 1 {
		t.Fatalf("delivering twice: %+v", again)
	}

	var found []store.Incident
	servertest.Eventually(t, "an incident", func() bool {
		found = incidents(owner, project.ID)
		return len(found) == 1 && found[0].Score == 70
	})
	incident := found[0]
	if incident.Priority != "high" || incident.Status != "open" || !strings.Contains(incident.Title, "anary") {
		t.Errorf("%+v", incident)
	}
	var detail struct {
		Incident store.Incident
		Events   []store.Event
	}
	body := owner.Do("GET", "/api/v1/incidents/"+incident.ID, nil, 200, &detail)
	for _, want := range []string{"canary_use", "multiple_decoys", "one decoy set", "points", "evt_00003"} {
		if !strings.Contains(body, want) {
			t.Errorf("the explanation lacks %q", want)
		}
	}
	if len(detail.Events) != 3 || detail.Events[0].EventID != "evt_00001" {
		t.Errorf("events %+v", detail.Events)
	}

	var notifications struct{ Items []store.Notification }
	servertest.Eventually(t, "a notification", func() bool {
		owner.Do("GET", "/api/v1/projects/"+project.ID+"/notifications", nil, 200, &notifications)
		return len(notifications.Items) == 1
	})
	owner.Do("POST", "/api/v1/notifications/"+notifications.Items[0].ID+"/acknowledge", nil, 200, nil)

	owner.Do("PATCH", "/api/v1/incidents/"+incident.ID, map[string]any{"status": "resolved"}, 200, &detail)
	if detail.Incident.Status != "resolved" || detail.Incident.ResolvedAt == nil {
		t.Errorf("%+v", detail.Incident)
	}
	owner.Do("PATCH", "/api/v1/incidents/"+incident.ID, map[string]any{"status": "gone"}, 400, nil)
	// New activity reopens it rather than hiding behind the old judgement.
	agent.Upload(agent.Event("evt_00004", "decoy.file.read", "r1", "", time.Now()))
	servertest.Eventually(t, "the incident to reopen", func() bool {
		found = incidents(owner, project.ID)
		return len(found) == 1 && found[0].Status == "open"
	})

	var overview store.Overview
	owner.Do("GET", "/api/v1/overview", nil, 200, &overview)
	if overview.Projects != 1 || overview.Agents != 1 || overview.AgentsOnline != 1 || overview.Events24h != 4 {
		t.Errorf("%+v", overview)
	}
	for _, path := range []string{"/events?severity=high&q=decoy&limit=2", "/agents", "/decoys", "/canaries", "/policies"} {
		owner.Do("GET", "/api/v1/projects/"+project.ID+path, nil, 200, nil)
	}
	log := owner.Do("GET", "/api/v1/audit-logs", nil, 200, nil)
	for _, action := range []string{"login", "project.create", "agent.enrolment_token", "agent.register",
		"alert_rule.create", "incident.resolved", "notification.acknowledge"} {
		if !strings.Contains(log, `"`+action+`"`) {
			t.Errorf("not audited: %s", action)
		}
	}
}

func TestPagination(t *testing.T) {
	s := servertest.Start(t, nil)
	owner, _ := s.Owner("Acme", "owner@example.invalid")
	project := owner.Project("shop")
	agent := owner.Enrol(project.ID, "web-1")
	var records []map[string]any
	for i := range 7 {
		records = append(records, agent.Event(fmt.Sprintf("evt_%05d", i), "decoy.file.read", "r", "", time.Now()))
	}
	agent.Upload(records...)
	seen := map[string]bool{}
	cursor, pages := "", 0
	for {
		var page store.Page[store.Event]
		owner.Do("GET", "/api/v1/projects/"+project.ID+"/events?limit=3&cursor="+cursor, nil, 200, &page)
		pages++
		for _, e := range page.Items {
			if seen[e.EventID] {
				t.Fatal("repeated", e.EventID)
			}
			seen[e.EventID] = true
		}
		if cursor = page.Next; cursor == "" {
			break
		}
	}
	if len(seen) != 7 || pages != 3 {
		t.Errorf("%d events in %d pages", len(seen), pages)
	}
	for _, bad := range []string{"cursor=!!!", "limit=0", "limit=201", "severity=urgent", "q=%00"} {
		owner.Do("GET", "/api/v1/projects/"+project.ID+"/events?"+bad, nil, 400, nil)
	}
}

// Another organisation gets exactly what it would get for things that do not
// exist, on every route that names one.
func TestTenantIsolation(t *testing.T) {
	s := servertest.Start(t, nil)
	alice, _ := s.Owner("Alpha", "alice@example.invalid")
	bob, bobUser := s.Owner("Beta", "bob@example.invalid")
	project := alice.Project("secret-project")
	agent := alice.Enrol(project.ID, "secret-agent")
	agent.Upload(agent.Event("evt_secret", "credential.usage_confirmed", "c1", "actor_secret", time.Now()))
	var rule struct{ ID string }
	alice.Do("POST", "/api/v1/projects/"+project.ID+"/alert-rules",
		map[string]any{"name": "screen", "channel": "dashboard", "min_priority": "low"}, 201, &rule)
	var found []store.Incident
	var notifications struct{ Items []store.Notification }
	servertest.Eventually(t, "an incident and notification", func() bool {
		found = incidents(alice, project.ID)
		alice.Do("GET", "/api/v1/projects/"+project.ID+"/notifications", nil, 200, &notifications)
		return len(found) == 1 && len(notifications.Items) == 1
	})
	aliceUsers := struct{ Items []store.User }{}
	alice.Do("GET", "/api/v1/users", nil, 200, &aliceUsers)

	base := "/api/v1/projects/" + project.ID
	policy := map[string]any{"window_seconds": 600, "weights": map[string]int{}, "enumeration_count": 3,
		"enumeration_seconds": 60, "probing_count": 5, "incident_threshold": 10, "medium_score": 10,
		"high_score": 20, "critical_score": 30, "rules": []any{}}
	attempts := []struct {
		method, path string
		body         any
	}{
		{"GET", base, nil}, {"GET", base + "/events", nil}, {"GET", base + "/incidents", nil},
		{"GET", base + "/agents", nil}, {"GET", base + "/decoys", nil}, {"GET", base + "/canaries", nil},
		{"GET", base + "/policies", nil}, {"POST", base + "/policies", policy},
		{"POST", base + "/enrolment-tokens", nil}, {"GET", base + "/alert-rules", nil},
		{"POST", base + "/alert-rules", map[string]any{"name": "x", "channel": "dashboard", "min_priority": "low"}},
		{"GET", base + "/notifications", nil}, {"GET", "/api/v1/overview?project_id=" + project.ID, nil},
		{"GET", "/api/v1/incidents/" + found[0].ID, nil},
		{"PATCH", "/api/v1/incidents/" + found[0].ID, map[string]any{"status": "resolved"}},
		{"PATCH", "/api/v1/alert-rules/" + rule.ID, map[string]any{"enabled": false}},
		{"DELETE", "/api/v1/alert-rules/" + rule.ID, nil},
		{"POST", "/api/v1/notifications/" + notifications.Items[0].ID + "/acknowledge", nil},
		{"GET", "/api/v1/agents/" + agent.AgentID + "/health", nil},
		{"POST", "/api/v1/agents/" + agent.AgentID + "/rotate-token", nil},
		{"DELETE", "/api/v1/agents/" + agent.AgentID, nil},
		{"DELETE", "/api/v1/users/" + aliceUsers.Items[0].ID, nil},
	}
	// Every route that names a tenant's thing must be tried above.
	routes, err := api.New(api.Options{Iterations: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes.Routes() {
		if !strings.Contains(route.Pattern, "{id}") {
			continue
		}
		tried := false
		for _, a := range attempts {
			pattern := "^" + strings.ReplaceAll(route.Pattern, "{id}", "[^/]+") + "$"
			path, _, _ := strings.Cut(a.path, "?")
			tried = tried || a.method == route.Method && regexp.MustCompile(pattern).MatchString(path)
		}
		if !tried {
			t.Errorf("isolation of %s %s is not tested", route.Method, route.Pattern)
		}
	}
	for _, a := range attempts {
		body := bob.Do(a.method, a.path, a.body, 404, nil)
		if strings.Contains(body, "secret") {
			t.Errorf("%s %s leaks: %s", a.method, a.path, body)
		}
	}
	// Lists that need no ID show only one's own.
	for _, path := range []string{"/api/v1/projects", "/api/v1/overview", "/api/v1/users", "/api/v1/audit-logs"} {
		if body := bob.Do("GET", path, nil, 200, nil); strings.Contains(body, "secret") ||
			strings.Contains(body, "alice@") || !strings.Contains(body+bobUser.Email, "bob@") {
			t.Errorf("%s: %s", path, body)
		}
	}
	// Nothing was changed, and Alice's agent still works.
	if after := incidents(alice, project.ID); after[0].Status != "open" {
		t.Error("status changed by another tenant")
	}
	agent.Upload(agent.Event("evt_after", "decoy.file.read", "r", "", time.Now()))

	// An agent can speak for nobody but itself.
	mallory := bob.Enrol(bob.Project("own").ID, "mallory")
	forged := mallory.Envelope(map[string]any{"events": []any{agent.Event("evt_forged", "decoy.file.read", "r", "", time.Now())}})
	forged["project_id"], forged["agent_id"] = project.ID, agent.AgentID
	mallory.Do("POST", "/api/v1/events/batch", forged, 403, nil)
	mallory.Do("POST", "/api/v1/agents/heartbeat", forged, 403, nil)
	answer := mallory.Upload(agent.Event("evt_forged", "decoy.file.read", "r", "", time.Now()))
	if answer.Accepted != 0 || len(answer.Rejected) != 1 || answer.Rejected[0].Reason != "wrong identity" {
		t.Errorf("%+v", answer)
	}
	// The same event ID in another project is another event.
	if own := mallory.Upload(mallory.Event("evt_secret", "decoy.file.read", "r", "", time.Now())); own.Accepted != 1 {
		t.Errorf("%+v", own)
	}
}

func TestAuthenticationAndRoles(t *testing.T) {
	s := servertest.Start(t, nil)
	owner, user := s.Owner("Acme", "owner@example.invalid")
	viewer := s.User(user.OrganizationID, "viewer@example.invalid", store.RoleViewer)
	analyst := s.User(user.OrganizationID, "analyst@example.invalid", store.RoleAnalyst)
	admin := s.User(user.OrganizationID, "admin@example.invalid", store.RoleAdmin)

	anonymous := s.Anonymous()
	anonymous.Do("GET", "/healthz", nil, 200, nil)
	anonymous.Do("GET", "/api/v1/projects", nil, 401, nil)
	anonymous.Do("POST", "/api/v1/events/batch", "{}", 401, nil)
	anonymous.Do("POST", "/api/v1/agents/register", `{"name":"x"}`, 401, nil)
	anonymous.Do("GET", "/api/v1/nothing", nil, 404, nil)

	viewer.Do("GET", "/api/v1/projects", nil, 200, nil)
	viewer.Do("POST", "/api/v1/projects", map[string]any{"name": "x"}, 403, nil)
	analyst.Do("POST", "/api/v1/projects", map[string]any{"name": "x"}, 403, nil)
	analyst.Do("GET", "/api/v1/audit-logs", nil, 403, nil)
	admin.Do("POST", "/api/v1/users", map[string]any{"email": "x@example.invalid", "password": servertest.Password, "role": "viewer"}, 403, nil)
	admin.Do("POST", "/api/v1/projects", map[string]any{"name": "by-admin"}, 201, nil)

	// A session alone is not enough to change something.
	forged := s.Anonymous()
	forged.Cookie, forged.Header = owner.Cookie, http.Header{}
	forged.Do("POST", "/api/v1/projects", map[string]any{"name": "csrf"}, 403, nil)
	forged.Header = http.Header{"X-Dsf-Csrf": {"1"}, "Origin": {"https://elsewhere.invalid"}}
	forged.Do("POST", "/api/v1/projects", map[string]any{"name": "csrf"}, 403, nil)
	owner.Do("POST", "/api/v1/projects", `{"name":"a","extra":1}`, 400, nil)
	owner.Do("POST", "/api/v1/projects", `{"name":""}`, 400, nil)
	owner.Do("POST", "/api/v1/projects", `{"name":"`+strings.Repeat("a", 100_000)+`"}`, 413, nil)
	owner.Do("POST", "/api/v1/projects", map[string]any{"name": "dup"}, 201, nil)
	owner.Do("POST", "/api/v1/projects", map[string]any{"name": "dup"}, 409, nil)

	owner.Do("POST", "/api/v1/users", map[string]any{"email": "new@example.invalid", "password": "short", "role": "viewer"}, 400, nil)
	var created store.User
	body := owner.Do("POST", "/api/v1/users",
		map[string]any{"email": "new@example.invalid", "password": servertest.Password, "role": "viewer"}, 201, &created)
	if strings.Contains(body, "pbkdf2") {
		t.Error("a password hash was returned")
	}
	session := s.Login("new@example.invalid")
	owner.Do("DELETE", "/api/v1/users/"+created.ID, nil, 200, nil)
	session.Do("GET", "/api/v1/auth/me", nil, 401, nil)
	owner.Do("DELETE", "/api/v1/users/"+user.ID, nil, 404, nil) // owners stay

	// Changing a password ends other sessions and the old password.
	first, second := s.Login("analyst@example.invalid"), analyst
	change := map[string]string{"current_password": "wrong password here", "new_password": "another long password"}
	first.Do("POST", "/api/v1/auth/password", change, 403, nil)
	change["current_password"] = servertest.Password
	first.Do("POST", "/api/v1/auth/password", change, 200, nil)
	first.Do("GET", "/api/v1/auth/me", nil, 200, nil)
	second.Do("GET", "/api/v1/auth/me", nil, 401, nil)
	anonymous.Do("POST", "/api/v1/auth/login",
		map[string]string{"email": "analyst@example.invalid", "password": servertest.Password}, 401, nil)

	viewer.Do("POST", "/api/v1/auth/logout", nil, 200, nil)
	viewer.Do("GET", "/api/v1/auth/me", nil, 401, nil)

	anonymous.Do("POST", "/api/v1/auth/login", map[string]string{"email": "nobody@example.invalid", "password": "x"}, 401, nil)
	limited := false
	for range 15 {
		response := anonymous.Send("POST", "/api/v1/auth/login",
			map[string]string{"email": "owner@example.invalid", "password": "wrong password here"})
		response.Body.Close()
		if response.StatusCode == http.StatusTooManyRequests {
			limited = response.Header.Get("Retry-After") != ""
			break
		}
	}
	if !limited {
		t.Error("password guessing is not limited")
	}
}

func TestAgentCredentials(t *testing.T) {
	s := servertest.Start(t, nil)
	owner, _ := s.Owner("Acme", "owner@example.invalid")
	project := owner.Project("shop")

	var enrolment struct{ Token string }
	owner.Do("POST", "/api/v1/projects/"+project.ID+"/enrolment-tokens", nil, 201, &enrolment)
	once := s.Anonymous()
	once.Token = enrolment.Token
	once.Do("POST", "/api/v1/agents/register", map[string]any{"name": "a"}, 201, nil)
	once.Do("POST", "/api/v1/agents/register", map[string]any{"name": "b"}, 401, nil)
	// An enrolment token uploads nothing.
	once.Do("POST", "/api/v1/events/batch", "{}", 401, nil)

	agent := owner.Enrol(project.ID, "web")
	beat := agent.Envelope(nil)
	agent.Do("POST", "/api/v1/agents/heartbeat", beat, 200, nil)
	// An agent token reads nothing.
	agent.Do("GET", "/api/v1/projects", nil, 401, nil)

	old := agent.Token
	var rotated struct{ Token string }
	owner.Do("POST", "/api/v1/agents/"+agent.AgentID+"/rotate-token", nil, 200, &rotated)
	agent.Do("POST", "/api/v1/agents/heartbeat", beat, 401, nil)
	agent.Token = rotated.Token
	agent.Do("POST", "/api/v1/agents/heartbeat", beat, 200, nil)
	if old == rotated.Token {
		t.Error("not rotated")
	}
	owner.Do("DELETE", "/api/v1/agents/"+agent.AgentID, nil, 200, nil)
	body := agent.Do("POST", "/api/v1/agents/heartbeat", beat, 401, nil)
	if !strings.Contains(body, "protocol_version") {
		t.Error("an agent cannot tell this answer is from a DSF server")
	}
}

func TestIngestionDistrustsAgents(t *testing.T) {
	s := servertest.Start(t, nil)
	owner, _ := s.Owner("Acme", "owner@example.invalid")
	agent := owner.Enrol(owner.Project("shop").ID, "web")
	now := time.Now()

	secret := agent.Event("evt_secret", "decoy.file.read", "r", "", now)
	secret["event"].(map[string]any)["metadata"] = map[string]any{"password": "hunter2hunter2", "note": "ok"}
	nul := agent.Event("evt_nul_x", "decoy.file.read", "r", "", now)
	nul["event"].(map[string]any)["metadata"] = map[string]any{"note": "a\x00b"}
	huge := `{"protocol_version":"1.0","project_id":"` + agent.ProjectID + `","agent_id":"` + agent.AgentID +
		`","events":[{"event":{}}],"pad":"` + strings.Repeat("a", 2<<20) + `"}`
	agent.Do("POST", "/api/v1/events/batch", huge, 413, nil)
	agent.Do("POST", "/api/v1/events/batch", `{`, 400, nil)
	agent.Do("POST", "/api/v1/events/batch", agent.Envelope(map[string]any{"events": []any{}}), 400, nil)

	future := agent.Event("evt_future", "decoy.file.read", "r", "", now.Add(100*time.Hour))
	answer := agent.Upload(secret, nul, future,
		agent.Event("evt_type", "made.up.type", "r", "", now),
		map[string]any{"event": "nonsense"})
	if answer.Accepted != 2 || len(answer.Rejected) != 3 {
		t.Fatalf("%+v", answer)
	}
	var page store.Page[store.Event]
	body := owner.Do("GET", "/api/v1/projects/"+agent.ProjectID+"/events", nil, 200, &page)
	if strings.Contains(body, "hunter2") || !strings.Contains(body, "[REDACTED]") {
		t.Error("the secret was stored")
	}
	for _, e := range page.Items {
		if e.ObservedAt.After(time.Now()) {
			t.Error("an event lies in the future")
		}
	}
}
