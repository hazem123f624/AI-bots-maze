package api

import (
	"net/http"
	"time"

	"dsf.local/dsf/central/auth"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/core/correlation"
	"dsf.local/dsf/core/security"
)

// enrolmentTTL is how long a registration token works.
const enrolmentTTL = time.Hour

// project resolves the path's project within the caller's organisation.
func (a *API) project(r *http.Request) (store.Project, error) {
	projectID, err := id(r)
	if err != nil {
		return store.Project{}, err
	}
	return a.store.Project(r.Context(), userFrom(r).OrganizationID, projectID)
}

func (a *API) overview(w http.ResponseWriter, r *http.Request) error {
	org := userFrom(r).OrganizationID
	projectID, err := query(r, "project_id")
	if err != nil {
		return err
	}
	if projectID != "" {
		if _, err := a.store.Project(r.Context(), org, projectID); err != nil {
			return err
		}
	}
	overview, err := a.store.Overview(r.Context(), org, projectID)
	if err != nil {
		return err
	}
	return ok(w, overview)
}

func (a *API) listProjects(w http.ResponseWriter, r *http.Request) error {
	projects, err := a.store.Projects(r.Context(), userFrom(r).OrganizationID)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"items": projects})
}

func (a *API) createProject(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name          string `json:"name"`
		RetentionDays int    `json:"retention_days"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	label, err := name(in.Name)
	if err != nil {
		return err
	}
	if in.RetentionDays == 0 {
		in.RetentionDays = 90
	}
	if in.RetentionDays < 1 || in.RetentionDays > 3650 {
		return invalid("retention_days must be between 1 and 3650")
	}
	user := userFrom(r)
	project, err := a.store.CreateProject(r.Context(), user.OrganizationID, label, in.RetentionDays)
	if err != nil {
		return err
	}
	a.audit(r, user, project.ID, "project.create", project.ID)
	write(w, http.StatusCreated, project)
	return nil
}

func (a *API) getProject(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	return ok(w, project)
}

func (a *API) listEvents(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	limit, err := pageSize(r)
	if err != nil {
		return err
	}
	var f store.EventFilter
	var severity, after string
	for key, out := range map[string]*string{"type": &f.Type, "severity": &severity, "agent_id": &f.AgentID,
		"actor_ref": &f.ActorRef, "resource_id": &f.ResourceID, "q": &f.Search, "cursor": &after} {
		if *out, err = query(r, key); err != nil {
			return err
		}
	}
	if severity != "" {
		if f.MinSeverity = store.SeverityRank(severity); f.MinSeverity < 0 {
			return invalid("unknown severity")
		}
	}
	events, err := a.store.Events(r.Context(), project.OrganizationID, project.ID, f, after, limit)
	if err != nil {
		return err
	}
	return ok(w, events)
}

func (a *API) listIncidents(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	limit, err := pageSize(r)
	if err != nil {
		return err
	}
	var f store.IncidentFilter
	var after string
	for key, out := range map[string]*string{"status": &f.Status, "priority": &f.Priority, "cursor": &after} {
		if *out, err = query(r, key); err != nil {
			return err
		}
	}
	incidents, err := a.store.Incidents(r.Context(), project.OrganizationID, project.ID, f, after, limit)
	if err != nil {
		return err
	}
	return ok(w, incidents)
}

func (a *API) listAgents(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	agents, err := a.store.Agents(r.Context(), project.OrganizationID, project.ID)
	if err != nil {
		return err
	}
	views := make([]agentView, len(agents))
	for i, agent := range agents {
		views[i] = view(agent)
	}
	return ok(w, map[string]any{"items": views})
}

// agentView adds whether the agent has been heard from lately.
type agentView struct {
	store.Agent
	Online bool `json:"online"`
}

func view(a store.Agent) agentView {
	return agentView{a, a.RevokedAt == nil && a.LastSeenAt != nil && time.Since(*a.LastSeenAt) < store.OnlineWithin}
}

func (a *API) agentHealth(w http.ResponseWriter, r *http.Request) error {
	agentID, err := id(r)
	if err != nil {
		return err
	}
	agent, err := a.store.Agent(r.Context(), userFrom(r).OrganizationID, agentID)
	if err != nil {
		return err
	}
	return ok(w, view(agent))
}

func (a *API) listDecoys(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	decoys, err := a.store.Decoys(r.Context(), project.OrganizationID, project.ID)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"items": decoys})
}

func (a *API) listCanaries(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	canaries, err := a.store.Canaries(r.Context(), project.OrganizationID, project.ID)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"items": canaries})
}

func (a *API) getPolicy(w http.ResponseWriter, r *http.Request) error {
	projectID, err := id(r)
	if err != nil {
		return err
	}
	policy, err := a.store.Policy(r.Context(), userFrom(r).OrganizationID, projectID)
	if err != nil {
		return err
	}
	return ok(w, policy)
}

// setPolicy replaces the whole policy.
func (a *API) setPolicy(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	var policy correlation.Policy
	if err := decode(r, &policy); err != nil {
		return err
	}
	if err := policy.Validate(); err != nil {
		return invalid(err.Error())
	}
	user := userFrom(r)
	if err := a.store.SetPolicy(r.Context(), user.OrganizationID, project.ID, policy); err != nil {
		return err
	}
	a.audit(r, user, project.ID, "policy.update", project.ID)
	return ok(w, policy)
}

func (a *API) createEnrolmentToken(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	token, hash := auth.NewToken(auth.EnrolmentPrefix)
	user := userFrom(r)
	if err := a.store.CreateEnrolmentToken(r.Context(), user.OrganizationID, project.ID, hash, enrolmentTTL); err != nil {
		return err
	}
	a.audit(r, user, project.ID, "agent.enrolment_token", project.ID)
	write(w, http.StatusCreated, map[string]any{"token": token, "expires_in_seconds": int(enrolmentTTL.Seconds())})
	return nil
}

func (a *API) rotateToken(w http.ResponseWriter, r *http.Request) error {
	agentID, err := id(r)
	if err != nil {
		return err
	}
	token, hash := auth.NewToken(auth.AgentPrefix)
	user := userFrom(r)
	if err := a.store.RotateAgentToken(r.Context(), user.OrganizationID, agentID, hash); err != nil {
		return err
	}
	a.audit(r, user, "", "agent.rotate_token", agentID)
	return ok(w, map[string]string{"token": token})
}

func (a *API) revokeAgent(w http.ResponseWriter, r *http.Request) error {
	agentID, err := id(r)
	if err != nil {
		return err
	}
	user := userFrom(r)
	if err := a.store.RevokeAgent(r.Context(), user.OrganizationID, agentID); err != nil {
		return err
	}
	a.audit(r, user, "", "agent.revoke", agentID)
	return ok(w, struct{}{})
}

func (a *API) getIncident(w http.ResponseWriter, r *http.Request) error {
	incidentID, err := id(r)
	if err != nil {
		return err
	}
	incident, events, err := a.store.Incident(r.Context(), userFrom(r).OrganizationID, incidentID)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"incident": incident, "events": events})
}

func (a *API) patchIncident(w http.ResponseWriter, r *http.Request) error {
	incidentID, err := id(r)
	if err != nil {
		return err
	}
	var in struct {
		Status string `json:"status"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !security.ValidIdentifier(in.Status) || !contains(store.IncidentStatuses, in.Status) {
		return invalid("status must be open, acknowledged, investigating, resolved or false_positive")
	}
	user := userFrom(r)
	project, err := a.store.SetIncidentStatus(r.Context(), user.OrganizationID, incidentID, in.Status)
	if err != nil {
		return err
	}
	a.audit(r, user, project, "incident."+in.Status, incidentID)
	return a.getIncident(w, r)
}
