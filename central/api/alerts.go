package api

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"dsf.local/dsf/central/store"
	"dsf.local/dsf/core/correlation"
)

var channels = []string{"dashboard", "email", "slack", "discord", "webhook"}

func contains(list []string, value string) bool { return slices.Contains(list, value) }

// ruleView shows where a rule sends without revealing the address, which is
// often itself a credential.
type ruleView struct {
	store.Rule
	Destination string `json:"destination,omitempty"`
	Signed      bool   `json:"signed"`
}

func (a *API) viewRule(r store.Rule) ruleView {
	out := ruleView{Rule: r, Signed: len(r.Secret) > 0}
	target, err := a.options.Sealer.Open(r.Target)
	if err != nil {
		out.Destination = "(cannot be read with this key)"
		return out
	}
	out.Destination = mask(r.Channel, target)
	return out
}

func mask(channel, target string) string {
	switch {
	case target == "":
		return ""
	case channel == "email":
		local, domain, _ := strings.Cut(target, "@")
		return local[:min(1, len(local))] + "***@" + domain
	}
	u, err := url.Parse(target)
	if err != nil {
		return "***"
	}
	return u.Scheme + "://" + u.Host + "/***"
}

func (a *API) listRules(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	rules, err := a.store.Rules(r.Context(), project.OrganizationID, project.ID)
	if err != nil {
		return err
	}
	views := make([]ruleView, len(rules))
	for i, rule := range rules {
		views[i] = a.viewRule(rule)
	}
	return ok(w, map[string]any{"items": views})
}

func (a *API) createRule(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	var in struct {
		Name        string `json:"name"`
		Channel     string `json:"channel"`
		Target      string `json:"target"`
		Secret      string `json:"secret"`
		MinPriority string `json:"min_priority"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	label, err := name(in.Name)
	if err != nil {
		return err
	}
	switch {
	case !contains(channels, in.Channel):
		return invalid("channel must be dashboard, email, slack, discord or webhook")
	case correlation.Priority(in.MinPriority).Rank() == 0:
		return invalid("min_priority must be low, medium, high or critical")
	case len(in.Target) > 2048 || len(in.Secret) > 256:
		return invalid("target or secret too long")
	case in.Secret != "" && in.Channel != "webhook":
		return invalid("only webhooks take a signing secret")
	case in.Channel == "dashboard" && in.Target != "":
		return invalid("the dashboard channel takes no target")
	}
	if in.Channel != "dashboard" && a.options.CheckTarget != nil {
		if err := a.options.CheckTarget(in.Channel, in.Target); err != nil {
			return invalid(err.Error())
		}
	}
	user := userFrom(r)
	rule, err := a.store.CreateRule(r.Context(), user.OrganizationID, store.Rule{
		ProjectID: project.ID, Name: label, Channel: in.Channel, MinPriority: in.MinPriority, Enabled: true,
		Target: a.options.Sealer.Seal(in.Target), Secret: a.options.Sealer.Seal(in.Secret),
	})
	if err != nil {
		return err
	}
	a.audit(r, user, project.ID, "alert_rule.create", rule.ID)
	write(w, http.StatusCreated, a.viewRule(rule))
	return nil
}

func (a *API) patchRule(w http.ResponseWriter, r *http.Request) error {
	ruleID, err := id(r)
	if err != nil {
		return err
	}
	var in struct {
		Name        *string `json:"name"`
		MinPriority *string `json:"min_priority"`
		Enabled     *bool   `json:"enabled"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	user := userFrom(r)
	rule, err := a.store.Rule(r.Context(), user.OrganizationID, ruleID)
	if err != nil {
		return err
	}
	if in.Name != nil {
		if rule.Name, err = name(*in.Name); err != nil {
			return err
		}
	}
	if in.MinPriority != nil {
		if correlation.Priority(*in.MinPriority).Rank() == 0 {
			return invalid("min_priority must be low, medium, high or critical")
		}
		rule.MinPriority = *in.MinPriority
	}
	if in.Enabled != nil {
		rule.Enabled = *in.Enabled
	}
	if err := a.store.UpdateRule(r.Context(), user.OrganizationID, rule); err != nil {
		return err
	}
	a.audit(r, user, rule.ProjectID, "alert_rule.update", rule.ID)
	return ok(w, a.viewRule(rule))
}

func (a *API) deleteRule(w http.ResponseWriter, r *http.Request) error {
	ruleID, err := id(r)
	if err != nil {
		return err
	}
	user := userFrom(r)
	if err := a.store.DeleteRule(r.Context(), user.OrganizationID, ruleID); err != nil {
		return err
	}
	a.audit(r, user, "", "alert_rule.delete", ruleID)
	return ok(w, struct{}{})
}

func (a *API) listNotifications(w http.ResponseWriter, r *http.Request) error {
	project, err := a.project(r)
	if err != nil {
		return err
	}
	limit, err := pageSize(r)
	if err != nil {
		return err
	}
	after, err := query(r, "cursor")
	if err != nil {
		return err
	}
	notifications, err := a.store.Notifications(r.Context(), project.OrganizationID, project.ID, after, limit)
	if err != nil {
		return err
	}
	return ok(w, notifications)
}

func (a *API) acknowledge(w http.ResponseWriter, r *http.Request) error {
	notificationID, err := id(r)
	if err != nil {
		return err
	}
	user := userFrom(r)
	project, err := a.store.Acknowledge(r.Context(), user.OrganizationID, notificationID, user.Email)
	if err != nil {
		return err
	}
	a.audit(r, user, project, "notification.acknowledge", notificationID)
	return ok(w, struct{}{})
}
