// Package processor turns stored events into incidents.
//
// Events are grouped only by evidence: the same actor reference, else the same
// decoy set of one agent, else the same resource of one agent. Events with
// none of these stand alone. One more piece of evidence links groups: an actor
// who uses a canary planted in a decoy set is linked to the events of that set
// that name no actor. Two actors are never joined, and closeness in time never
// joins anything; it only divides a group into separate incidents.
package processor

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"dsf.local/dsf/central/store"
	"dsf.local/dsf/core/correlation"
)

// GroupKey says which events an event belongs with.
func GroupKey(e store.Waiting) string {
	switch {
	case e.ActorRef != "":
		return "actor:" + e.ActorRef
	case e.SetID != "":
		return "set:" + e.AgentID + "/" + e.SetID
	case e.ResourceID != "":
		return "resource:" + e.AgentID + "/" + e.ResourceID
	}
	return "event:" + e.EventID
}

func groupedBy(key string) string {
	kind, rest, _ := strings.Cut(key, ":")
	switch kind {
	case "actor":
		return "the same actor reference, " + rest
	case "set":
		return "resources of one decoy set on one agent"
	case "resource":
		return "one resource on one agent"
	}
	return "a single event"
}

// Processor correlates waiting events.
type Processor struct {
	Store *store.Store
	Log   *slog.Logger
}

// Run processes until ctx ends, looking every interval and whenever woken.
func (p *Processor) Run(ctx context.Context, interval time.Duration, wake <-chan struct{}) {
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		if _, err := p.Once(ctx); err != nil && ctx.Err() == nil {
			p.Log.Error("correlating events", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-wake:
		}
	}
}

// Once processes every project with waiting events until none wait. It returns
// the number of events taken. A project that fails does not stop the others.
func (p *Processor) Once(ctx context.Context) (int, error) {
	projects, err := p.Store.PendingProjects(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	var failures []error
	for _, project := range projects {
		for ctx.Err() == nil {
			taken := 0
			_, err := p.Store.Process(ctx, project, func(tx *store.Processing) error {
				var err error
				taken, err = process(ctx, tx)
				return err
			})
			if err != nil {
				failures = append(failures, fmt.Errorf("project %s: %w", project, err))
				break
			}
			if taken == 0 {
				break
			}
			total += taken
		}
	}
	return total, errors.Join(failures...)
}

func process(ctx context.Context, tx *store.Processing) (int, error) {
	waiting, err := tx.Waiting(ctx)
	if err != nil {
		return 0, err
	}
	groups := make(map[string][]time.Time)
	ids, keys := make([]string, len(waiting)), make([]string, len(waiting))
	for i, event := range waiting {
		key := GroupKey(event)
		ids[i], keys[i] = event.EventID, key
		groups[key] = append(groups[key], event.At) // in time order
	}
	if err := tx.Grouped(ctx, ids, keys); err != nil {
		return 0, err
	}
	window := tx.Policy.Window()
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		times := groups[key]
		// A backlog can span several windows: each cluster is its own matter.
		start := 0
		for i := 1; i <= len(times); i++ {
			if i < len(times) && times[i].Sub(times[i-1]) <= window {
				continue
			}
			if err := assessCluster(ctx, tx, key, times[start], times[i-1]); err != nil {
				return 0, err
			}
			start = i
		}
	}
	return len(waiting), nil
}

// assessCluster evaluates what one cluster of new events belongs to.
func assessCluster(ctx context.Context, tx *store.Processing, key string, from, to time.Time) error {
	if strings.HasPrefix(key, "set:") {
		actors, err := tx.ActorsUsingSet(ctx, key, from, to)
		if err != nil {
			return err
		}
		// The set's events are part of those actors' stories, not a third one.
		for _, actor := range actors {
			if err := assess(ctx, tx, "actor:"+actor, from, to.Add(tx.Policy.Window())); err != nil {
				return err
			}
		}
		if len(actors) > 0 {
			return nil
		}
	}
	return assess(ctx, tx, key, from, to)
}

// assess evaluates one group, with what is linked to it, around a span.
func assess(ctx context.Context, tx *store.Processing, key string, from, to time.Time) error {
	window := tx.Policy.Window()
	keys, grouping := []string{key}, groupedBy(key)
	if actor, isActor := strings.CutPrefix(key, "actor:"); isActor {
		sets, err := tx.SetsUsedBy(ctx, actor, from, to)
		if err != nil {
			return err
		}
		if len(sets) > 0 {
			keys = append(keys, sets...)
			grouping += "; and the decoy set holding a canary that actor used"
		}
	}
	incident, err := tx.NearestIncident(ctx, keys, from, to)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	signals, err := tx.Signals(ctx, keys, from.Add(-window), to, incident.ID)
	if err != nil || len(signals) == 0 {
		return err
	}
	a := correlation.Evaluate(signals, tx.Policy)
	exists := incident.ID != ""
	if !exists && !a.Incident {
		return nil
	}
	if exists {
		old, err := store.DecodeAssessment(incident.Assessment)
		if err != nil {
			return err
		}
		// Evidence already recorded is not undone by a later policy.
		raised := a.Priority.Rank() > old.Priority.Rank()
		a.Score = max(a.Score, old.Score)
		if !raised {
			a.Priority = old.Priority
		}
		if incident.Status == "resolved" || incident.Status == "false_positive" && raised {
			incident.Status = "open"
		}
	}
	data, err := json.Marshal(store.Assessment{Assessment: a, GroupedBy: grouping})
	if err != nil {
		return err
	}
	ids := make([]string, len(signals))
	first, last := signals[0].At, signals[0].At
	for i, s := range signals {
		ids[i] = s.EventID
		first, last = minTime(first, s.At), maxTime(last, s.At)
	}
	incident.GroupKey, incident.Title = key, Title(a)
	incident.Priority, incident.Score, incident.Assessment = string(a.Priority), a.Score, data
	incident.FirstEventAt, incident.LastEventAt = first, last
	id, err := tx.SaveIncident(ctx, incident, ids)
	if err != nil {
		return err
	}
	if incident.Status == "false_positive" {
		return nil
	}
	return tx.QueueNotifications(ctx, id, a.Priority)
}

func minTime(a, b time.Time) time.Time { return slices.MinFunc([]time.Time{a, b}, time.Time.Compare) }
func maxTime(a, b time.Time) time.Time { return slices.MaxFunc([]time.Time{a, b}, time.Time.Compare) }

// Title names an incident after its strongest indicators.
func Title(a correlation.Assessment) string {
	names := map[correlation.Indicator]string{
		correlation.CanaryUse: "canary credential used", correlation.PathTraversal: "path traversal attempted",
		correlation.Enumeration: "decoys enumerated", correlation.MultipleDecoys: "several decoys touched",
		correlation.RepeatedProbing: "decoy probed repeatedly", correlation.DecoyAccess: "decoy touched",
	}
	contributions := slices.Clone(a.Contributions)
	slices.SortStableFunc(contributions, func(x, y correlation.Contribution) int { return cmp.Compare(y.Points, x.Points) })
	var parts []string
	for _, c := range contributions {
		// "several decoys" already says that a decoy was touched.
		if c.Indicator == correlation.DecoyAccess && len(contributions) > 1 {
			continue
		}
		if parts = append(parts, names[c.Indicator]); len(parts) == 2 {
			break
		}
	}
	if len(parts) == 0 {
		return "Related security events"
	}
	title := strings.Join(parts, " and ")
	return strings.ToUpper(title[:1]) + title[1:]
}
