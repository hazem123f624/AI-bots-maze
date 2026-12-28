package processor_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"dsf.local/dsf/central/processor"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/central/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

type fixture struct {
	t       *testing.T
	store   *store.Store
	org     string
	project string
	agent   store.AgentIdentity
	next    int
}

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, testdb.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	// Applying twice must change nothing.
	for range 2 {
		if err := db.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := db.CreateOrganizationOwner(ctx, "Acme", "o@example.invalid", "x")
	if err != nil {
		t.Fatal(err)
	}
	project, err := db.CreateProject(ctx, owner.OrganizationID, "shop", 90)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, store: db, org: owner.OrganizationID, project: project.ID}
	if err := db.CreateEnrolmentToken(ctx, f.org, f.project, []byte("e"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if f.agent, err = db.RegisterAgent(ctx, []byte("e"), "web", []byte("a")); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) event(kind, resource, actor string, at time.Time) store.Event {
	f.next++
	return store.Event{EventID: fmt.Sprintf("event_%05d", f.next), EventType: kind, ResourceID: resource,
		ActorRef: actor, Integration: "test", OccurredAt: at, ObservedAt: at, Raw: json.RawMessage(`{}`)}
}

func (f *fixture) process(events ...store.Event) []store.Incident {
	f.t.Helper()
	ctx := context.Background()
	if _, err := f.store.InsertEvents(ctx, f.agent, events); err != nil {
		f.t.Fatal(err)
	}
	p := &processor.Processor{Store: f.store, Log: slog.New(slog.DiscardHandler)}
	if _, err := p.Once(ctx); err != nil {
		f.t.Fatal(err)
	}
	page, err := f.store.Incidents(ctx, f.org, f.project, store.IncidentFilter{}, "", 100)
	if err != nil {
		f.t.Fatal(err)
	}
	return page.Items
}

const read, use = "decoy.file.read", "credential.usage_attempted"

// Things that only happen at the same time stay apart.
func TestTimeAloneNeverJoins(t *testing.T) {
	f := setup(t)
	now := time.Now().Add(-time.Minute)
	got := f.process(
		f.event(read, "r1", "actor_alice", now),
		f.event(read, "r2", "actor_bob", now),
		f.event(read, "r3", "", now), // no actor, no set
		f.event(read, "r4", "", now),
	)
	if len(got) != 0 {
		t.Errorf("unrelated events made %d incidents", len(got))
	}
}

func TestOneActorIsFollowedAcrossUploads(t *testing.T) {
	f := setup(t)
	now := time.Now().Add(-time.Hour)
	if got := f.process(f.event(read, "r1", "actor_a", now)); len(got) != 0 {
		t.Fatal("one read is not an incident")
	}
	got := f.process(f.event(read, "r2", "actor_a", now.Add(time.Minute)))
	if len(got) != 1 || got[0].Score != 35 || got[0].Priority != "medium" {
		t.Fatalf("%+v", got)
	}
	got = f.process(f.event(use, "c", "actor_a", now.Add(2*time.Minute)))
	if len(got) != 1 || got[0].Score != 70 || got[0].Priority != "high" {
		t.Fatalf("%+v", got)
	}
	_, events, err := f.store.Incident(context.Background(), f.org, got[0].ID)
	if err != nil || len(events) != 3 {
		t.Fatalf("%d events, %v", len(events), err)
	}
}

// An agent that was offline uploads days of events at once.
func TestBacklogSplitsIntoWindows(t *testing.T) {
	f := setup(t)
	day := time.Now().Add(-48 * time.Hour)
	got := f.process(
		f.event(use, "c", "actor_a", day),
		f.event(use, "c", "actor_a", day.Add(5*time.Minute)),
		f.event(use, "c", "actor_a", day.Add(10*time.Hour)),
	)
	if len(got) != 2 {
		t.Fatalf("%d incidents", len(got))
	}
	for _, incident := range got {
		if incident.Score != 35 { // the same indicator twice counts once
			t.Errorf("%+v", incident)
		}
	}
	// A late event belongs to the incident of its own time.
	got = f.process(f.event(read, "r1", "actor_a", day.Add(time.Minute)))
	if len(got) != 2 || got[1].Score != 55 || got[0].Score != 35 {
		t.Errorf("%d %d", got[0].Score, got[len(got)-1].Score)
	}
}

func TestJudgementsAndReopening(t *testing.T) {
	f := setup(t)
	now := time.Now().Add(-time.Hour)
	got := f.process(f.event(use, "c", "actor_a", now))
	ctx := context.Background()
	if _, err := f.store.SetIncidentStatus(ctx, f.org, got[0].ID, "false_positive"); err != nil {
		t.Fatal(err)
	}
	// The same behaviour again is not news.
	got = f.process(f.event(use, "c", "actor_a", now.Add(time.Minute)))
	if len(got) != 1 || got[0].Status != "false_positive" {
		t.Fatalf("%+v", got)
	}
	// Something worse is.
	got = f.process(f.event("filesystem.path_traversal_attempted", "", "actor_a", now.Add(2*time.Minute)))
	if len(got) != 1 || got[0].Status != "open" || got[0].Priority != "high" {
		t.Fatalf("%+v", got)
	}
}

// Several servers working at once must not make duplicates.
func TestConcurrentProcessors(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	var events []store.Event
	now := time.Now().Add(-time.Hour)
	for i := range 1200 {
		events = append(events, f.event(use, "c", fmt.Sprintf("actor_%d", i%20), now.Add(time.Duration(i)*time.Millisecond)))
	}
	if _, err := f.store.InsertEvents(ctx, f.agent, events); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			p := &processor.Processor{Store: f.store, Log: slog.New(slog.DiscardHandler)}
			for range 5 {
				if _, err := p.Once(ctx); err != nil {
					t.Error(err)
				}
			}
		})
	}
	group.Wait()
	page, err := f.store.Incidents(ctx, f.org, f.project, store.IncidentFilter{}, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, i := range page.Items {
		keys = append(keys, i.GroupKey)
	}
	slices.Sort(keys)
	if len(keys) != 20 || len(slices.Compact(keys)) != 20 {
		t.Errorf("%d incidents for 20 actors", len(keys))
	}
}

func TestRetention(t *testing.T) {
	f := setup(t)
	f.process(f.event(use, "c", "actor_a", time.Now().Add(-100*24*time.Hour)),
		f.event(use, "c", "actor_b", time.Now()))
	ctx := context.Background()
	if err := f.store.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	events, err := f.store.Events(ctx, f.org, f.project, store.EventFilter{}, "", 10)
	if err != nil || len(events.Items) != 1 {
		t.Fatalf("%d events, %v", len(events.Items), err)
	}
	incidents, err := f.store.Incidents(ctx, f.org, f.project, store.IncidentFilter{}, "", 10)
	if err != nil || len(incidents.Items) != 1 {
		t.Fatalf("%d incidents, %v", len(incidents.Items), err)
	}
}

// A canary planted in a decoy set ties whoever uses it to that set's events,
// without tying two actors to each other.
func TestCanaryLinksItsSet(t *testing.T) {
	for _, order := range []string{"reads first", "use first", "together"} {
		t.Run(order, func(t *testing.T) {
			f := setup(t)
			if err := f.store.SaveHeartbeat(context.Background(), f.agent, store.Heartbeat{
				Decoys: []store.Decoy{
					{ResourceID: "r1", SetID: "s1", Kind: "database", Name: "a", Status: "active"},
					{ResourceID: "r2", SetID: "s1", Kind: "cloud", Name: "b", Status: "active"},
				},
				Canaries: []store.Canary{{CanaryID: "c1", SetID: "s1", Type: "api_token", Status: "active"}},
			}); err != nil {
				t.Fatal(err)
			}
			now := time.Now().Add(-time.Hour)
			reads := []store.Event{f.event(read, "r1", "", now), f.event(read, "r2", "", now.Add(time.Second))}
			// As agents report it: the resource is the decoy holding the value.
			used := f.event(use, "r1", "actor_a", now.Add(2*time.Second))
			used.Raw = json.RawMessage(`{"metadata":{"credential_id":"c1"}}`)
			var got []store.Incident
			switch order {
			case "reads first":
				if got = f.process(reads...); len(got) != 1 || got[0].Score != 35 {
					t.Fatalf("%+v", got)
				}
				got = f.process(used)
			case "use first":
				f.process(used)
				got = f.process(reads...)
			default:
				got = f.process(append(reads, used)...)
			}
			if len(got) != 1 || got[0].Score != 70 || got[0].Priority != "high" || got[0].GroupKey != "actor:actor_a" {
				t.Fatalf("%+v", got)
			}
			// Another actor at the same decoys is another matter.
			got = f.process(f.event(read, "r1", "actor_b", now.Add(3*time.Second)),
				f.event(read, "r2", "actor_b", now.Add(4*time.Second)))
			if len(got) != 2 {
				t.Fatalf("%d incidents", len(got))
			}
		})
	}
}

// Metadata is whatever an application said: no value may stop correlation.
func TestHostileMetadataDoesNotStall(t *testing.T) {
	f := setup(t)
	now := time.Now().Add(-time.Hour)
	var events []store.Event
	for _, value := range []string{"-9007199254740991", "9007199254740991", "1.5", `"many"`, "null"} {
		e := f.event(use, "c", "actor_a", now)
		e.Raw = json.RawMessage(`{"metadata":{"repeated":` + value + `,"credential_id":""}}`)
		events = append(events, e)
	}
	if got := f.process(events...); len(got) != 1 {
		t.Fatalf("%d incidents", len(got))
	}
}
