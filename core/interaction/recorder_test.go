package interaction

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/events"
)

type captured struct {
	drafts []events.Draft
	err    error
}

func (c *captured) Emit(d events.Draft) (string, error) {
	if c.err != nil {
		return "", c.err
	}
	c.drafts = append(c.drafts, d)
	return "evt", nil
}

type fixture struct {
	recorder  *Recorder
	out       *captured
	resources *decoys.Registry
	canaries  *credentials.Registry
}

func setup(t *testing.T) fixture {
	t.Helper()
	resources, err := decoys.NewRegistry(10)
	if err != nil {
		t.Fatal(err)
	}
	canaries, err := credentials.NewRegistry(10)
	if err != nil {
		t.Fatal(err)
	}
	out := &captured{}
	recorder, err := NewRecorder("p1", out, resources, canaries)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{recorder, out, resources, canaries}
}

func (f fixture) resource(t *testing.T, kind decoys.Kind) string {
	t.Helper()
	r, err := f.resources.Register(decoys.Registration{ProjectID: "p1", Kind: kind, Name: "decoys/" + string(kind)})
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

var origin = Origin{Integration: "test", Process: "worker", ActorRef: "actor_1"}

func TestObserveMapsKindAndAction(t *testing.T) {
	f := setup(t)
	for _, tt := range []struct {
		kind     decoys.Kind
		action   Action
		event    contracts.EventType
		severity contracts.Severity
	}{
		{decoys.KindEnvironment, ActionRead, contracts.DecoyFileRead, contracts.SeverityHigh},
		{decoys.KindArchive, ActionOpened, contracts.DecoyArchiveAccessed, contracts.SeverityMedium},
		{decoys.KindDatabase, ActionRead, contracts.DecoyDatabaseAccessed, contracts.SeverityHigh},
		{decoys.KindCloud, ActionDiscovered, contracts.DecoyFileDiscovered, contracts.SeverityLow},
		{decoys.KindNotice, ActionModified, contracts.DecoyFileModified, contracts.SeverityInfo},
	} {
		id := f.resource(t, tt.kind)
		if err := f.recorder.Observe(Observation{Origin: origin, ResourceID: id, Action: tt.action}); err != nil {
			t.Fatal(err)
		}
		got := f.out.drafts[len(f.out.drafts)-1]
		if got.EventType != tt.event || got.Severity != tt.severity || got.ResourceID != id ||
			got.Source.ActorRef != "actor_1" || got.Metadata["interaction"] != tt.action {
			t.Errorf("%s %s: %+v", tt.kind, tt.action, got)
		}
		if history := f.resources.History("p1", id); len(history) != 1 || history[0].Action != string(tt.action) {
			t.Errorf("history %v", history)
		}
	}
}

func TestObserveFailuresAreCounted(t *testing.T) {
	f := setup(t)
	id := f.resource(t, decoys.KindCloud)
	if err := f.recorder.Observe(Observation{Origin: origin, ResourceID: id, Action: "stolen"}); !errors.Is(err, ErrInvalidObservation) {
		t.Errorf("unknown action = %v", err)
	}
	if err := f.recorder.Observe(Observation{Origin: origin, ResourceID: "res_absent", Action: ActionRead}); !errors.Is(err, decoys.ErrNotFound) {
		t.Errorf("unknown resource = %v", err)
	}
	f.out.err = events.ErrQueueFull
	if err := f.recorder.Observe(Observation{Origin: origin, ResourceID: id, Action: ActionRead}); !errors.Is(err, events.ErrQueueFull) {
		t.Errorf("full queue = %v", err)
	}
	if f.recorder.Failed() != 3 || len(f.out.drafts) != 0 {
		t.Errorf("failed %d, emitted %d", f.recorder.Failed(), len(f.out.drafts))
	}
}

func TestCanaryUsage(t *testing.T) {
	f := setup(t)
	canary, value, err := f.canaries.Issue("p1", "", credentials.TypeAPIToken)
	if err != nil {
		t.Fatal(err)
	}
	if matched, err := f.recorder.CredentialPresented("an ordinary password", origin); matched || err != nil || len(f.out.drafts) != 0 {
		t.Fatalf("ordinary value recorded: %v %v", matched, err)
	}
	steps := []func() error{
		func() error { return f.recorder.CredentialDiscovered(canary.ID, origin) },
		func() error { return f.recorder.CredentialRead(canary.ID, origin) },
		func() error { _, err := f.recorder.CredentialPresented(" "+value+"\n", origin); return err },
		func() error { _, err := f.recorder.CredentialUsed(value, origin); return err },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	var types []contracts.EventType
	for _, d := range f.out.drafts {
		types = append(types, d.EventType)
		if d.ResourceID != canary.ID || d.Metadata["credential_id"] != canary.ID {
			t.Errorf("draft %+v", d)
		}
		for _, v := range d.Metadata {
			if s, ok := v.(string); ok && strings.Contains(s, value) {
				t.Error("canary value in an event")
			}
		}
	}
	want := []contracts.EventType{contracts.CredentialDiscovered, contracts.CredentialRead,
		contracts.CredentialUsageAttempted, contracts.CredentialUsageConfirmed}
	if !slices.Equal(types, want) {
		t.Errorf("events %v", types)
	}
	if err := f.recorder.CredentialRead("can_absent", origin); !errors.Is(err, credentials.ErrNotFound) {
		t.Errorf("unknown canary = %v", err)
	}
}

func TestCoverage(t *testing.T) {
	f := setup(t)
	full := Capabilities{Mechanism: "all", ActorAttribution: true, Actions: []Action{ActionDiscovered,
		ActionMetadataAccessed, ActionOpened, ActionRead, ActionModified, ActionDeleted}}
	if err := f.recorder.Coverage(full, origin); err != nil || len(f.out.drafts) != 0 {
		t.Fatalf("complete coverage reported: %v", err)
	}
	limited := Capabilities{Mechanism: "inotify", Actions: []Action{ActionOpened, ActionModified, ActionDeleted}}
	if err := f.recorder.Coverage(limited, origin); err != nil {
		t.Fatal(err)
	}
	got := f.out.drafts[0]
	if got.EventType != contracts.MonitoringCoverageUnavailable ||
		got.Metadata["missing"] != "discovered,metadata_accessed,read" || got.Metadata["actor_attribution"] != false {
		t.Errorf("%+v", got)
	}
}

func TestInstrumentReportsOpenThenReadOnce(t *testing.T) {
	f := setup(t)
	id := f.resource(t, decoys.KindCloud)
	content := f.recorder.Instrument(io.NopCloser(strings.NewReader("secret-looking text")), id, origin)
	if len(f.out.drafts) != 1 || f.out.drafts[0].EventType != contracts.DecoyFileOpened {
		t.Fatalf("after open: %+v", f.out.drafts)
	}
	var out bytes.Buffer
	buf := make([]byte, 4)
	if _, err := io.CopyBuffer(&out, content, buf); err != nil {
		t.Fatal(err)
	}
	if out.String() != "secret-looking text" || len(f.out.drafts) != 2 || f.out.drafts[1].EventType != contracts.DecoyFileRead {
		t.Errorf("read %q, events %+v", out.String(), f.out.drafts)
	}
	if err := content.Close(); err != nil {
		t.Fatal(err)
	}

	// A failing emitter does not disturb the reader.
	f.out.err = events.ErrQueueFull
	content = f.recorder.Instrument(io.NopCloser(strings.NewReader("x")), id, origin)
	if data, err := io.ReadAll(content); err != nil || string(data) != "x" || f.recorder.Failed() != 2 {
		t.Errorf("%q %v, failed %d", data, err, f.recorder.Failed())
	}
}

func TestNewRecorderRequiresEverything(t *testing.T) {
	f := setup(t)
	if _, err := NewRecorder("", f.out, f.resources, f.canaries); err == nil {
		t.Error("empty project accepted")
	}
	if _, err := NewRecorder("p1", nil, f.resources, f.canaries); err == nil {
		t.Error("nil emitter accepted")
	}
}
