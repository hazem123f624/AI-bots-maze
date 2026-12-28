package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/core/config"
	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/credentials"
	"dsf.local/dsf/core/datadir"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/events"
	"dsf.local/dsf/core/interaction"
	"dsf.local/dsf/decoys/engine"
)

// Somebody finds the first decoy, follows the trail and tries the password
// found at its end.
func TestDecoyTrailEndToEnd(t *testing.T) {
	cfg, err := config.Parse([]byte(`{"project_id":"project_123","agent_id":"agent_456"}`))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := datadir.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	}()
	resources, err := decoys.NewRegistry(cfg.Registry.MaxResources)
	if err != nil {
		t.Fatal(err)
	}
	canaries, err := credentials.NewRegistry(cfg.Registry.MaxCanaries)
	if err != nil {
		t.Fatal(err)
	}
	decoyEngine, err := engine.New(engine.Options{ProjectID: cfg.ProjectID, Dir: dir, Resources: resources,
		Canaries: canaries, MaxSets: cfg.Decoys.MaxSets, MaxBytes: cfg.Decoys.MaxBytes})
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	eventEngine, err := events.NewEngine(events.Options{ProjectID: cfg.ProjectID, AgentID: cfg.AgentID,
		Limits: cfg.EventLimits(), Resources: resources}, events.NewWriterSink(&output))
	if err != nil {
		t.Fatal(err)
	}
	recorder, err := interaction.NewRecorder(cfg.ProjectID, eventEngine, resources, canaries)
	if err != nil {
		t.Fatal(err)
	}

	set, err := decoyEngine.Create(engine.DefaultBlueprint())
	if err != nil {
		t.Fatal(err)
	}
	origin := interaction.Origin{Integration: "core-test", ActorRef: "actor_1"}
	read := func(id string) string {
		t.Helper()
		file, err := decoyEngine.Open(id)
		if err != nil {
			t.Fatal(err)
		}
		content := recorder.Instrument(file, id, origin)
		data, err := io.ReadAll(content)
		if err != nil {
			t.Fatal(err)
		}
		if err := content.Close(); err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// fake.env, then the database backup, then the credential file.
	first := set.Files[0].Resource.ID
	read(first)
	second := resources.Related(cfg.ProjectID, first)[0]
	read(second)
	third := resources.Related(cfg.ProjectID, second)[0]
	var found struct{ Password string }
	if err := json.Unmarshal([]byte(read(third)), &found); err != nil {
		t.Fatal(err)
	}
	if matched, err := recorder.CredentialUsed(found.Password, origin); !matched || err != nil {
		t.Fatalf("CredentialUsed = %v, %v", matched, err)
	}

	findings, err := decoyEngine.Verify(set.SetID)
	if err != nil || len(findings) != 0 {
		t.Fatalf("reading changed the decoys: %v %v", findings, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := eventEngine.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if recorder.Failed() != 0 {
		t.Errorf("%d observations lost", recorder.Failed())
	}
	if regexp.MustCompile(`DSF_SYNTHETIC_[A-Z]+_[0-9a-f]{32}`).Match(output.Bytes()) ||
		strings.Contains(output.String(), found.Password) {
		t.Error("a canary value reached the event stream")
	}

	validator, err := contracts.NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	var types []contracts.EventType
	scanner := bufio.NewScanner(&output)
	for scanner.Scan() {
		var record events.Record
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		if _, _, err := validator.Validate(record.Event); err != nil {
			t.Errorf("event breaks the contract: %v", err)
		}
		if !record.ResourceRegistered {
			t.Errorf("unregistered resource: %+v", record.Event)
		}
		types = append(types, record.Event.EventType)
	}
	want := []contracts.EventType{
		contracts.DecoyFileOpened, contracts.DecoyFileRead,
		contracts.DecoyDatabaseAccessed, contracts.DecoyDatabaseAccessed,
		contracts.DecoyFileOpened, contracts.DecoyFileRead,
		contracts.CredentialUsageConfirmed,
	}
	if !slices.Equal(types, want) {
		t.Errorf("events %v", types)
	}
}
