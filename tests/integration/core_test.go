// Package integration exercises the DSF Core packages together.
package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dsf.local/dsf/core/config"
	"dsf.local/dsf/core/contracts"
	"dsf.local/dsf/core/decoys"
	"dsf.local/dsf/core/events"
	"dsf.local/dsf/core/logging"
)

func TestCoreEndToEnd(t *testing.T) {
	cfg, err := config.Parse([]byte(`{"project_id":"project_123","agent_id":"agent_456"}`))
	if err != nil {
		t.Fatal(err)
	}
	var logs, output bytes.Buffer
	logger, err := logging.New(&logs, cfg.Logging.Level, cfg.Logging.Format)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := decoys.NewRegistry(cfg.Registry.MaxResources)
	if err != nil {
		t.Fatal(err)
	}
	decoy, err := registry.Register(decoys.Registration{
		ID: "decoy_789", ProjectID: cfg.ProjectID, Kind: decoys.KindCredential, Name: "credentials/fake-db.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := events.NewEngine(events.Options{
		ProjectID: cfg.ProjectID, AgentID: cfg.AgentID, Environment: cfg.Environment,
		Limits: cfg.EventLimits(), Resources: registry, Logger: logger,
	}, events.NewWriterSink(&output))
	if err != nil {
		t.Fatal(err)
	}

	// One event produced in-process, one received from an integration.
	if _, err := engine.Emit(events.Draft{
		EventType: contracts.DecoyFileRead, Severity: contracts.SeverityHigh, ResourceID: decoy.ID,
		Source: contracts.Source{Integration: "core-test"},
	}); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("..", "..", "core", "contracts", "testdata", "valid", "decoy-file-accessed.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Ingest(fixture); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := engine.Close(ctx); err != nil {
		t.Fatal(err)
	}

	validator, err := contracts.NewValidator()
	if err != nil {
		t.Fatal(err)
	}
	var count int
	scanner := bufio.NewScanner(&output)
	for scanner.Scan() {
		var record events.Record
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		if _, _, err := validator.Validate(record.Event); err != nil {
			t.Errorf("delivered event breaks the contract: %v", err)
		}
		if !record.ResourceRegistered || record.ResourceKind != string(decoys.KindCredential) {
			t.Errorf("not enriched: %+v", record)
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("delivered %d records, want 2", count)
	}
	if logs.Len() != 0 {
		t.Errorf("unexpected log output: %s", logs.String())
	}
}
