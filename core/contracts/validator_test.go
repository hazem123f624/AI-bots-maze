package contracts

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"dsf.local/dsf/core/security"
)

func newValidator(t testing.TB) *Validator {
	t.Helper()
	v, err := NewValidator()
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	return v
}

func validEvent() Event {
	return Event{
		EventID:       "evt_00000001",
		SchemaVersion: SchemaVersion,
		ProjectID:     "project_123",
		AgentID:       "agent_456",
		EventType:     DecoyFileRead,
		Severity:      SeverityHigh,
		ResourceID:    "decoy_789",
		Timestamp:     time.Date(2026, 12, 28, 10, 30, 0, 0, time.UTC),
		Source:        Source{Integration: "php-sdk", Process: "application", Environment: "production"},
		Metadata:      map[string]any{"decoy_type": "credential", "interaction": "read"},
	}
}

// The files under testdata are the cross-language compatibility fixtures that
// every SDK must agree with.
func TestFixtures(t *testing.T) {
	v := newValidator(t)
	for dir, wantValid := range map[string]bool{"valid": true, "invalid": false} {
		files, err := filepath.Glob(filepath.Join("testdata", dir, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no fixtures in testdata/%s (err=%v)", dir, err)
		}
		for _, file := range files {
			t.Run(dir+"/"+filepath.Base(file), func(t *testing.T) {
				raw, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				_, err = v.Parse(raw)
				if wantValid && err != nil {
					t.Fatalf("rejected: %v", err)
				}
				if !wantValid && err == nil {
					t.Fatal("accepted")
				}
			})
		}
	}
}

func TestValidateRejects(t *testing.T) {
	tests := map[string]func(*Event){
		"missing event id":     func(e *Event) { e.EventID = "" },
		"short event id":       func(e *Event) { e.EventID = "abc" },
		"wrong version":        func(e *Event) { e.SchemaVersion = "" },
		"missing project":      func(e *Event) { e.ProjectID = "" },
		"path in project id":   func(e *Event) { e.ProjectID = "../x" },
		"trailing newline":     func(e *Event) { e.AgentID = "agent\n" },
		"unknown event type":   func(e *Event) { e.EventType = "decoy.file.stolen" },
		"unknown severity":     func(e *Event) { e.Severity = "HIGH" },
		"missing resource id":  func(e *Event) { e.ResourceID = "" },
		"zero timestamp":       func(e *Event) { e.Timestamp = time.Time{} },
		"non-UTC timestamp":    func(e *Event) { e.Timestamp = e.Timestamp.In(time.FixedZone("x", 3600)) },
		"missing integration":  func(e *Event) { e.Source.Integration = "" },
		"long process":         func(e *Event) { e.Source.Process = strings.Repeat("a", 257) },
		"nested metadata":      func(e *Event) { e.Metadata = map[string]any{"a": map[string]any{"b": 1}} },
		"array metadata":       func(e *Event) { e.Metadata = map[string]any{"a": []int{1}} },
		"bad metadata key":     func(e *Event) { e.Metadata = map[string]any{"Bad Key": 1} },
		"long metadata string": func(e *Event) { e.Metadata = map[string]any{"a": strings.Repeat("a", 1025)} },
		"unsafe integer":       func(e *Event) { e.Metadata = map[string]any{"a": int64(1) << 60} },
		"unencodable metadata": func(e *Event) { e.Metadata = map[string]any{"a": make(chan int)} },
		"oversized metadata": func(e *Event) {
			e.Metadata = map[string]any{}
			for _, k := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} {
				e.Metadata[k] = strings.Repeat("a", 1000)
			}
		},
	}
	v := newValidator(t)
	if _, _, err := v.Validate(validEvent()); err != nil {
		t.Fatalf("baseline event rejected: %v", err)
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			event := validEvent()
			mutate(&event)
			if _, _, err := v.Validate(event); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestResourceIDOptionalOutsideDecoysAndCredentials(t *testing.T) {
	event := validEvent()
	event.EventType, event.ResourceID = AgentConnected, ""
	if _, _, err := newValidator(t).Validate(event); err != nil {
		t.Fatalf("rejected: %v", err)
	}
}

func TestValidateReturnsIndependentCopy(t *testing.T) {
	event := validEvent()
	event.Metadata["count"] = int64(9007199254740991)
	_, copied, err := newValidator(t).Validate(event)
	if err != nil {
		t.Fatal(err)
	}
	event.Metadata["interaction"] = "changed"
	if copied.Metadata["interaction"] != "read" {
		t.Error("copy shares the metadata map")
	}
	if copied.Metadata["count"] != json.Number("9007199254740991") {
		t.Errorf("large integer not preserved: %v", copied.Metadata["count"])
	}
}

func TestParseErrors(t *testing.T) {
	v := newValidator(t)
	if _, err := v.Parse([]byte(`{"schema_version":"9.9"}`)); !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("unknown version: %v", err)
	}
	if _, err := v.Parse([]byte(`{"a":1,"a":2}`)); !errors.Is(err, security.ErrJSONDuplicateKey) {
		t.Errorf("duplicate key: %v", err)
	}
	if _, err := v.Parse([]byte(strings.Repeat(" ", MaxEventBytes+1))); !errors.Is(err, security.ErrJSONTooLarge) {
		t.Errorf("oversize: %v", err)
	}
}

func TestErrorsDoNotQuoteValues(t *testing.T) {
	const marker = "sensitive-marker-value"
	event := validEvent()
	event.AgentID = marker + " !"
	event.Severity = marker
	_, _, err := newValidator(t).Validate(event)
	if err == nil {
		t.Fatal("accepted")
	}
	if strings.Contains(err.Error(), marker) {
		t.Errorf("error leaks a value: %v", err)
	}
}

// The Go constants and identifier syntax must not drift from the schema.
func TestSchemaMatchesGo(t *testing.T) {
	raw, err := schemaFiles.ReadFile("schemas/event-1.0.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			EventType struct{ Enum []EventType } `json:"event_type"`
			Severity  struct{ Enum []Severity }  `json:"severity"`
		} `json:"properties"`
		Defs struct {
			Identifier struct{ Pattern string } `json:"identifier"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	types := []EventType{DecoyFileDiscovered, DecoyFileAccessed, DecoyFileMetadataAccessed,
		DecoyFileOpened, DecoyFileRead, DecoyFileModified, DecoyFileDeleted, DecoyArchiveAccessed,
		DecoyDatabaseAccessed, CredentialDiscovered, CredentialRead, CredentialCopied,
		CredentialUsageAttempted, CredentialUsageConfirmed, FilesystemPathTraversal,
		MonitoringCoverageUnavailable, AgentConnected, AgentDisconnected, AgentSyncFailed}
	if !slices.Equal(schema.Properties.EventType.Enum, types) {
		t.Errorf("event types differ: schema %v", schema.Properties.EventType.Enum)
	}
	severities := []Severity{SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}
	if !slices.Equal(schema.Properties.Severity.Enum, severities) {
		t.Errorf("severities differ: schema %v", schema.Properties.Severity.Enum)
	}
	if schema.Defs.Identifier.Pattern != security.IdentifierRegexp {
		t.Errorf("identifier pattern differs: %q", schema.Defs.Identifier.Pattern)
	}
}

func FuzzParse(f *testing.F) {
	v := newValidator(f)
	files, err := filepath.Glob(filepath.Join("testdata", "*", "*.json"))
	if err != nil {
		f.Fatal(err)
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		event, err := v.Parse(raw)
		if err != nil {
			return
		}
		// Anything accepted must survive a round trip.
		if _, _, err := v.Validate(event); err != nil {
			t.Fatalf("accepted document fails after re-encoding: %v", err)
		}
	})
}
