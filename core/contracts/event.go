// Package contracts defines the language-independent DSF event contract and its
// validator. The JSON Schema files under schemas/ are normative; the Go types
// here mirror them.
package contracts

import "time"

// SchemaVersion is the event schema version this build produces.
const SchemaVersion = "1.0"

// Severity is the producer's assessment of how noteworthy an event is.
type Severity string

// Severity levels, lowest first.
const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// EventType names what was observed. Each value has exactly one meaning,
// documented in docs/api/EVENT_SCHEMA.md.
type EventType string

// Event types of schema 1.0.
const (
	DecoyFileDiscovered           EventType = "decoy.file.discovered"
	DecoyFileAccessed             EventType = "decoy.file.accessed"
	DecoyFileMetadataAccessed     EventType = "decoy.file.metadata_accessed"
	DecoyFileOpened               EventType = "decoy.file.opened"
	DecoyFileRead                 EventType = "decoy.file.read"
	DecoyFileModified             EventType = "decoy.file.modified"
	DecoyFileDeleted              EventType = "decoy.file.deleted"
	DecoyArchiveAccessed          EventType = "decoy.archive.accessed"
	DecoyDatabaseAccessed         EventType = "decoy.database.accessed"
	CredentialDiscovered          EventType = "credential.discovered"
	CredentialRead                EventType = "credential.read"
	CredentialCopied              EventType = "credential.copied"
	CredentialUsageAttempted      EventType = "credential.usage_attempted"
	CredentialUsageConfirmed      EventType = "credential.usage_confirmed"
	FilesystemPathTraversal       EventType = "filesystem.path_traversal_attempted"
	MonitoringCoverageUnavailable EventType = "monitoring.coverage_unavailable"
	AgentConnected                EventType = "agent.connected"
	AgentDisconnected             EventType = "agent.disconnected"
	AgentSyncFailed               EventType = "agent.sync_failed"
)

// Source describes the integration that observed an event.
type Source struct {
	Integration string `json:"integration"`
	Process     string `json:"process,omitempty"`
	Environment string `json:"environment,omitempty"`
	// ActorRef is an opaque value the integration assigns to one actor context
	// (for example a hash of a session). Events without it must never be
	// attributed to the same actor merely because they are close in time.
	ActorRef string `json:"actor_ref,omitempty"`
}

// Event is one security observation. Metadata values are limited to strings,
// numbers, booleans and null; numbers decoded by Validator are json.Number.
type Event struct {
	EventID       string         `json:"event_id"`
	SchemaVersion string         `json:"schema_version"`
	ProjectID     string         `json:"project_id"`
	AgentID       string         `json:"agent_id"`
	EventType     EventType      `json:"event_type"`
	Severity      Severity       `json:"severity"`
	ResourceID    string         `json:"resource_id,omitempty"`
	Timestamp     time.Time      `json:"timestamp"`
	Source        Source         `json:"source"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}
