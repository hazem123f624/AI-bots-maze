# Event schema 1.0

Normative file:
[`core/contracts/schemas/event-1.0.schema.json`](../../core/contracts/schemas/event-1.0.schema.json).
Shared examples: [`core/contracts/testdata`](../../core/contracts/testdata).

## Example

```json
{
  "event_id": "evt_00000001",
  "schema_version": "1.0",
  "project_id": "project_123",
  "agent_id": "agent_456",
  "event_type": "decoy.file.accessed",
  "severity": "high",
  "resource_id": "decoy_789",
  "timestamp": "2026-12-28T10:30:00Z",
  "source": { "integration": "php-sdk", "process": "application", "environment": "production" },
  "metadata": { "decoy_type": "credential", "interaction": "read" }
}
```

## Fields

An *identifier* matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`.

| Field | Required | Rule |
|---|---|---|
| `event_id` | yes | 8–128 characters of `A-Z a-z 0-9 _ . : -`, unique within a project. Use at least 128 random bits. |
| `schema_version` | yes | `"1.0"` |
| `project_id`, `agent_id` | yes | identifier |
| `event_type` | yes | see below |
| `severity` | yes | `info`, `low`, `medium`, `high`, `critical` (lower case) |
| `resource_id` | for `decoy.*` and `credential.*` | identifier |
| `timestamp` | yes | RFC 3339 in UTC ending in `Z`, at most 9 fraction digits, year 2000 or later |
| `source.integration` | yes | `^[a-z][a-z0-9-]{0,63}$` |
| `source.process` | no | 1–256 characters |
| `source.environment` | no | identifier |
| `source.actor_ref` | no | identifier; opaque reference to one actor context |
| `metadata` | no | at most 32 entries; keys `^[a-z][a-z0-9_]{0,63}$`; values are strings (≤1024 characters), numbers (within ±(2⁵³−1)), booleans or null |

No other fields are allowed.

`actor_ref` must be derived, for example a keyed hash of a session, never a raw
session cookie, token or address.

## Event types

| Type | Meaning. Use only when this was actually observed. |
|---|---|
| `decoy.file.discovered` | The decoy was listed or its existence was revealed |
| `decoy.file.accessed` | Some access happened; its nature is not known |
| `decoy.file.metadata_accessed` | Attributes were queried |
| `decoy.file.opened` | A handle was opened; says nothing about reading |
| `decoy.file.read` | Content was read, reliably observed |
| `decoy.file.modified` | Content or attributes changed |
| `decoy.file.deleted` | The decoy was removed |
| `decoy.archive.accessed` | A decoy archive was accessed |
| `decoy.database.accessed` | A decoy database artifact or record was accessed |
| `credential.discovered` | A canary was revealed to a caller |
| `credential.read` | A canary value was retrieved, reliably observed |
| `credential.copied` | A copy was reliably observed |
| `credential.usage_attempted` | Something tried to use the canary |
| `credential.usage_confirmed` | An instrumented operation actually processed the canary as a credential |
| `filesystem.path_traversal_attempted` | A request tried to escape an allowed directory |
| `monitoring.coverage_unavailable` | Part of the monitoring cannot observe what it should |
| `agent.connected`, `agent.disconnected`, `agent.sync_failed` | Agent lifecycle |

## Rules beyond the schema

A schema validator alone is **not** enough. Producers and consumers also apply:

1. The encoded event is at most 16 KiB of valid UTF-8.
2. The compact encoding of `metadata` is at most 8 KiB (UTF-8 bytes, non-ASCII
   characters not escaped).
3. Duplicate object keys are rejected.
4. The timestamp is a real calendar date (`2026-02-30` is invalid; leap seconds
   are not accepted).
5. No real secret, password, cookie or private key is ever placed in any field.
   DSF redacts what it recognises, but that is a safety net.

The fixtures `invalid/duplicate-key.json` and `invalid/impossible-date.json`
pass a plain schema validator and must still be rejected.

## What DSF Core changes

Values under sensitive metadata keys (`password`, `api_key`, `token` and
similar) and strings matching known credential formats are replaced by
`[REDACTED]` in `metadata` and `source.process`. In-process metadata must be
booleans, numbers, strings or nil; byte slices and structured values are refused
because redaction could not read their encoded form. Events whose identifiers or
metadata keys look like secrets are rejected. Core does not otherwise rewrite a
received event; receive time and registry details are stored next to it:

```json
{ "event": { "…": "…" }, "received_at": "…", "resource_registered": true, "resource_kind": "credential" }
```

## Metadata DSF Core sets

| Events | Keys |
|---|---|
| `decoy.*` | `decoy_type`, `interaction`, `repeated` (further identical observations summarised) |
| `agent.sync_failed` | `reason` |
| `agent.disconnected` | `reason` |
| `credential.*` | `credential_id`, `credential_type`, `canary_status`, `alert_on_use`, `superseded` |
| `monitoring.coverage_unavailable` | `mechanism`, `missing` (comma-separated), `actor_attribution`; only `mechanism`, as a reason, when coverage is lost while running |

A `credential.*` event names the decoy holding the canary in `resource_id`, or
the canary itself when the operator planted it elsewhere. The value never
appears.

## Versioning

- Any change to the schema, including a new event type, creates a new version
  with its own file.
- Minor versions only add. Removing or changing the meaning of anything requires
  a new major version.
- Consumers keep accepting older versions of the same major version and reject
  versions they do not know. Upgrade consumers first.

## Numbers

Keep integers within ±(2⁵³−1). Send larger identifiers as strings.
