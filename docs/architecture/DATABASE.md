# Database design

PostgreSQL 16. The schema is
[`0001_initial.sql`](../../central/store/migrations/0001_initial.sql); applied
versions are recorded in `schema_migrations`, under an advisory lock so that two
servers starting together do not both migrate.

## Tables

| Table | One row is | Notes |
|---|---|---|
| `organizations` | a tenant | |
| `users` | a person | password as PBKDF2 hash; disabled, not deleted |
| `sessions` | a signed-in browser | token stored as SHA-256 |
| `projects` | a protected system | retention days |
| `project_policies` | a project's correlation and risk policy | JSON |
| `agents` | an enrolled agent | last heartbeat, health |
| `agent_tokens` | an agent or enrolment credential | stored as SHA-256 |
| `security_events` | one event | primary key `(project_id, event_id)` makes uploads idempotent; the redacted event as JSON |
| `decoy_resources`, `canary_credentials` | the inventory an agent reported | no canary values or fingerprints |
| `incidents` | a group of events worth attention | score, priority, status, assessment as JSON |
| `incident_events` | an event of an incident | |
| `alert_rules` | where to tell whom | destination and secret encrypted with AES-256-GCM |
| `notifications` | one thing to tell | unique per incident, rule and priority; delivery state |
| `audit_logs` | an administrative action | |

## Separation of tenants

Every row below an organisation carries its `project_id` or `organization_id`.
Composite foreign keys tie children to a parent of the same project, so a
mistake in a query cannot link another tenant's row. Every query for a user
starts from that user's organisation; `TestTenantIsolation` tries each endpoint
with another organisation's identifiers.

## Retention

Hourly: events past their project's retention, incidents whose last event is
past it, and expired sessions and tokens. Audit records are not deleted.
