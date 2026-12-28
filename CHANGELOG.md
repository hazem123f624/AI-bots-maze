# Changelog

## 1.0.0-rc.1 (not released)

### Security
- Require Go 1.26.12 or newer and build CI with the newest 1.27 patch release,
  fixing GO-2026-7051 and GO-2026-7052 in the standard library.

### Added
- Phase 0 documents: architecture, plan, decisions, threat model, security
  requirements, event schema reference.
- Phase 1 core: event contract 1.0 and validator, redaction, event engine, decoy
  resource registry, configuration, structured logging, tests, CI workflow.
- Phase 2 decoy engine: confined data directory, canary registry, decoy
  templates and generators, bounded archive decoys, relationship graph,
  manifests, instrumented access and the watcher interface.

- Phase 3 Local Agent: SQLite event queue, inotify and polling watchers, flood
  summaries, offline synchronisation, local API and the `dsf-agent` command.

- Phase 4 SDKs for PHP, Node.js/TypeScript and Python, example applications for
  Laravel, Express and FastAPI, and agent endpoints for declared resources and
  interactions.
- Phase 5 central server: PostgreSQL, users and roles, agent enrolment,
  ingestion, correlation, risk scores, incidents, REST API with OpenAPI
  description, `dsf-server` and `dsf-agent enroll`.
- Phase 6: alerts by email, Slack, Discord, signed webhooks and dashboard; React
  dashboard.
- Phase 7: security review and fixes, load tests, Docker Compose, systemd units,
  release script, CI jobs, installation and operation guides.
- Step-by-step guide for using DSF in a new project.

### Changed
- The agent uploads to `/api/v1/events/batch` and sends heartbeats with health
  and inventory to `/api/v1/agents/heartbeat`.
- `github.com/jackc/pgx/v5` v5.14.1 added.
- The watcher interface is `Add`, `Run`, `Close`.
- Configuration gained `agent`, `storage` and `sync`.
- `modernc.org/sqlite` v1.64.0 added.
- Configuration gained `decoys` and `registry.max_canaries`.
- Redaction recognises DSF canary values.
- `golang.org/x/text` v0.45.0.
