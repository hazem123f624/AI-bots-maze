# DSF architecture

Sections marked **(implemented)** exist in this repository. Everything else is
design intent and may change when its phase starts.

## 1. Purpose and boundaries

DSF places clearly synthetic decoys and canary credentials inside environments
the operator owns, observes interactions with them, and turns those
observations into explainable incidents. It is a detection aid. It does not
block traffic, identify people, counter-attack, or prove intent.

Two rules shape every component:

1. **The protected application never depends on DSF.** Submitting an event does
   not block on delivery, and every failure inside DSF stays inside DSF.
2. **DSF only touches what it owns.** It writes only below its own data
   directory and never changes application files or the host system.

## 2. System view

```
 Protected application
   └─ SDK (PHP / Node.js / Python)            thin adapter, no engine logic
        │  local transport
 DSF Local Agent (one Go binary)
   ├─ decoy engine ─── canary registry                       (implemented)
   ├─ file collectors ─ local API                            (implemented)
   └─ Core: contract → redaction → SQLite queue → syncer     (implemented)
        │  SQLite queue, batched, idempotent, over TLS
 Central server (one Go binary, PostgreSQL)                 (implemented)
   └─ ingestion → processing → correlation → incidents → alerts
        │
 Dashboard (React), served by the same process             (implemented)
```

The agent works fully without the central platform.

## 3. Repository layout

One Go module (`dsf.local/dsf`) at the repository root. Directories appear when
their first code does.

| Path | Responsibility | State |
|---|---|---|
| `core/contracts` | Event types, JSON Schema, validator, shared fixtures | implemented |
| `core/events` | Event engine and sink interface | implemented |
| `core/decoys` | Decoy resource registry, relationship graph, access history | implemented |
| `core/credentials` | Canary credential registry | implemented |
| `core/datadir` | The only file system access: one confined directory | implemented |
| `core/interaction` | Observations to events, instrumented reads, watcher interface | implemented |
| `core/config` | Configuration file | implemented |
| `core/logging` | Structured, redacting logger | implemented |
| `core/security` | Redaction, strict JSON checks, identifiers, path validation | implemented |
| `decoys/templates`, `decoys/generators` | Synthetic content and archive decoys | implemented |
| `decoys/manifests` | Record of each decoy set | implemented |
| `decoys/engine` | Creates, restores, retires and verifies sets | implemented |
| `tests/integration` | Tests across packages | implemented |
| `agent/storage` | Durable event queue (SQLite) | implemented |
| `agent/filesystem` | inotify and polling watchers, flood limiter | implemented |
| `agent/syncer` | Delivery to the server | implemented |
| `agent/daemon` | Wiring, local API, health, recovery | implemented |
| `agent/cmd/dsf-agent` | The program and its commands | implemented |
| `sdk/`, `examples/` | Language adapters and example applications | implemented |
| `core/correlation` | Indicators, risk score, incident rules | implemented |
| `central/api` | REST API, authorisation, limits, ingestion | implemented |
| `central/auth` | Passwords, tokens, rate limiting, encryption | implemented |
| `central/store` | All SQL and the migrations | implemented |
| `central/processor` | Groups events and keeps incidents | implemented |
| `central/alerting` | Webhook, chat and email delivery | implemented |
| `central/server`, `central/cmd/dsf-server` | Configuration, wiring, the program | implemented |
| `dashboard/` | React and TypeScript user interface | implemented |
| `deployment/`, `scripts/` | Docker, systemd, release | implemented; Docker not yet run |
| `tests/compatibility`, `tests/performance` | SDK and load tests | implemented |

Dependencies point from `agent/` to `decoys/` and `core/`, and from `decoys/` to
`core/`, never back. Within `core/`,
`security` is used by everything and imports nothing of DSF; `events` builds on
`contracts`; `interaction` connects `decoys`, `credentials` and `events`.
`events` declares the small interfaces it needs (`Sink`, `ResourceLookup`), so
storage, transport and the registry plug in from outside.

## 4. Core (implemented)

### 4.1 Event path

```
Emit(Draft)      scalar metadata, fill identity, validate ─┐
Ingest(bytes)    strict parse and validate, identity ──────┴→ redact → enrich → dedup → queue
                                                              worker → batch → Sink (retry)
```

- **Two entry points.** `Emit` is for code in the same process. `Ingest` is for
  encoded events from integrations; it fills in nothing and requires the
  configured `project_id` and `agent_id`.
- **One validator.** Both paths pass the same schema check, so an in-process
  event cannot be less strict than a wire event. An event that redaction changes
  is checked again.
- **Cost to the caller.** Validation and redaction run on the calling goroutine:
  roughly 0.05–0.1 ms per event on the development machine (`make bench`). Only
  delivery is asynchronous.
- **Redaction before anything is stored.** Values under sensitive key names and
  strings matching known credential formats become `[REDACTED]`. An identifier
  that looks like a secret rejects the event.
- **Enrichment stays outside the event.** `Record` adds the receive time and
  what the registry knows. Producers cannot forge these.
- **Bounded everything.** Fixed queue, fixed dedup window, fixed retry count.
  A full queue drops the new event and counts it; it never blocks.

### 4.2 Delivery guarantees

Delivery is **in memory only** in Phase 1. Events are lost if the process dies,
if the sink fails `max_attempts` times, or if shutdown times out. The
`SQLite` queue of Phase 3 is what provides durability. A sink can receive the
same record twice after a partial failure, so sinks deduplicate by event ID.

A sink that ignores its context can stall the single delivery worker. The queue
then fills and new events are dropped, while callers continue unblocked.

### 4.3 Data directory

`core/datadir` is the only code that touches the file system for DSF.

```
<data_dir>/                 0700, adopted only if new, empty or already marked
  .dsf-data                 marker
  decoys/<set id>/...       one new folder per set, files 0600
  manifests/<set id>.json   DSF's own records, the only files it replaces
```

- Every access goes through `os.Root`, so no path or link can leave the
  directory. Symbolic links inside it are refused as well.
- Files are created exclusively: an existing file is never overwritten.
- DSF deletes only what a failed operation had just written.
- A directory that already holds other files, the home directory and a symbolic
  link are all refused.

### 4.4 Decoy engine

A *blueprint* lists templates, paths and links. The default is the maze:

```
fake.env ─┬─ database-backup.copy ── fake-db-credentials.json
          ├─ cloud-access.copy ───── fake-cloud-config.json
          └─ admin-config.copy ───── synthetic-users.json
```

Creating a set renders everything in memory, checks the quota, registers
resources and canaries, writes the files and finally the manifest. A failure
undoes all of it. A process killed half-way can leave files without a manifest;
they are ignored, count towards the quota and can be deleted by hand.

Links are data: relationships in the registry and file names mentioned in the
content. DSF never follows them on disk.

Manifests are how state survives a restart until SQLite arrives. They hold
checksums, lifecycle and canary fingerprints, never canary values. A damaged or
edited manifest is reported and skipped.

See the [decoy engine guide](../installation/DECOY_ENGINE.md).

### 4.5 Registries

Resources, their relationships and canaries live in bounded in-memory maps
scoped by project. Each resource keeps its last 100 accesses. A canary keeps up
to five fingerprints so that rotated values are still recognised. History and
use counters reset on restart; events are the durable record.

### 4.6 Observing interactions

`core/interaction` turns observations into events:

- **Instrumented reads.** Content served through `Engine.Open` and
  `Recorder.Instrument` reports `opened`, then `read` once bytes pass through.
  This is the only case in which DSF currently knows that content was read.
- **Explicit reports** from an integration: discovery, access, canary use.
- **`Engine.Verify`** compares files with their checksums and finds changes and
  deletions after the fact, without saying who or when.
- **`Watcher`** is the interface for platform monitoring, implemented by the
  agent (§5).

## 5. Local Agent (implemented)

```
applications ── agent.sock ──┐                      ┌── dsf.db ── syncer ── HTTPS ──▶ server
operator ───── admin.sock ───┤  Core + decoy engine │   (SQLite)
inotify / polling ─ limiter ─┘──────────────────────┘
```

Start order matters: data directory, database (its exclusive lock also prevents
a second agent), decoy manifests, verification of the files, then watching,
syncing and the sockets. Verification reads the decoys, so it happens before
they are watched; new sets are watched after they are written. The agent
therefore never observes itself.

SQLite holds the event queue only. Decoy state stays in the manifests
(ADR-024). Events submitted by applications are written before they are
acknowledged; events the agent observes go through the Core's in-memory queue
first.

### 5.1 Agent database

`state/dsf.db`, schema version 1 (`PRAGMA user_version`; a newer one is refused).

| Table | Columns |
|---|---|
| `events` | `seq` (order), `project_id`, `event_id` (unique together), `priority` (severity 0–4), `state` (pending, delivered, rejected), `created`, `updated` (ms), `body` (the record as sent) |
| `counters` | `name`, `value`: dropped, evicted and expired events |

WAL, `synchronous=FULL`, exclusive locking, one connection, a page limit as a
second disk bound. A database that fails its check at start is renamed and
replaced.

Operation, limits and what can be detected:
[Local Agent guide](../installation/LOCAL_AGENT.md). Interfaces:
[API reference](../api/AGENT_API.md).

Opt-in fanotify (which needs privilege and adds process identity) and native
macOS or Windows notifications are not implemented.

## 6. Central server (implemented)

```
agents ──▶ api ──▶ store (PostgreSQL) ◀── processor ── core/correlation
                     ▲        │
users ───▶ api ──────┘        └──▶ alerting ──▶ webhook, chat, email
  └── dashboard (static files)
```

One process, and PostgreSQL as the only other component. Tables are described in
the [database design](DATABASE.md), endpoints in
[openapi.json](../api/openapi.json).

- **Identity comes from the credential.** An agent's project is the one its
  token belongs to; a body naming another is refused.
- **Ingestion stores, correlation follows.** A batch is stored idempotently on
  `(project_id, event_id)` and answered. The processor is then woken; it also
  looks on a timer. One server at a time holds a project, by an advisory lock, so
  several processes may share a database.
- **Every endpoint declares who may call it** in one route table, which the
  tenant isolation test and the OpenAPI test walk.

### 6.1 Correlation

Events are grouped by evidence, never by timing alone:

1. the same actor reference;
2. else the same decoy set of one agent;
3. else the same resource of one agent;
4. else the event stands alone.

One further link exists: an actor who uses a canary that was planted in a decoy
set is joined with that set's events that name no actor, which is what a file
watcher produces. Two actors are never joined.

A group's events within the policy's window are scored. Each indicator counts
once, the score is capped at 100, and the incident keeps each contribution with
its points, explanation and events. An incident opens at the policy's threshold,
takes later events of its group, and is reopened if resolved activity returns.
An incident marked false positive reopens only if its priority rises.

### 6.2 Alerts

A rule names a channel and a lowest priority. A notification is written in the
same transaction as the incident, once per incident, rule and priority.
Delivery retries with doubling delays, at least once: a receiver should ignore a
repeated `X-DSF-Notification`.

## 7. Dashboard (implemented)

A React single page application without further libraries, built to static
files. It uses the public API with the session cookie, and polls every five
seconds while visible.
