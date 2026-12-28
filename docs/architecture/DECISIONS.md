# Architecture decision records

Status: **accepted** (in the code), **proposed** (to confirm when its phase
starts) or **open** (needs the project owner).

## ADR-001 Modular monolith in one Go module — accepted
One `go.mod` at the repository root for agent, core and central code. One module
keeps versions and refactoring simple; package boundaries enforce the design.
*Deviation from the target layout:* the workspace directory is the monorepo root
instead of a nested `deception-security-framework/`, and directories are created
only with their first code.

## ADR-002 Go 1.26 or newer — accepted
Uses `os.Root` (Phase 2), `slog.DiscardHandler`, `sync.WaitGroup.Go` and
`testing.B.Loop`. 1.26 and 1.27 are the releases supported upstream at the time
of writing. The minimum is 1.26.12 (1.27.5 on the 1.27 line): earlier patches
have `net/http` vulnerabilities GO-2026-7051 and GO-2026-7052.

## ADR-003 Module path `dsf.local/dsf` — proposed
No public repository exists yet. Rename before publishing any Go package.

## ADR-004 JSON Schema is the normative contract — accepted
The Go validator evaluates the same schema file that SDK authors read, using
`github.com/santhosh-tekuri/jsonschema/v6` (the only direct dependency; it uses
`golang.org/x/text`). Writing a second hand-made validator would let code and
contract drift. Rules a schema cannot express are listed in
`docs/api/EVENT_SCHEMA.md`.

## ADR-005 Strict events, explicit versions — accepted
Unknown fields and unknown event types are rejected. Each schema version has its
own file and consumers keep the old ones, so **consumers are upgraded before
producers**.
*Additions to the specification:* `source.actor_ref` (needed to correlate without
relying on timing), and the event types `decoy.file.metadata_accessed`,
`decoy.file.modified`, `decoy.file.deleted`, `credential.read`,
`credential.copied` and `monitoring.coverage_unavailable` (required by sections 7
and 8 of the specification).

## ADR-006 Flat metadata — accepted
Metadata values are scalars. This bounds nesting, keeps redaction complete and
behaves the same in every language.

## ADR-007 Bounded in-memory queue until Phase 3 — accepted
Phase 1 defines the `Sink` interface and ships a JSON-lines writer. Durability
arrives with the SQLite queue; building a temporary file queue first would be
thrown away. Consequence: events can be lost on crash in Phase 1.

## ADR-008 Never block the caller — accepted
A full queue drops the new event and counts it. Dropping is preferable to
stalling the protected application.

## ADR-009 JSON configuration, standard library logging — accepted
Both avoid extra dependencies. Unknown configuration fields are errors. The file
holds no secrets; later secrets come from files or environment variables.

## ADR-010 Local transport: HTTP over a Unix domain socket — accepted
Two sockets: one for applications, one owner-only for management. Access to the
file is the authorisation. *The loopback TCP fallback planned earlier was not
built:* every target platform has Unix sockets.

## ADR-011 SQLite via `modernc.org/sqlite` — accepted
Pure Go, so the agent stays a static, cross-compiled binary. Cost: it brings ten
further modules into the build.

## ADR-012 Canary values are self-identifying — accepted
Values are `DSF_SYNTHETIC_<TYPE>_<128 random bits>` and decoys point only at
reserved names (`example.invalid`, documentation IP ranges), so they cannot
authenticate anywhere. Trade-off: an attacker can recognise them.
Safety wins; realism is not improved by imitating real provider formats.

## ADR-013 Agent authentication: scoped tokens over TLS — proposed (Phase 5)
One revocable token per agent, stored hashed on the server. mTLS can be added
for deployments that already run a certificate authority.

## ADR-014 Central queue — proposed (Phase 5)
Start with a PostgreSQL-backed queue; introduce NATS JetStream when measured load
needs it. *Deviation from the suggested stack until then.*

## ADR-015 Licence — open
`LICENSE` currently reserves all rights. Choosing an open-source licence cannot
be undone for released copies, so it is the owner's decision.

## ADR-016 No correlation or policy engine in Phase 1 — accepted
They belong to later phases. Severity is set by the producer for now.

## ADR-017 One dedicated data directory, no deletion — accepted
DSF adopts a directory only if it is new, empty or already marked, so a
configuration mistake cannot make it write among application files. Retiring a
set keeps its files: they are evidence, and a copy may still be referenced.
Removing them is the operator's action.

## ADR-018 Canary values are not stored — accepted
The registry and manifests keep SHA-256 fingerprints; a value is returned once,
when issued or rotated. SHA-256 without salt is enough for 128 random bits.
*Deviation from the specification's example record, which holds `value`:* the
value adds nothing to matching and is one more thing that can leak.

## ADR-019 Manifests persist decoy state until Phase 3 — accepted
One JSON file per set, written atomically. A planted canary is a set without
files. Only one process may use a data directory.

## ADR-020 Archive decoys are stored, not compressed — accepted
Unpacking can never yield more than the archive's size (at most 256 KiB, 32
entries, no nested archives). Large backups are described in metadata. DSF never
extracts an archive.

## ADR-021 Built-in templates only — accepted
A blueprint chooses templates, paths and links. Operator-supplied template text
would be a second input language to secure and is not needed yet.

## ADR-022 Instrumented access before platform monitoring — accepted
Phase 2 defines the `Watcher` interface and records what passes through DSF's
own code. Platform watchers belong to the agent (Phase 3).

## ADR-023 No `credential.copied` producer — accepted
Nothing in the current integrations can observe copying. The event type stays in
the contract for one that can.

## ADR-024 Manifests stay; SQLite holds events only — accepted
*Change from the earlier plan*, which moved the registries into SQLite. Manifests
already restore decoys and canaries atomically; a second copy could disagree.
Canary use counts and access history stay in memory.

## ADR-025 The database is outside `os.Root` — accepted
SQLite and sockets take paths. They live in `state/` and `run/`, mode 0700,
refused if anything in them is a symbolic link. A process running as the same
user could still swap them; such a process can already read everything.

## ADR-026 Severity decides what a full queue drops — accepted
Delivered events go first, then lower severity, oldest first. A flood of minor
events cannot push out serious ones.

## ADR-027 Acknowledge after writing — accepted
Application events are on disk before the answer. The agent's own observations
use the asynchronous engine, so a watcher is never held up by the disk.

## ADR-028 A delivery needs a protocol reply — accepted
A mistyped URL answering `200` must not empty the queue.

## ADR-029 Never read a watched decoy — accepted
inotify does not say who opened a file, so the agent cannot filter itself out
afterwards. It reads decoys only before watching them.

## ADR-030 PostgreSQL through pgx, plain SQL — accepted
`github.com/jackc/pgx/v5`. The queries are few and specific; an ORM would hide
the isolation conditions that must be visible in every one.

## ADR-031 Fewer central packages than the target layout — accepted
*Deviation from the specification.* `projects`, `agents`, `users`, `incidents`
and `ingestion` are files in `api` and `store`, not packages: they share the
same tables and authorisation, and splitting them would add only interfaces.
Likewise there is no `integrations/` directory; the channels are in
`central/alerting`.

## ADR-032 Cookie sessions and PBKDF2 — accepted
Sessions are random tokens stored as hashes, in an `HttpOnly`, `Secure`,
`SameSite=Strict` cookie; writes also need a header other sites cannot send.
Passwords use PBKDF2-HMAC-SHA256 with 600,000 iterations from the standard
library. Single sign-on and a second factor are not implemented.

## ADR-033 No message queue — accepted
The events table with `processed_at` is the queue. Another component to run is
not justified at the measured rates.

## ADR-034 Correlation joins a planted canary's set to its user — accepted
A file watcher cannot say who read a decoy, so without this the reads and the
use of what was read become two unrelated incidents. The canary is evidence that
the actor had the set's content. Readers without an actor may still have been
someone else, and the incident says how it was grouped.

## ADR-035 Dashboard without a component or chart library — accepted
React and Vite only. Its two charts are single-series bars in CSS.

## ADR-036 Docker Compose and systemd, no Kubernetes manifests — accepted
*Deviation from the target layout.* There is no cluster to test them on, and
untested manifests would suggest support that does not exist.
