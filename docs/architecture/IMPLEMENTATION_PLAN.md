# Implementation plan

## Phase 0 assessment (2026-12-28)

**Repository.** The workspace was empty: no files and no Git repository, so
there was nothing to preserve. It is used directly as the monorepo root.

**Environment.** Ubuntu 24.04, x86-64, 20 threads, 15 GiB RAM, 150 GB free.

| Tool | Found | Needed for |
|---|---|---|
| Go | not installed at assessment; 1.27.5 since installed in `~/.local/go-1.27.5` (not on `PATH`) | Everything. 1.26 or newer (ADR-002). |
| GCC, make, git | yes | race detector, build |
| Node.js 22, Python 3.12, PHP 8.2, Composer | yes | SDKs (Phase 4) |
| Docker | **not installed** | PostgreSQL tests (Phase 5), packaging (Phase 7) |

**Constraints.** No administrator privileges by default. Decoys and canaries
only in authorised, isolated environments.

**Main technical risks.**

1. File read detection is weaker than it sounds on every platform
   (ARCHITECTURE §5.1). SDK instrumentation has to carry the precise signals.
2. Heuristic redaction cannot recognise every secret. Integrations must not
   send secrets in the first place.
3. Legitimate tools (backup, antivirus, indexers) will touch decoys and cause
   false positives.
4. Decoys placed where a web server can serve them, or formatted like working
   credentials, can cause real-world noise or harm.

## Phases

Each phase starts only after the previous one passes its acceptance criteria.

| Phase | Scope | Acceptance criteria |
|---|---|---|
| 0 Discovery | Assessment, decisions, threat model | Documents exist |
| 1 Core | Contract, validation, engine, registry, config, logging | `make check` passes with the race detector; fuzz run clean; vulnerability scan clean |
| 2 Decoy engine | Generators, templates, archive decoys, relationship graph, manifests, canary registry, watcher interface | Nothing written outside the data directory (symlink and traversal tests); no existing file overwritten; archive limits enforced; canaries cannot authenticate anywhere |
| 3 Local Agent | Binary, SQLite queue, inotify watcher, local transport, health, sync client | Events survive kill and restart; works with server down; disk and queue quotas enforced |
| 4 SDKs | PHP, Node.js, Python | All pass the shared fixtures; application unaffected with the agent stopped |
| 5 Central | API, PostgreSQL, auth, ingestion, correlation, incidents | Tenant isolation tests on every endpoint; replay safe; migration tests |
| 6 Dashboard and alerts | React UI, email, webhooks, chat | No raw credential values anywhere; delivery retried and audited |
| 7 Hardening | Security review, load tests, packaging, install guides | Definition of done of the specification; v1.0 |

## Phase 1 work items

- [x] Go module and repository foundation
- [x] Event contract 1.0 as JSON Schema, with shared fixtures
- [x] Strict validator (size, depth, duplicate keys, versions)
- [x] Secret redaction
- [x] Event engine: normalise, validate, deduplicate, enrich, batch, retry
- [x] Decoy resource registry
- [x] Configuration loading
- [x] Structured logging
- [x] Unit, concurrency, fuzz and integration tests
- [x] Acceptance run

### Phase 1 acceptance run (2026-12-28, Go 1.27.5, linux/amd64)

| Check | Result |
|---|---|
| `make check` (format, vet, build, race tests) | pass |
| Race tests, 20 shuffled repeats | pass |
| Statement coverage of `core/` | about 94% |
| `FuzzParse`, 120 s, 5.6 million inputs | no failures |
| `make tidy-check` | pass |
| `govulncheck` | no vulnerabilities (`golang.org/x/text` upgraded from v0.14.0 to v0.45.0 to clear two advisories in functions DSF did not call) |
| CI workflow | **never run** (nothing is pushed) |
| macOS, Windows | **not tested** |

Persistence of events is deliberately left to Phase 3 (ADR-007).

## Phase 2 work items

Entry checklist: Phase 1 accepted; data directory layout and canary format
decided (ADR-012, ADR-017, ADR-018); every file operation through `os.Root`.

- [x] Confined data directory
- [x] Canary registry: issue, rotate, revoke, match, fingerprints only
- [x] Templates and generators for credential, configuration and database decoys
- [x] Bounded archive decoys
- [x] Relationship graph and access history
- [x] Manifests; restore after restart
- [x] Watcher interface and instrumented access
- [x] Acceptance run

### Phase 2 acceptance run (2026-12-28, Go 1.27.5, linux/amd64)

| Check | Result |
|---|---|
| `make check` | pass |
| Race tests, 15 shuffled repeats | pass |
| Statement coverage of `core/` and `decoys/` | about 93% |
| Fuzzing: event, manifest and blueprint parsers, 90 s each | no failures |
| Traversal and symbolic link tests (`core/datadir`, `decoys/engine`) | pass |
| No overwrite of existing files | pass |
| Archive limit tests (`decoys/generators`) | pass |
| Generated content: only `.invalid` hosts, documentation addresses, self-identifying credentials | pass |
| `make tidy-check`, `govulncheck` | pass, no vulnerabilities |
| `go vet` for linux, macOS and Windows on amd64 and arm64 | pass |
| Running the tests on macOS or Windows | **not done** |
| CI workflow | **never run** |

## Phase 3 work items

Entry checklist: Phase 2 accepted; transport and SQLite driver confirmed
(ADR-010, ADR-011); the watcher ignores DSF's own reads by ordering (ADR-029);
manifests are not migrated (ADR-024); repeats are summarised.

- [x] Durable, bounded event queue with retention and recovery
- [x] inotify and polling watchers, flood limiter
- [x] Offline synchronisation with backoff and rotation of the token
- [x] Local API, health, command line
- [x] Kill and restart test of the built binary
- [x] Acceptance run

### Phase 3 acceptance run (2026-12-28, Go 1.27.5, linux/amd64)

| Check | Result |
|---|---|
| `make check` (race detector), 10 shuffled repeats | pass |
| Binary killed with SIGKILL, server away, restarted: all acknowledged events delivered once | pass |
| Works with the server down; catches up | pass |
| Queue count and byte quotas | pass |
| Fuzzing: event, manifest, blueprint, inotify decoder, local API, 60 s each | no failures |
| `govulncheck`, `make tidy-check` | pass, no vulnerabilities |
| `go vet` for linux, macOS and Windows on amd64 and arm64 | pass |
| Statement coverage | about 85% |
| One event through the local API, written to disk | about 2.2 ms (one request at a time) |
| Idle agent with one decoy set | about 20 MB resident; binary 23 MB |
| Running on macOS or Windows; the systemd unit | **not done** |

## Phase 4 acceptance (2026-12-28)

Entry decisions: SDKs are thin and dependency-free; the agent builds the events
(`/v1/interactions`); applications learn their IDs from `/v1/health`; an
application serves decoys itself and reports them.

| Check | Result |
|---|---|
| PHPUnit 11 (PHP 8.2), `node --test` (Node 22), `unittest` (Python 3.12) | pass |
| Same scenario through all three: identical answers and events, all valid against the schema | pass |
| Express, FastAPI and Laravel 12 examples against a real agent | pass |
| Agent missing or hung: no exception, one timeout | pass |
| SDKs on other language versions | **not tested** |

## Phase 5 acceptance (2026-12-28)

| Check | Result |
|---|---|
| Tenant isolation on every endpoint with an identifier; roles | pass (`TestTenantIsolation`, `TestAuthenticationAndRoles`) |
| Replayed uploads change nothing | pass |
| Migrations apply to an empty database | pass; there is one, so no upgrade path was tested |
| Correlation and risk, including a planted canary and a second actor | pass |
| Real agent: enrolled, decoys read, canary used, incident and webhook | pass (`TestAgentToAlert`) |
| Routes match `openapi.json` | pass |

## Phase 6 acceptance (2026-12-28)

| Check | Result |
|---|---|
| No credential values in server storage, alerts or dashboard | agent sends identifiers only; destinations masked |
| Delivery retried, given up and recorded; signatures | pass (`central/alerting`) |
| Email, Slack and Discord against the real services | **not tested**; only local stand-ins |
| Dashboard type check and build | pass |
| Dashboard pages against a running server, desktop and phone width | tried by hand; no automated tests |

## Phase 7 acceptance (2026-12-28, Go 1.27.5, linux/amd64)

| Check | Result |
|---|---|
| Security review ([findings](../security/SECURITY_REVIEW.md)) | done by the author; no independent audit |
| `make check` (race detector); server packages shuffled 3 times | pass |
| Fuzzing: six targets, 30 s each | no failures |
| `govulncheck`, `npm audit`, `composer audit`, `make tidy-check` | pass |
| `go vet` for linux, macOS and Windows on amd64 and arm64 | pass |
| `make test-sdks` | pass |
| `make load` ([results](../development/PERFORMANCE.md)) | pass; correlation is the limit |
| `make release` | five archives with checksums, not published |
| Statement coverage | about 79% |
| Docker images and Compose; systemd units as services; CI | written, **never run** |
| Running on macOS or Windows | **not done** |

**Not met for a v1.0:** an independent security review, a run of CI and Docker,
and a chosen licence. Hence 1.0.0-rc.1.

## Deferred

- fanotify; native watchers for macOS and Windows.
- Alerting on a silent agent.
- A second sign-in factor and single sign-on.
- Rate limiting of application events beyond the queue bound.
- Faster correlation under sustained load.
