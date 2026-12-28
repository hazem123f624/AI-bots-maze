# Security requirements

Each requirement names the phase that must satisfy it and, where it exists, the
evidence.

## Isolation

| ID | Requirement | Phase | Evidence |
|---|---|---|---|
| SR-01 | DSF writes only inside its own data directory and never modifies application files | 2 | `core/datadir` tests |
| SR-02 | Decoy paths are relative and canonical; no traversal | 1, 2 | `ValidateRelativePath`, `core/security` tests |
| SR-03 | File access resolves through `os.Root`; symlinks cannot escape | 2 | `TestSymlinksCannotRedirect` |
| SR-04 | Creating a decoy never overwrites an existing file | 2 | `TestCreateNeverOverwrites`, `TestSetsNeverShareFiles` |
| SR-05 | No administrator privileges, OS hooks or persistence unless the operator explicitly configures them | all | — |

## Input and data

| ID | Requirement | Phase | Evidence |
|---|---|---|---|
| SR-10 | Every external input has size and depth limits and is validated strictly | 1 | contract and config tests, `FuzzParse` |
| SR-11 | Likely secrets are redacted before storage or logging | 1 | engine and logging tests |
| SR-12 | Errors and logs do not quote event values | 1 | `TestErrorsDoNotQuoteValues` |
| SR-13 | Canary values cannot authenticate to any real service and are never sent to one | 2 | `TestEveryTemplateRenders`; DSF makes no network calls |
| SR-14 | Local data files are readable by the DSF user only | 3 | storage tests; 0600 files in 0700 directories (not verified on Windows) |
| SR-15 | Retention of events is configurable and enforced | 3, 5 | agent: `TestRetention`; server: hourly `Prune` (not covered by a test) |

## Resources and failure

| ID | Requirement | Phase | Evidence |
|---|---|---|---|
| SR-20 | Submitting an event never blocks on delivery | 1 | full-queue test |
| SR-21 | Queue, dedup and registry memory are bounded | 1 | registry and window tests |
| SR-22 | A failing or panicking destination does not crash the host | 1 | retry and panic tests |
| SR-23 | Disk use of queue and decoys is bounded | 2, 3 | decoys: quota and set limit tests; queue: `TestByteQuota`, `TestFullQueue` |
| SR-24 | Generated archives are small and bounded; untrusted archives are never extracted | 2 | `TestArchiveLimits`, `TestArchiveContent` |

## Network and tenancy

| ID | Requirement | Phase | Evidence |
|---|---|---|---|
| SR-30 | TLS with certificate verification for all remote traffic | 3 | config and syncer tests (plain http to loopback only) |
| SR-31 | Scoped, revocable, rotatable agent credentials, stored hashed centrally | 5 | `TestToken`, `TestAgentCredentials` |
| SR-32 | Authorisation on every API endpoint; no cross-project access | 5 | `TestTenantIsolation`, `TestAuthenticationAndRoles` |
| SR-33 | Rate limits, pagination and input size limits on the API | 5 | `central/auth` tests, `TestPagination`, `TestIngestionDistrustsAgents`, `FuzzIngest` |
| SR-34 | Audit log of administrative actions | 5 | server tests read it |

## Prohibited behaviour (all phases)

DSF never deletes or encrypts files it did not create, exfiltrates data,
collects real credentials, authenticates to third parties with decoy values,
expands archives without bounds, installs hidden persistence or unauthorised
hooks, or plants text intended to manipulate other AI systems. Warning files
state only true things.
