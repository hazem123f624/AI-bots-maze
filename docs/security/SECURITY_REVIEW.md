# Security review

2026-12-28, before release candidate 1.0.0-rc.1. A review by the author of the
code, with scanners and fuzzing: **not an independent audit**, and no penetration
test was done.

## Found and fixed

| Finding | Effect | Fix |
|---|---|---|
| A negative `repeated` value in event metadata overflowed an integer in the correlation query | One event from an application stopped correlation for its whole project | Value bounded both ways; `TestHostileMetadataDoesNotStall` |
| One correlation query could not use an index | A large upload slowed correlation badly | Rewritten as two indexed lookups; index for credential use |
| The webhook address check let through IPv6 forms that carry an IPv4 address, and benchmarking ranges | A project administrator could reach internal services through NAT64 or 6to4 | Those ranges refused; tests |
| Notifications were sent one after another | Slow receivers could outlast the lease and cause a second send | Sent together |
| Password hashing had no bound on concurrency | Sign-in attempts from many addresses could take all CPU | Bounded |
| Nobody could change or reset a password | A leaked password could only be handled by disabling the user | Change endpoint and `set-password`; both end other sessions |

## Checked

| Area | Result |
|---|---|
| `govulncheck`, `npm audit` (dashboard, Express), `composer audit` | nothing reported on the review date |
| Fuzzing of parsers, inotify decoder, local API, server ingestion | no failures |
| Cross-organisation access on every endpoint with an identifier | refused (`TestTenantIsolation`) |
| Race detector | clean |

## Open

- No second factor or single sign-on.
- No alert when an agent goes silent; only the dashboard shows it.
- The audit log is not tamper-evident and is never pruned.
- Server rate limits are per process.
- An enrolled agent is trusted for its own project.
- The dashboard has no automated tests.
- Docker files, systemd units and CI have not been run; nothing has run on macOS
  or Windows.

See also the [threat model](THREAT_MODEL.md).
