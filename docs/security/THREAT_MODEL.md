# Threat model

## Assets

1. The protected application: its availability, latency and data.
2. The host file system.
3. Integrity of events and incidents (operators act on them).
4. Event contents, which can reveal internal structure.
5. Agent credentials and tenant separation (later phases).

## Actors

- **External attacker or automated scanner** probing the application.
- **Intruder with code execution** on the host, who can read decoys and may try
  to silence or poison DSF.
- **Malicious or faulty integration** sending bad events.
- **Another tenant** of the central platform.
- **Legitimate software and staff** that touch decoys by accident.

An observed actor is never assumed to be an AI system, and an event never
identifies a person.

## Trust boundaries

| Boundary | What crosses it |
|---|---|
| Integration → Core | Encoded events (untrusted) |
| Operator → Core | Configuration file (trusted author, still validated) |
| Core → Sink | Redacted, validated records |
| Agent → Server | Batches over TLS, per-agent token |
| Browser → Server | TLS, session cookie, CSRF header |
| Server → Alert receiver | TLS to public addresses, signed webhooks |
| Server → PostgreSQL | Operator's network; secrets from files |
| DSF data directory ↔ rest of host | Nothing: DSF writes only inside |

## Threats and responses

| # | Threat | Response | State |
|---|---|---|---|
| T1 | Oversized or deeply nested input exhausts memory or CPU | Size and depth limits before decoding; Go's linear-time regular expressions | in place |
| T2 | Duplicate JSON keys read differently by two components | Rejected | in place |
| T3 | Secrets leak into events or logs | Key-name and pattern redaction; secret-like identifiers rejected; validation errors and logs never quote values | in place, heuristic |
| T4 | Replayed events create duplicate incidents | Unique ID in the agent queue and on the server | in place |
| T5 | Event flood fills queue, memory or disk | Bounded queues and database, severity-based eviction, summaries of repeats | in place; applications are not rate limited individually |
| T6 | Integration or agent forges another project's events | `Ingest` requires the configured project and agent; the server derives the project from the credential | in place |
| T7 | Faulty sink crashes or stalls the application | Separate worker, panic recovery, timeouts, non-blocking submit | in place |
| T8 | Path traversal or symlink escape through decoy names | Lexical validation, `os.Root`, links refused | in place |
| T9 | Forged events from any local process | Socket file permissions | in place; anyone with socket access is trusted |
| T10 | Intruder with host access disables or edits the agent | Out of scope to prevent; the server shows the agent offline | partial: no alert is sent for it |
| T11 | Archive bomb | No extraction; generated archives are small, stored uncompressed, never nested | in place |
| T12 | A decoy is mistaken for a real credential, or really authenticates | Self-identifying synthetic values, reserved host names (ADR-012) | in place |
| T13 | Decoys become publicly served content, or break application tooling | Separate directory, explicit placement by the operator, no overwrite | in place; placement is the operator's duty |
| T14 | Cross-tenant access | Scoped queries, composite keys, isolation tests on every endpoint | in place |
| T15 | Alert channel leaks data | Alerts carry identifiers and summaries, never credential values | in place |
| T16 | A manifest is edited to point outside its set or to plant state | Strict parsing, paths confined to the set, project match | in place; a local user with write access can still forge or remove state |
| T17 | A misconfigured data directory overwrites or mixes with application files | Only new, empty or marked directories are adopted; exclusive creation | in place |
| T18 | The agent's token is stolen on the way or from disk | TLS verified, no redirects, owner-only token file, never logged | in place |
| T19 | A hostile or mistaken endpoint swallows events | Protocol reply required, certificate verification | in place |
| T20 | Another local user takes over a socket or database path | 0700 directories, links refused, world-writable socket directory refused | in place |
| T21 | Password guessing or theft of the user database | Limits by address and account, bounded concurrent hashing, PBKDF2 | in place; no second factor |
| T22 | Another site acts as a signed-in user | `SameSite=Strict`, custom header and origin check, content security policy | in place |
| T23 | An alert destination is used to reach internal services | HTTPS to public addresses only, checked at connection time; no redirects or proxy | in place unless `allow_private_webhooks` |
| T24 | Theft of the database reveals credentials | Tokens and passwords hashed, alert destinations encrypted | in place; events and addresses of users are in clear |
| T25 | A crafted or very large upload stops correlation | Sizes bounded, metadata read defensively, fuzzed ingestion, indexed queries | in place |

## What the current code does not protect against

- **On Linux a decoy being opened or accessed is seen, but not by whom.**
  Elsewhere only modification and deletion are.
- An intruder with the agent's user or root can stop the agent, delete the queue
  or forge events.
- A canary check over the socket tells the caller whether a value is a canary,
  so a compromised application can test values before using them.
- Anyone who reads a decoy can see that its credentials are synthetic.
- An attacker who never uses a value exactly as issued (encoded, truncated,
  part of a longer string) is not matched.
- Any code in the same process can emit any event.
- Redaction misses secrets in unknown formats under harmless key names, encoded
  secrets, and secrets split across fields.
- Deduplication forgets IDs once delivered events pass their retention.
- Producer timestamps are not checked against the clock. Use `received_at` when
  order matters.
- An event proves that something was reported, not that content was read,
  copied or used, unless its type says so and the integration can observe it.
- The server trusts an enrolled agent. A stolen agent token can submit false
  events for its project until revoked.
- Anyone who can read the server's secrets or database can read every event and
  change any account.
- The audit log is in the same database and is not tamper-evident.
- Rate limits are per server process.
