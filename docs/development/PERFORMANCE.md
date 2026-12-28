# Performance

Measured with `make load` on 2026-12-28: one machine (Intel i7-12700H, 20
threads), Go 1.27.5, PostgreSQL 16 on a local socket with `fsync` off, load
generator on the same machine. **These are upper figures**: a real database that
writes to disk safely and a network will be slower. Nothing was measured over a
long run.

## Server

100,000 events from 8 agents in batches of 250, spread over 500 actors.

| Measure | Result |
|---|---|
| Ingestion | about 18,000 events/s |
| One batch of 250 | p50 110 ms, p95 155 ms |
| All events correlated (500 incidents) | 2 minutes, about 800 events/s |
| Newest events, incident list | p95 under 6 ms |
| Text search in events | p95 about 65–110 ms |
| Overview | p95 about 130 ms |

**Correlation is far slower than ingestion.** Each actor's window is read again
as their events arrive, so a sustained rate above a few hundred events a second
with many actors builds a backlog, and incidents then appear late. No event is
lost. Text search and the overview read all of a project's recent events and
will grow with volume.

## Agent

| Measure | Result |
|---|---|
| Idle, one decoy set watched | about 0% CPU, 20 MiB resident |
| Events accepted by the local API, written to disk | 3,700–5,700 events/s |
| One request of 10 events | p95 under 30 ms |
| Under that load | 1.6–1.8 CPU threads, 31 MiB resident |
| 20,000 events delivered | within 7 s of the first |
