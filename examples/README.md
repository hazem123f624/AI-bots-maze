# Examples

The same three traps in Express, FastAPI and Laravel. Each needs a running
[Local Agent](../docs/installation/LOCAL_AGENT.md) and `DSF_AGENT_SOCKET` set to
its integration socket.

| Request | What is recorded |
|---|---|
| `GET /admin/backup` | a decoy route was accessed |
| `POST /login` with a canary as password | a canary was used |
| `GET /api/me` with a canary as bearer token | a canary was used |
| `GET /files?name=../../etc/passwd` | a path traversal attempt |

All of them answer as an application without DSF would. They have no users, so
logins always fail; put the canary check beside your real one.

The actor reference is a keyed hash of address and user agent. That is a weak
context, shared behind a proxy and easy to change: use your session ID where you
have one. Set `DSF_ACTOR_KEY` to a random secret.

`tests/compatibility` runs all three against a real agent.
