# Agent API and upload protocol

## Local API

HTTP/1.1 over a Unix domain socket; the host name is ignored. There is no token:
access to the socket file is the authorisation. JSON bodies are strict (unknown
and duplicate keys are refused), at most 512 KiB; 32 requests are served at once
(`503` beyond that).

### Integration socket

**`GET /v1/health`** — status (`ok` or `degraded`), `problems`, `version`,
`project_id`, `agent_id`, queue counters, sync state, monitoring mechanism,
`decoy_sets`, `lost_events`.

**`POST /v1/events`** — 1 to 100 events of the
[event contract](EVENT_SCHEMA.md), with this agent's `project_id` and
`agent_id`. `agent.*` types are refused.

```json
{"events": [ {"event_id": "...", "schema_version": "1.0", "...": "..."} ]}
```

The answer has one result per event, in order:

```json
{"results": [ {"event_id": "...", "status": "accepted"} ]}
```

| status | Meaning | Send again? |
|---|---|---|
| `accepted` | On disk | no |
| `duplicate` | This ID is already known | no |
| `rejected` | Invalid; `error` says why | no |
| `dropped` | The queue is full | later, if it still matters |

A `503` for the whole request means nothing was stored.

**`POST /v1/canaries/check`** — is a value somebody submitted a canary?

```json
{"value": "...", "used": true,
 "source": {"integration": "my-app", "actor_ref": "hashed-session"}}
```

`used` is true when the application evaluated the value as a credential
(`credential.usage_confirmed`), false when it was merely presented
(`credential.usage_attempted`). Answer: `{"match": true, "recorded": true}`.
Values that do not match leave no trace. A match never means access was granted.

The local call must not become a dependency: use a short timeout and carry on
when the agent does not answer.

**`POST /v1/resources`** — declare something of an application as a decoy.
`{"kind": "configuration", "name": "routes/admin"}` answers
`{"resource_id": "app_..."}`. The same kind and name always give the same ID.
Kinds: `credential`, `environment`, `database`, `cloud`, `archive`,
`configuration`, `notice`. `name` is a relative, path-like label.

**`POST /v1/interactions`** — something happened to a declared or generated
decoy.

```json
{"resource_id": "app_...", "action": "read",
 "source": {"integration": "shop", "actor_ref": "actor_..."}}
```

The agent chooses the event type and severity and summarises repeats. `404`
means the resource is unknown.

### Admin socket (owner only)

| Request | Body | Answer |
|---|---|---|
| `GET /v1/health` | | as above |
| `GET /v1/decoys` | | `sets` with files and canary IDs |
| `POST /v1/decoys` | empty, or a blueprint | `201` the new set |
| `POST /v1/decoys/{set}/retire` | | `status` |
| `POST /v1/canaries` | `{"type": "api_token"}` | `201` with `value`, once |
| `POST /v1/canaries/{id}/rotate` | | `value`, once |
| `POST /v1/canaries/{id}/revoke` | | `status` |

## Upload protocol 1.0 (agent to server)

The server side of these requests is part of the [server API](openapi.json).
All are `POST`, with `User-Agent: dsf-agent/<version>`, at most about 1 MiB.
Every message carries `protocol_version`, `project_id` and `agent_id`. The server
takes the identity from the token and refuses a body that names another.

### Enrolment

`/api/v1/agents/register`, `Authorization: Bearer <enrolment token>`, body
`{"name": "web-1"}`. Answer `201` with `agent_id`, `project_id` and the agent's
own `token`. An enrolment token works once and for one hour.
`dsf-agent enroll` does this.

### Events

`/api/v1/events/batch`, `Authorization: Bearer <agent token>`, 1 to 500 events.

```json
{"protocol_version": "1.0", "project_id": "...", "agent_id": "...",
 "events": [ {"event": {}, "received_at": "...",
              "resource_registered": true, "resource_kind": "database"} ]}
```

Answer `200`:

```json
{"protocol_version": "1.0", "accepted": 1, "duplicates": 0,
 "rejected": [ {"event_id": "...", "reason": "..."} ]}
```

Events not listed as rejected count as delivered. Sending an `event_id` again
changes nothing.

### Heartbeat

`/api/v1/agents/heartbeat`, on connecting, every `sync.heartbeat_interval` and
when decoys or canaries change.

```json
{"protocol_version": "1.0", "project_id": "...", "agent_id": "...",
 "version": "...", "health": {},
 "inventory": {"decoys": [], "canaries": []}}
```

The inventory replaces what the server held for the agent. It names decoys and
canaries; it never carries a value or a fingerprint.

### Answers

**A reply without `protocol_version` `"1.0"` delivers nothing**, whatever its
status, so a wrong URL cannot make events disappear.

| Answer | Agent |
|---|---|
| `400`, `413`, `422` with a protocol reply | Events: retries one at a time and rejects the single event refused. Heartbeat: logs it; events still flow |
| `401`, `403` | Keeps events, waits `retry_max_delay` |
| `408`, `429`, `5xx`, network or TLS error | Keeps events, backs off with jitter; honours `Retry-After` up to `retry_max_delay` |
| redirect or anything else | Not followed; treated as failure |
