# SDK guide

PHP 8.2+, Node.js 18+ and Python 3.10+. Each is one small client with no
libraries of its own, talking to the [Local Agent](../installation/LOCAL_AGENT.md)
over its socket. The agent does the rest, so all three behave the same; a test
checks that they send identical events. Working applications for Express,
FastAPI and Laravel are in [`examples/`](../../examples/README.md).

None is published to a package registry; install from this repository.

## Install

| Language | Install | Import |
|---|---|---|
| PHP | add a Composer [path repository](https://getcomposer.org/doc/05-repositories.md#path) for `sdk/php`, then require `dsf/sdk:@dev` | `use Dsf\Client;` |
| Node.js, TypeScript | `npm install <repo>/sdk/nodejs` | `import { DsfClient } from '@dsf/sdk'` |
| Python | `pip install <repo>/sdk/python` | `from dsf_agent import DsfClient` |

## Initialise

```php
$dsf = new Client('/run/dsf/agent.sock', integration: 'shop', logger: fn (string $m) => Log::warning($m));
```

```js
const dsf = new DsfClient({ socketPath: '/run/dsf/agent.sock', integration: 'shop', logger: console.warn });
```

```python
dsf = DsfClient("/run/dsf/agent.sock", integration="shop", logger=log.warning)
```

`integration` is lower-case letters, digits and hyphens. Other settings: request
timeout (300 ms), cooldown after a failure (5 s), process name. The application's
user must be able to reach the socket (see the agent guide).

## Use

| What | PHP | Node.js | Python |
|---|---|---|---|
| Declare a decoy | `registerResource(Kind::Configuration, 'routes/admin')` | `registerResource('configuration', 'routes/admin')` | `register_resource("configuration", "routes/admin")` |
| Something happened to it | `interaction($id, Action::Read, $actor)` | `interaction(id, 'read', { actorRef })` | `interaction(id, "read", actor)` |
| Serve a decoy file | `readDecoy($path, $id, $actor)` | `readDecoy(path, id, { actorRef })` | `read_decoy(path, id, actor)` |
| A submitted password or key | `checkCanary($value, used: true, actorRef: $actor)` | `checkCanary(value, { used: true, actorRef })` | `check_canary(value, True, actor)` |
| Another event | `event($type, $severity, metadata: [...])` | `event(type, severity, { metadata })` | `event(type, severity, metadata={...})` |
| Actor reference | `Client::actorRef($sessionId, $key)` | `DsfClient.actorRef(sessionId, key)` | `DsfClient.actor_ref(session_id, key)` |

- Actions: `discovered`, `metadata_accessed`, `accessed`, `opened`, `read`,
  `modified`, `deleted`. **Report only what your code really observed.**
- Set `used` only where the value was evaluated as a credential.
- `checkCanary` sends a value only if it starts like a DSF canary, so real
  passwords never leave your process. A match never means "let them in".
- Give an actor reference whenever you can: without one the server will not
  combine events into one actor's trail.

## Failures

No method throws because the agent is missing, slow or failing: they return
`false` or `null`, and `lastError` (`last_error`) says why. After a failed
connection the client stops trying for the cooldown. A hung agent therefore
costs one timeout, not one per request. PHP-FPM starts each request afresh, so
there the cost is one timeout per request.

Events sent while the agent is away are **lost**: SDKs keep no queue.

The Python client is synchronous; in asyncio code call it with
`asyncio.to_thread`.

## What an SDK cannot see

Only what your code tells it. Reads of decoy files by other processes are seen
by the agent's file watcher, not by SDKs, and requests that never reach your
application are not seen at all.
