# Local Agent guide

The agent is one static program, `dsf-agent`. It keeps the decoys, watches them,
receives events from your applications and, when a server is configured,
delivers them. It works without a server.

Tested on Linux. It builds for macOS and Windows but **has not been run there**.

## Build and configure

```bash
make agent
```

The binary is `bin/dsf-agent`. A minimal `dsf.json`:

```json
{ "project_id": "my-project", "agent_id": "web-1",
  "decoys": { "data_dir": "/var/lib/dsf/data" } }
```

[`configs/dsf.example.json`](../../configs/dsf.example.json) lists every setting.
The data directory must be new, empty or already DSF's, and its parent must
exist. Keep it short: socket paths are limited to 103 bytes.

## Run

```bash
bin/dsf-agent run -config dsf.json
```

Then, from the same user, in another terminal:

```bash
bin/dsf-agent decoys create -config dsf.json
```

```bash
bin/dsf-agent status -config dsf.json
```

The agent creates no decoys by itself. Other commands: `decoys list`,
`decoys create -config dsf.json blueprint.json`, `decoys retire <set id>`,
`canary issue <type>`, `canary rotate <id>`, `canary revoke <id>`, `version`.
`-config` comes before any other argument. `status` exits with 1 when the agent
is degraded or not running.

Canary types: `database_password`, `cloud_access_key`, `api_token`,
`deployment_token`, `ssh_key`, `admin_access`. A new value is printed once.

## Run as a service

Run it as its own user, never as root. The unit is
[`deployment/systemd/dsf-agent.service`](../../deployment/systemd/dsf-agent.service);
it runs as `dsf-agent` and keeps its data in `/var/lib/dsf-agent`.

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin dsf-agent
```

```bash
sudo install -m 755 bin/dsf-agent /usr/local/bin/dsf-agent
```

```bash
sudo install -d -m 755 /etc/dsf
```

```bash
sudo cp deployment/systemd/dsf-agent.service /etc/systemd/system/
```

Write `/etc/dsf/dsf.json` with `project_id`, `agent_id` and
`"decoys": {"data_dir": "/var/lib/dsf-agent/data"}`, then:

```bash
sudo systemctl enable --now dsf-agent
```

The unit file passes `systemd-analyze verify`; it has not been run as a service.

## Who can read the decoys

Decoys are written `0600` inside `0700` directories, so only the agent's user
(and root) can open them. That detects an intruder who has that user or root.
It does not put decoys where an intruder in your application would find them.
DSF does not place or expose decoys for you, and does not watch copies.

## Let an application connect

By default the socket is `<data_dir>/run/agent.sock`, for the agent's user only.
For an application under another user, put it in a directory their shared group
can enter:

```json
"agent": { "socket": "/run/dsf/agent.sock", "socket_mode": "0660" }
```

The directory must not be writable by everyone. Anyone who can use this socket
can submit events and test whether a value is a canary, but cannot manage decoys.
Management uses `<data_dir>/run/admin.sock`, always owner-only.
See the [API reference](../api/AGENT_API.md).

## Send events to a server

The [central server](SERVER.md) turns events into incidents and alerts. The
agent works without it and delivers what it kept when the server returns.

1. In the dashboard, open **Agents** and create an enrolment token. It works
   once, for one hour.
2. On the agent's host, as the agent's user, give the token on standard input:

   ```bash
   sudo -u dsf-agent dsf-agent enroll -server https://dsf.example.com -name web-1 -token-file /var/lib/dsf-agent/token
   ```

   Type or paste the token and press Enter. Add `-ca-file` for a private
   certificate authority.
3. Put the printed `project_id`, `agent_id` and `sync` settings in
   `dsf.json` and restart the agent.

The token file must be readable by its owner only (`chmod 600`). It is read at
each upload, so a rotated token can replace it while the agent runs.
Certificates are always verified.

The agent reports its health and the names of its decoys and canaries to the
server, never a canary's value.

## What is watched

| Platform | Mechanism | Reports | Cannot report |
|---|---|---|---|
| Linux | inotify | opened, accessed, modified, deleted | who did it, `stat`, proof that content was read |
| Other, or if inotify fails | polling every `poll_interval` | modified, deleted | any access |

- Backup, antivirus, search indexing and file managers also open files. inotify
  does not identify the process, so DSF cannot filter them out. Exclude the data
  directory from such tools.
- Repeats of one action on one decoy within `flood_window` become one summary
  event with `repeated`.
- Changes made while the agent was stopped are found at start, without time or
  author, and reported at each start until the set is retired.
- Renaming a directory *above* the decoy folders is not noticed until restart.
- Stopping the agent, or anything that can write its files, defeats monitoring.
  Watch for missing heartbeats on the server side.

## What is kept, and for how long

Events wait in `state/dsf.db` (SQLite). Defaults: 50,000 events or 64 MiB,
undelivered for 7 days, delivered for 24 hours. When full, delivered events go
first, then less severe ones; otherwise the new event is dropped. Losses are
counted in `status`.

An event acknowledged by the API is on disk. Events the agent observes itself
reach disk within `events.flush_interval` (1 s), so a crash can lose that last
moment. Delivery is *at least once*; the server must ignore repeated IDs.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `the database is in use by another agent` | One agent per data directory. |
| `is the agent running?` | No admin socket: not started, another user, or a different `data_dir`. |
| `socket path is longer than 103 bytes` | Use a shorter `data_dir` or set `agent.socket`. |
| `... is writable by everyone` | Move `agent.socket` to a directory with tighter permissions. |
| status: `delivery to the server is failing: network` | Address, certificate or firewall. |
| status: `... authentication` | The server refused the token. |
| status: `... token_file` | Missing, readable by others, or not a single token. |
| status: `... protocol` | The URL does not speak the upload protocol. |
| status: `some decoys are not watched` | Often `fs.inotify.max_user_watches` is too low. |
| status: `the event database was damaged` | It was moved to `state/dsf.db.damaged`; a new one is in use. |
| status: `events have been lost` | See the `dropped_*` counters and `lost_events`. |
