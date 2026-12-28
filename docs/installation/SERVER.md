# Central server guide

One process serves the API, the dashboard, correlation and alert delivery. It
needs PostgreSQL 16 and a place where agents and users can reach it over TLS.
Linux only.

Three files hold secrets. None may be writable by group or others.

| File | Holds |
|---|---|
| `database_url` | the PostgreSQL URL, with its password if any |
| `secret_key` | 64 hexadecimal characters that encrypt alert destinations. **Back it up**: without it they cannot be read |
| TLS certificate and key | the server's identity |

## With Docker Compose

> The Docker files have **not been run**: no Docker was available when they were
> written. CI builds and starts them.

```bash
./scripts/docker-secrets.sh
```

This writes `secrets/` with random values and a self-signed certificate for
`localhost`. Replace the certificate for anything but a trial.

```bash
docker compose up --detach --build
```

Create the first account. The password, at least 12 characters, is read from
standard input; type it and press Enter.

```bash
docker compose run --rm -T server -config /etc/dsf/server.json create-owner -org "My organisation" -email you@example.com
```

The dashboard is at `https://localhost:8443`. The port is bound to this host
only; change `ports` in `docker-compose.yml` to serve others.

## With systemd

Build the server and dashboard, or unpack a release archive (`make release`):

```bash
make server dashboard
```

```bash
sudo install -m 755 bin/dsf-server /usr/local/bin/dsf-server
```

```bash
sudo install -d -m 755 /etc/dsf /usr/share/dsf
```

```bash
sudo cp -r dashboard/dist /usr/share/dsf/dashboard
```

```bash
sudo cp deployment/systemd/server.json /etc/dsf/server.json
```

```bash
sudo cp deployment/systemd/dsf-server.service /etc/systemd/system/
```

Create a database and put its URL in `/etc/dsf/database_url`, for example
`postgres://dsf:PASSWORD@127.0.0.1:5432/dsf`. Create the key:

```bash
sudo dsf-server keygen -out /etc/dsf/secret_key
```

Put the certificate in `/etc/dsf/tls.crt` and its key in `/etc/dsf/tls.key`, and
make the secret files root's alone (`chmod 600`).

The command line needs the secrets the service gets from systemd, so create the
first account as root with the files given directly:

```bash
sudo sh -c 'DSF_DATABASE_URL="$(cat /etc/dsf/database_url)" dsf-server -config /etc/dsf/server.json create-owner -org "My organisation" -email you@example.com'
```

```bash
sudo systemctl enable --now dsf-server
```

The unit passes `systemd-analyze verify`; it has not been run as a service.

## Behind a TLS proxy

Listen on an address only the proxy can reach, leave out the two TLS settings
and set `"tls_terminated_by_proxy": true`. The proxy must write
`X-Forwarded-For`: the server takes the client address from its last entry, and
would otherwise believe whatever a client sent.

## Settings

Unknown settings are errors.

| Setting | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8443` | address; other than loopback needs TLS or a proxy |
| `database_url_file` | | or the variable `DSF_DATABASE_URL` |
| `secret_key_file` | | required |
| `tls_cert_file`, `tls_key_file` | | both or neither |
| `tls_terminated_by_proxy` | `false` | see above |
| `dashboard_dir` | | built dashboard; empty serves the API only |
| `public_url` | | the address users open, for links in alerts |
| `allow_private_webhooks` | `false` | let webhooks reach private addresses and plain HTTP |
| `smtp` | | `host`, `port`, `from`, `username`, `password_file`, `tls` (`starttls`, `implicit`, or `none` to loopback only) |

## Users

| Role | May |
|---|---|
| viewer | read |
| analyst | also change incident status and acknowledge notifications |
| admin | also manage projects, agents, rules and policies, and read the audit log |
| owner | also add and disable users |

Each user changes their own password under **System Settings**. If one is lost:

```bash
dsf-server -config /etc/dsf/server.json set-password -email you@example.com
```

It reads the new password from standard input and ends that user's sessions.
Run it with the same secrets as `create-owner` above.

## Retention, backup, upgrade

- Events and incidents older than a project's retention are deleted hourly.
- Back up the database and `secret_key` together.
- The schema is migrated at start, or with `dsf-server migrate`. Migrations only
  go forward: back up before upgrading.
- Several server processes may share one database. Rate limits are then per
  process.

## Check

`GET /healthz` answers when the server and its database work.
See [troubleshooting](TROUBLESHOOTING.md).
