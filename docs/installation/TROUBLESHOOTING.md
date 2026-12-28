# Troubleshooting

Agent problems are listed in the [agent guide](LOCAL_AGENT.md#troubleshooting).

## Server

| Symptom | Cause |
|---|---|
| `config: serving a non-loopback address needs TLS` | Add the certificate settings, or `tls_terminated_by_proxy` behind a proxy. |
| `others may write it` | A secret file is writable by group or others: `chmod 600`. |
| `secret_key_file must hold 64 hexadecimal characters` | Create it with `dsf-server keygen`. |
| Sign-in succeeds but the next page says signed out | The session cookie is `Secure`: open the site over `https` (or `http://127.0.0.1`). |
| `403` on every change from your own script | Send the header `X-DSF-CSRF: 1`. |
| `429` | A rate limit; wait for the time in `Retry-After`. |
| Events arrive but no incident opens | One decoy touched once scores below the threshold. See the project's policy under **System Settings**. |
| An agent shows offline | No heartbeat for 3 minutes. Run `dsf-agent status` on its host. |
| A notification says `failed` | Its row under **Alert Rules** gives the reason. Private addresses are refused unless `allow_private_webhooks`. |
| Alert destinations cannot be read | `secret_key` differs from the one that stored them. |

## Docker

| Symptom | Cause |
|---|---|
| `secrets/... no such file` | Run `./scripts/docker-secrets.sh` first. |
| The browser warns about the certificate | It is self-signed: replace `secrets/tls_cert` and `secrets/tls_key`. |
