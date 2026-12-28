# Deception Security Framework (DSF)

DSF detects reconnaissance and misuse by watching interactions with synthetic
decoy files and canary credentials in environments you own or are authorised to
protect.

**Status: release candidate 1.0.0-rc.1.** Agent, SDKs, central server and
dashboard exist and are tested on Linux. It has had no independent security
audit, the Docker files and CI have not been run, and it has not been used in
production. Do not rely on it as your only protection.

## What exists

- **Local Agent** ([guide](docs/installation/LOCAL_AGENT.md)): durable bounded
  queue, file watching, local API, offline operation and delivery over TLS
- Decoy engine ([guide](docs/installation/DECOY_ENGINE.md)): environment,
  credential, database, cloud, configuration and archive decoys, linked into a
  maze, inside one confined directory
- Canary credentials that are recognised when somebody uses them
- **SDKs** for PHP, Node.js/TypeScript and Python
  ([guide](docs/integrations/SDKS.md), [examples](examples/README.md))
- **Central server** ([guide](docs/installation/SERVER.md)): projects, users and
  roles, ingestion, correlation, explained risk scores, incidents, alerts by
  email, Slack, Discord and signed webhooks, audit log
- **Dashboard** in React
- Event contract 1.0 ([reference](docs/api/EVENT_SCHEMA.md)), strict validation,
  redaction

## Try it

Starting a project? Follow [Use DSF in a new project](docs/installation/NEW_PROJECT.md),
step by step.

The quickest way to the server and dashboard is
[Docker Compose](docs/installation/SERVER.md#with-docker-compose). Then enrol an
agent from the dashboard's **Agents** page and create decoys on that host:

```bash
bin/dsf-agent decoys create -config dsf.json
```

## Build and test

Go 1.26.12 or newer, `make`, a C compiler for the race detector, PostgreSQL 16 for
the server tests, Node.js 22 for the dashboard.

```bash
make check
```

```bash
make agent server dashboard
```

The [testing guide](docs/development/TESTING.md) lists the rest.

## Documentation

- Install: [server](docs/installation/SERVER.md),
  [agent](docs/installation/LOCAL_AGENT.md),
  [decoys](docs/installation/DECOY_ENGINE.md),
  [SDKs](docs/integrations/SDKS.md),
  [troubleshooting](docs/installation/TROUBLESHOOTING.md)
- Interfaces: [server API](docs/api/openapi.json) (OpenAPI 3.1),
  [agent API](docs/api/AGENT_API.md), [events](docs/api/EVENT_SCHEMA.md)
- Design: [architecture](docs/architecture/ARCHITECTURE.md),
  [database](docs/architecture/DATABASE.md),
  [decisions](docs/architecture/DECISIONS.md),
  [plan and acceptance](docs/architecture/IMPLEMENTATION_PLAN.md)
- Security: [threat model](docs/security/THREAT_MODEL.md),
  [requirements](docs/security/SECURITY_REQUIREMENTS.md),
  [review](docs/security/SECURITY_REVIEW.md)
- [Testing](docs/development/TESTING.md),
  [performance](docs/development/PERFORMANCE.md),
  [contributing](CONTRIBUTING.md)

The licence is not yet chosen: [LICENSE](LICENSE) reserves all rights.
