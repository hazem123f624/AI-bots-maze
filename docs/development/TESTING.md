# Testing guide

## Commands

| Command | What it does |
|---|---|
| `make check` | format check, vet, build, tests with the race detector (needs a C compiler) |
| `make test-sdks` | the PHP, Node.js and Python SDK tests, then all of them and the examples against a real agent |
| `make dashboard` | install, type-check and build the dashboard |
| `make load` | server and agent load tests; see [performance](PERFORMANCE.md) |
| `make fuzz FUZZTIME=2m` | fuzz the parsers, inotify decoder, local API and server ingestion, that long each |
| `make cover` | coverage of the Go code, integration tests included |
| `make bench` | engine, queue and local API benchmarks |
| `make vuln` | known-vulnerability scan of the Go code (needs network access) |
| `make tidy-check` | `go.mod` and `go.sum` are tidy and verified |

## PostgreSQL

Server tests start a private PostgreSQL on a Unix socket and drop it afterwards.
They look for it in `DSF_PG_BIN`, `~/.local/pgsql-16` and
`/usr/lib/postgresql/*/bin`. `DSF_TEST_DATABASE_URL` uses a running server
instead, as a user that may create databases. **Without either they skip**: set
`DSF_REQUIRE_DATABASE=1` to make that a failure, as CI does.

## SDK and example dependencies

Run each once: `composer install` in `sdk/php` and `examples/laravel`, `npm ci`
in `examples/express`, and in `examples/fastapi`:

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

An example whose dependencies are missing is skipped, and says so with `-v`.

## Where the tests are

| Kind | Where |
|---|---|
| Unit | beside each package |
| Server API, tenancy, authorisation | `central/server` |
| Agent to alert, with the real binary | `tests/integration` |
| SDKs and examples against a real agent | `tests/compatibility` |
| Load | `tests/performance` |

The dashboard has no automated tests: its types are checked, and its pages were
tried by hand against a running server.
