GO ?= go
FUZZTIME ?= 30s

.PHONY: all check fmt fmt-check vet build agent server dashboard release test test-sdks load cover fuzz bench tidy-check vuln

all: check

check: fmt-check vet build test

fmt:
	gofmt -w agent central core decoys tests

fmt-check:
	@files="$$(gofmt -l agent central core decoys tests)" || exit 1; \
	if [ -n "$$files" ]; then echo "not gofmt-formatted:"; echo "$$files"; exit 1; fi

vet:
	$(GO) vet ./...

build:
	$(GO) build ./...

# A static binary for this platform, or for GOOS and GOARCH.
agent:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/ ./agent/cmd/dsf-agent

server:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/ ./central/cmd/dsf-server

# Type-checks and builds the dashboard into dashboard/dist.
dashboard:
	cd dashboard && npm ci --ignore-scripts --no-audit --no-fund && npm run typecheck && npm run build

# Archives for each platform in dist/. Publishes nothing.
release:
	GO="$(GO)" ./scripts/release.sh

# The race detector needs cgo and a C compiler.
test:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

# The SDKs' own tests, then all of them against a real agent. Needs their
# dependencies (see docs/development/TESTING.md).
test-sdks:
	cd sdk/php && vendor/bin/phpunit
	cd sdk/nodejs && npm test
	cd sdk/python && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t .
	$(GO) test -count=1 -v ./tests/compatibility

# Load tests of the server and the agent; they need PostgreSQL and take a while.
load:
	DSF_LOAD=1 $(GO) test -count=1 -v -timeout=30m ./tests/performance

cover:
	$(GO) test -count=1 -coverpkg=./agent/...,./central/...,./core/...,./decoys/... -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out

fuzz:
	$(GO) test -run='^$$' -fuzz=FuzzParse -fuzztime=$(FUZZTIME) ./core/contracts
	$(GO) test -run='^$$' -fuzz=FuzzParse -fuzztime=$(FUZZTIME) ./decoys/manifests
	$(GO) test -run='^$$' -fuzz=FuzzParseBlueprint -fuzztime=$(FUZZTIME) ./decoys/engine
	$(GO) test -run='^$$' -fuzz=FuzzInotifyBuffer -fuzztime=$(FUZZTIME) ./agent/filesystem
	$(GO) test -run='^$$' -fuzz=FuzzLocalAPI -fuzztime=$(FUZZTIME) ./agent/daemon
	$(GO) test -run='^$$' -fuzz=FuzzIngest -parallel=2 -fuzztime=$(FUZZTIME) ./central/server

bench:
	$(GO) test -run='^$$' -bench=. -benchmem ./core/events ./agent/storage ./agent/daemon

tidy-check:
	$(GO) mod tidy -diff
	$(GO) mod verify

# Requires network access to fetch the scanner and its vulnerability database.
vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...
