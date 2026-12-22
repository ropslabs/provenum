SHELL := /bin/bash
.DEFAULT_GOAL := build

BIN_DIR   := bin
TOOLS_DIR := $(BIN_DIR)/tools
BINARY    := $(BIN_DIR)/provenum
COLLECTOR := $(BIN_DIR)/provenum-collect
COLLECTORS_DIR := $(BIN_DIR)/collectors
COLLECTOR_ARCHES := amd64 arm64

GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT         := $(TOOLS_DIR)/golangci-lint-$(GOLANGCI_LINT_VERSION)

NFPM_VERSION := v2.49.0
NFPM         := $(TOOLS_DIR)/nfpm-$(NFPM_VERSION)
PACKAGES_DIR := $(BIN_DIR)/packages
DEB_ARCHES   ?= amd64 arm64
# The Maintainer field of the packages.
PACKAGE_MAINTAINER ?= ropsdrops <ropsdrops@proton.me>

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

VERSION_PKG := github.com/ropslabs/provenum/internal/version
LDFLAGS := -s -w \
	-X $(VERSION_PKG).Version=$(VERSION) \
	-X $(VERSION_PKG).Commit=$(COMMIT) \
	-X $(VERSION_PKG).Date=$(DATE)

# Debian version of the packages (see scripts/deb-version.sh).
DEB_VERSION ?= $(shell scripts/deb-version.sh '$(VERSION)')
# File times inside packages: the commit time, for reproducible builds.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || date +%s)

export CGO_ENABLED := 0

.PHONY: build
build: web ## Build the web UI (if present), provenum (server/CLI) and provenum-collect into ./bin
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/provenum
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(COLLECTOR) ./cmd/provenum-collect

.PHONY: collectors
collectors: ## Cross-build provenum-collect for every shipped arch into ./bin/collectors, with SHA256SUMS
	@mkdir -p $(COLLECTORS_DIR)
	for arch in $(COLLECTOR_ARCHES); do \
		GOOS=linux GOARCH=$$arch go build -trimpath -ldflags '$(LDFLAGS)' -o $(COLLECTORS_DIR)/provenum-collect-linux-$$arch ./cmd/provenum-collect || exit 1; \
	done
	cd $(COLLECTORS_DIR) && sha256sum provenum-collect-linux-* > SHA256SUMS

.PHONY: debs
debs: web collectors $(NFPM) ## Build .deb packages (provenum, provenum-collect) for DEB_ARCHES into ./bin/packages
	@test -n '$(DEB_VERSION)' || { echo "debs: no valid Debian version" >&2; exit 1; }
	@mkdir -p $(PACKAGES_DIR)
	@# Packages of earlier versions would sit next to the new ones.
	find $(PACKAGES_DIR) -maxdepth 1 -name '*.deb' -type f -delete
	for arch in $(DEB_ARCHES); do \
		GOOS=linux GOARCH=$$arch go build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN_DIR)/linux-$$arch/provenum ./cmd/provenum || exit 1; \
		for pkg in provenum provenum-collect; do \
			GOARCH=$$arch DEB_VERSION='$(DEB_VERSION)' PACKAGE_MAINTAINER='$(PACKAGE_MAINTAINER)' SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) \
				$(NFPM) package --config packaging/$$pkg.yaml --packager deb --target $(PACKAGES_DIR) || exit 1; \
		done; \
	done
	cd $(PACKAGES_DIR) && sha256sum *.deb > SHA256SUMS

# The test targets print one summary line when everything passed and only the
# failed tests with their output when not (tools/testreport). For the full
# output run go test yourself, e.g. go test -race -v ./internal/collect/...
TESTREPORT := go run ./tools/testreport

.PHONY: test
test: ## Run all tests with the race detector, then the web UI's tests
	@set -o pipefail && CGO_ENABLED=1 go test -race -json ./... | $(TESTREPORT) -name "go test"
	@$(MAKE) --no-print-directory web-test

.PHONY: web-test
web-test: ## Run the web UI's tests (node:test; skipped with a note without npm or web/node_modules)
	@if command -v npm >/dev/null 2>&1 && [ -d web/node_modules ]; then \
		sh scripts/web-test.sh; \
	else \
		echo "web-test: npm or web/node_modules missing; skipped (make web installs them)"; \
	fi

# Tests that start and stop the server or one of its background loops (scan
# schedule, matcher, feeds, HTTP shutdown). CI runs them five times, so that
# rare shutdown races (like the one fixed in #41) show up early.
LIFECYCLE_TESTS = ^(TestInitThenServe|TestServerRefusesPublicPlainHTTP|TestServeShutsDownGracefully|TestRunFollowsChanges|TestSchedule|TestStart|TestReselectAtStart)$$

.PHONY: test-lifecycle
test-lifecycle: ## Run the server start/stop tests five times with the race detector
	@set -o pipefail && CGO_ENABLED=1 go test -race -json -count=5 -run '$(LIFECYCLE_TESTS)' ./cmd/provenum ./internal/server/... \
		| $(TESTREPORT) -name "lifecycle tests"

.PHONY: check
check: ## Required before every commit: lint (incl. the integration tag), then tests with -race; stops at the first failure
	@$(MAKE) --no-print-directory lint
	@$(MAKE) --no-print-directory test
	@echo "check: ok"

.PHONY: hooks
hooks: ## Use the repository's git hooks (pre-commit runs make check)
	git config core.hooksPath .githooks

.PHONY: integration
integration: ## Run collectors, SSH modes, packages and the Ansible role in disposable containers (needs Docker)
	$(MAKE) --no-print-directory debs DEB_ARCHES=$(shell go env GOARCH)
	@set -o pipefail && go test -tags integration -json -count=1 -timeout 30m ./test/integration/... \
		| $(TESTREPORT) -name "integration tests"

FUZZTIME ?= 30s

.PHONY: fuzz
fuzz: ## Fuzz the parsers of untrusted input, FUZZTIME each (default 30s); seeds also run in make test
	go test ./internal/collect/deb822 -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/collect/deb822 -run '^$$' -fuzz '^FuzzParseRawMatchesParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/collect -run '^$$' -fuzz '^FuzzParseDpkgStatus$$' -fuzztime $(FUZZTIME)
	go test ./internal/collect -run '^$$' -fuzz '^FuzzParseOSRelease$$' -fuzztime $(FUZZTIME)
	go test ./internal/collect/lz4 -run '^$$' -fuzz '^FuzzRoundTrip$$' -fuzztime $(FUZZTIME)
	go test ./internal/collect/lz4 -run '^$$' -fuzz '^FuzzDecodeMatchesReference$$' -fuzztime $(FUZZTIME)
	go test ./internal/server/feeds/kev -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/server/feeds/debian -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/server/feeds/eol -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/server/feeds/securitysupport -run '^$$' -fuzz '^FuzzParseList$$' -fuzztime $(FUZZTIME)
	go test ./internal/server/feeds/epss -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/server/feeds/bundle -run '^$$' -fuzz '^FuzzRead$$' -fuzztime $(FUZZTIME)
	go test ./internal/server/feeds/ubuntu -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)

.PHONY: live-feeds
live-feeds: ## Sync every feed from its real source into a throwaway database (network; nothing stored)
	go test -tags livefeeds -run '^TestLiveFeeds$$' -v -timeout 30m ./internal/server/feeds

.PHONY: lint
lint: $(GOLANGCI_LINT) ## Run golangci-lint
	@printf 'lint: ' && $(GOLANGCI_LINT) run

.PHONY: vuln
vuln: ## Run govulncheck per binary (pinned as a Go tool in go.mod)
	@echo "== govulncheck: provenum-collect (runs on inventoried hosts)"
	go tool govulncheck ./cmd/provenum-collect
	@echo "== govulncheck: provenum (server and admin CLI)"
	go tool govulncheck ./cmd/provenum
	@echo "== govulncheck: all other packages (tests, tools)"
	go tool govulncheck ./...

.PHONY: schema
schema: ## Regenerate docs/schema/snapshot.v1.json from internal/model
	go generate ./internal/model

# The web UI is built into web/dist and embedded in provenum (web/embed.go).
# Without npm the build goes on without the UI (ADR 0003); the server then
# says so. npm ci and the build run only when their inputs changed.
WEB_SRC := $(shell find web/src web/public -type f 2>/dev/null) web/index.html web/package.json web/tsconfig.json web/vite.config.ts

.PHONY: web
web: ## Build the web UI into web/dist (skipped with a note when npm is missing)
	@if command -v npm >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory web/dist/index.html; \
	else \
		echo "web: npm not found; building provenum without the web UI"; \
	fi

web/node_modules/.package-lock.json: web/package-lock.json
	cd web && npm ci --no-fund --no-audit

web/dist/index.html: web/node_modules/.package-lock.json $(WEB_SRC)
	cd web && npm run build

.PHONY: run-server
DEV_DATA := $(CURDIR)/dev-data

# The database lives in dev-data/data, the master key next to it in dev-data:
# like on a server, never inside the data directory.
DEV_ENV := PROVENUM_DATA_DIR="$(DEV_DATA)/data" PROVENUM_MASTER_KEY_FILE="$(DEV_DATA)/master.key" \
	PROVENUM_COLLECTORS_DIR="$(CURDIR)/$(COLLECTORS_DIR)"

run-server: build collectors ## Run a local dev server on 127.0.0.1:8080 with ./dev-data (initialised on first run)
	@if [ ! -f "$(DEV_DATA)/data/provenum.db" ]; then \
		$(DEV_ENV) $(BINARY) init --master-key file --config /dev/null \
			--credentials-file "$(DEV_DATA)/init-credentials.txt"; \
	fi
	$(DEV_ENV) PROVENUM_LOG_LEVEL=debug $(BINARY) server --config /dev/null

.PHONY: docker docker-test
docker: ## Build the Docker image provenum:local for linux/amd64 (docs/docker.md)
	docker build --platform linux/amd64 --build-arg VERSION='$(VERSION)' --build-arg COMMIT='$(COMMIT)' \
		--build-arg DATE='$(DATE)' -t provenum:local .

docker-test: ## Test the image provenum:local with compose.yaml: init, restart, replaced container, half installations
	bash scripts/docker-test.sh

.PHONY: demo demo-down demo-clean
demo: build collectors ## Local demo: server on 127.0.0.1:8090 and three SSH targets in Docker (docs/demo.md)
	sh tools/demo/demo.sh up

demo-down: ## Stop the demo server and remove its containers; keep ./demo-data
	sh tools/demo/demo.sh down

demo-clean: ## Remove the demo completely: containers, images, host key volumes and ./demo-data
	sh tools/demo/demo.sh clean

.PHONY: tools
tools: $(GOLANGCI_LINT) $(NFPM) ## Install pinned dev tools into ./bin/tools (nothing outside the repo)

$(NFPM):
	@mkdir -p $(TOOLS_DIR)
	GOBIN=$(CURDIR)/$(TOOLS_DIR) CGO_ENABLED=0 go install github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_VERSION)
	mv $(TOOLS_DIR)/nfpm $(NFPM)

$(GOLANGCI_LINT):
	@mkdir -p $(TOOLS_DIR)
	GOBIN=$(CURDIR)/$(TOOLS_DIR) CGO_ENABLED=0 go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv $(TOOLS_DIR)/golangci-lint $(GOLANGCI_LINT)

.PHONY: clean
clean: ## Remove build output (keeps bin/tools)
	@# Fixed paths, no variables: an empty or overridden variable can never widen the removal.
	rm -rf bin/provenum bin/provenum-collect bin/collectors bin/packages bin/linux-*

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'
