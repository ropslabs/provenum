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

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

VERSION_PKG := github.com/ropslabs/provenum/internal/version
LDFLAGS := -s -w \
	-X $(VERSION_PKG).Version=$(VERSION) \
	-X $(VERSION_PKG).Commit=$(COMMIT) \
	-X $(VERSION_PKG).Date=$(DATE)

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

.PHONY: test
test: ## Run all tests with the race detector
	CGO_ENABLED=1 go test -race ./...

.PHONY: check
check: ## Required before every commit: lint (incl. the integration tag), then tests with -race; stops at the first failure
	$(MAKE) --no-print-directory lint
	$(MAKE) --no-print-directory test
	@echo "check: ok"

.PHONY: hooks
hooks: ## Use the repository's git hooks (pre-commit runs make check)
	git config core.hooksPath .githooks

.PHONY: integration
integration: ## Run collectors inside disposable distro containers (needs Docker)
	go test -tags integration -count=1 ./test/integration/...

FUZZTIME ?= 30s

.PHONY: fuzz
fuzz: ## Fuzz the parsers of untrusted input, FUZZTIME each (default 30s); seeds also run in make test
	go test ./internal/collect/deb822 -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/collect/deb822 -run '^$$' -fuzz '^FuzzParseRawMatchesParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/collect -run '^$$' -fuzz '^FuzzParseDpkgStatus$$' -fuzztime $(FUZZTIME)
	go test ./internal/collect -run '^$$' -fuzz '^FuzzParseOSRelease$$' -fuzztime $(FUZZTIME)

.PHONY: lint
lint: $(GOLANGCI_LINT) ## Run golangci-lint
	$(GOLANGCI_LINT) run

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

.PHONY: web
web: ## Build the frontend (no-op until web/package.json exists)
	@if [ -f web/package.json ]; then \
		cd web && npm ci && npm run build; \
	else \
		echo "web: no frontend yet (web/package.json missing), skipping"; \
	fi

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

.PHONY: tools
tools: $(GOLANGCI_LINT) ## Install pinned dev tools into ./bin/tools (nothing outside the repo)

$(GOLANGCI_LINT):
	@mkdir -p $(TOOLS_DIR)
	GOBIN=$(CURDIR)/$(TOOLS_DIR) CGO_ENABLED=0 go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv $(TOOLS_DIR)/golangci-lint $(GOLANGCI_LINT)

.PHONY: clean
clean: ## Remove build output
	rm -rf $(BINARY) $(COLLECTOR) $(COLLECTORS_DIR)

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'
