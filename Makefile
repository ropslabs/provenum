SHELL := /bin/bash
.DEFAULT_GOAL := build

BIN_DIR   := bin
TOOLS_DIR := $(BIN_DIR)/tools
BINARY    := $(BIN_DIR)/provenum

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
build: web ## Build the web UI (if present) and the provenum binary into ./bin
	go build -trimpath -ldflags '$(LDFLAGS)' -o $(BINARY) ./cmd/provenum

.PHONY: test
test: ## Run all tests with the race detector
	CGO_ENABLED=1 go test -race ./...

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
vuln: ## Run govulncheck (pinned as a Go tool in go.mod)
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
run-server: build ## Run a local dev server with ./dev.db
	@echo "run-server: 'provenum server' lands in milestone M2 (see docs/ROADMAP.md)" >&2
	@exit 1

.PHONY: tools
tools: $(GOLANGCI_LINT) ## Install pinned dev tools into ./bin/tools (nothing outside the repo)

$(GOLANGCI_LINT):
	@mkdir -p $(TOOLS_DIR)
	GOBIN=$(CURDIR)/$(TOOLS_DIR) CGO_ENABLED=0 go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv $(TOOLS_DIR)/golangci-lint $(GOLANGCI_LINT)

.PHONY: clean
clean: ## Remove build output
	rm -rf $(BINARY)

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'
