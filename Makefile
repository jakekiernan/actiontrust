# actiontrust Makefile.

BIN_DIR     := bin
BIN         := $(BIN_DIR)/actiontrust
GO          ?= go
GOLANGCI    ?= golangci-lint
GOLANGCI_VERSION ?= v2.16.0
GOVULNCHECK_VERSION ?= v1.11.0

.PHONY: all build test cover lint fmt fmt-check vet vuln demo tidy clean tools

all: fmt-check vet test build

build:
	mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -o $(BIN) ./cmd/actiontrust

test:
	$(GO) test ./...

cover:
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out
	$(GO) tool cover -html=coverage.out -o coverage.html

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:" && gofmt -l . && exit 1)

lint:
	$(GOLANGCI) run ./...

vuln:
	GOTOOLCHAIN=go1.26.12 $(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Offline fixture demo. No network and no cloud credentials.
demo: build
	-$(BIN) scan --plan testdata/fixtures/terraform/plan-json/vulnerable-legacy-wildcard.json --github-dir testdata/fixtures/scenarios/weak-environment-admin-role/github
	@echo
	$(BIN) scan --plan testdata/fixtures/terraform/plan-json/well-scoped-immutable.json --github-dir testdata/fixtures/scenarios/well-scoped-immutable/github

tidy:
	$(GO) mod tidy

tools:
	@echo "Install golangci-lint $(GOLANGCI_VERSION) from https://golangci-lint.run/docs/welcome/install/"
	@echo "govulncheck is run via: make vuln"

clean:
	rm -rf $(BIN_DIR) coverage.out coverage.html
