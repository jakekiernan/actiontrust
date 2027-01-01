# actiontrust Makefile. Collectors and rules land after milestone 0.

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

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:" && gofmt -l . && exit 1)

lint:
	$(GOLANGCI) run ./...

vuln:
	GOTOOLCHAIN=go1.26.0 $(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# Offline demo placeholder. Milestone 0 has no collectors or fixtures yet.
# Later this target must run with no network and no cloud credentials.
demo: build
	@echo "demo: milestone 0 skeleton only; offline fixture scan is not implemented yet"
	@$(BIN) --help

tidy:
	$(GO) mod tidy

tools:
	@echo "Install golangci-lint $(GOLANGCI_VERSION) from https://golangci-lint.run/docs/welcome/install/"
	@echo "govulncheck is run via: make vuln"

clean:
	rm -rf $(BIN_DIR) coverage.out coverage.html
