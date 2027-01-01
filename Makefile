# actiontrust Makefile. Collectors and rules land after milestone 0.

MODULE      := github.com/jakekiernan/actiontrust
BIN_DIR     := bin
BIN         := $(BIN_DIR)/actiontrust
GO          ?= go
GOLANGCI    ?= golangci-lint
GOLANGCI_VERSION ?= v2.16.0

.PHONY: all build test lint fmt vet demo tidy clean tools

all: vet test build

build:
	mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -o $(BIN) ./cmd/actiontrust

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

lint:
	$(GOLANGCI) run ./...

# Offline demo placeholder. Milestone 0 has no collectors or fixtures yet.
# Later this target must run with no network and no cloud credentials.
demo: build
	@echo "demo: milestone 0 skeleton only; offline fixture scan is not implemented yet"
	@$(BIN) --help

tidy:
	$(GO) mod tidy

tools:
	@echo "Install golangci-lint $(GOLANGCI_VERSION) from https://golangci-lint.run/docs/welcome/install/"

clean:
	rm -rf $(BIN_DIR) coverage.out
