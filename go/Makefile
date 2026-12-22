.PHONY: all check clean coverage format help install install-dev lint lint-clean test vuln
.DEFAULT_GOAL := help

# Keep GOLANGCI_LINT_VERSION in sync with the golangci-lint hooks in prek.toml.
GOLANGCI_LINT_VERSION := v2.15.0
GOVULNCHECK_VERSION   := v1.10.0

# Define a helper for checking command existence
check-command = @if ! command -v $(1) > /dev/null; then \
		echo "Error: '$(1)' not found. $(2)"; \
		exit 1; \
	fi

INSTALL_HINT_GO   := Please install Go 1.27+ (https://go.dev/doc/install)
INSTALL_HINT_LINT := Please run 'make install-dev' to install it, or ensure it is in your PATH.

GOBIN         ?= $(shell go env GOPATH)/bin
# Use golangci-lint from PATH if available (e.g. CI), otherwise use local install
GOLANGCI_LINT ?= $(shell command -v golangci-lint 2> /dev/null || echo $(GOBIN)/golangci-lint)

help:
	@echo "Available targets:"
	@echo ""
	@echo "Development:"
	@echo "  all          - Run format, lint, and test"
	@echo "  check        - Run golangci-lint and change no file (for CI)"
	@echo "  format       - Format the code with golangci-lint"
	@echo "  lint         - Run golangci-lint and fix issues"
	@echo "  test         - Run the tests with the race detector (V=1 for verbose output)"
	@echo "  coverage     - Run the tests and show the total coverage"
	@echo "  vuln         - Check the module for known vulnerabilities (govulncheck)"
	@echo ""
	@echo "Installation:"
	@echo "  install      - Tidy go.mod and go.sum"
	@echo "  install-dev  - Install golangci-lint $(GOLANGCI_LINT_VERSION) in $(GOBIN)"
	@echo ""
	@echo "Cleanup:"
	@echo "  clean        - Remove the test cache, the lint cache, and coverage.out"
	@echo "  lint-clean   - Remove the golangci-lint cache"

all: format lint test

check:
	$(call check-command,$(GOLANGCI_LINT),$(INSTALL_HINT_LINT))
	$(GOLANGCI_LINT) run -c .golangci.yml

install:
	$(call check-command,go,$(INSTALL_HINT_GO))
	go mod tidy

# prek runs golangci-lint from its own pinned install (see prek.toml) and does
# not put it on PATH. An editor uses this install. The targets of this file use
# it when no golangci-lint is on PATH.
install-dev:
	$(call check-command,go,$(INSTALL_HINT_GO))
	$(call check-command,curl,Please install curl.)
	script="$$(curl --proto '=https' --tlsv1.2 -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/$(GOLANGCI_LINT_VERSION)/install.sh)" && \
		printf '%s\n' "$$script" | sh -s -- -b $(GOBIN) $(GOLANGCI_LINT_VERSION)

format:
	$(call check-command,$(GOLANGCI_LINT),$(INSTALL_HINT_LINT))
	$(GOLANGCI_LINT) fmt -c .golangci.yml

lint:
	$(call check-command,$(GOLANGCI_LINT),$(INSTALL_HINT_LINT))
	$(GOLANGCI_LINT) run -c .golangci.yml --fix

lint-clean:
	$(call check-command,$(GOLANGCI_LINT),$(INSTALL_HINT_LINT))
	$(GOLANGCI_LINT) cache clean

# A shuffled test order shows tests that depend on each other. A package that
# fails prints the -test.shuffle seed to run it again with.
test:
	$(call check-command,go,$(INSTALL_HINT_GO))
	go test $(if $(V),-v) -race -shuffle=on $(if $(COVERPROFILE),-coverprofile=$(COVERPROFILE)) ./...

coverage:
	$(MAKE) test COVERPROFILE=coverage.out
	go tool cover -func=coverage.out | tail -n 1

vuln:
	$(call check-command,go,$(INSTALL_HINT_GO))
	GOFLAGS=-mod=mod go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

clean:
	$(call check-command,go,$(INSTALL_HINT_GO))
	@if command -v $(GOLANGCI_LINT) > /dev/null; then $(GOLANGCI_LINT) cache clean; fi
	go clean -testcache
	rm -f coverage.out
