GO_TARGETS := check clean coverage format install install-dev lint test vuln

.PHONY: all build check clean clippy deny doc format fuzz help install-dev install-prek links lint msrv package prek print-msrv test version
.PHONY: $(addprefix go-,$(GO_TARGETS))
.DEFAULT_GOAL := help

# Keep CARGO_DENY_VERSION in sync with .github/workflows/ci.yml.
CARGO_DENY_VERSION := 0.22.3
# Keep CARGO_FUZZ_VERSION in sync with .github/workflows/fuzz.yml.
CARGO_FUZZ_VERSION := 0.13.2
PREK_VERSION := 0.6.2

# The minimum Rust version comes from the root Cargo.toml. `make msrv MSRV=stable`
# checks with a different toolchain.
MSRV ?= $(shell sed -n 's/^rust-version = "\(.*\)"$$/\1/p' Cargo.toml)

# The fuzz target and its run time in seconds: `make fuzz TARGET=acse SECONDS=600`.
TARGET := dissect
SECONDS := 60

# Define a helper for checking command existence
check-command = @if ! command -v $(1) > /dev/null; then \
		echo "Error: '$(1)' not found. $(2)"; \
		exit 1; \
	fi

help:
	@echo "Available targets:"
	@echo ""
	@echo "Development:"
	@echo "  all          - Run every check (lint, test, doc, deny, package)"
	@echo "  build        - Build the workspace"
	@echo "  check        - Run the prek hooks and show a diff on failure (for CI)"
	@echo "  clippy       - Lint the Rust code (cargo lint and cargo lint-core)"
	@echo "  deny         - Check licenses, advisories, bans, and sources of the dependencies"
	@echo "  doc          - Build the API documentation"
	@echo "  format       - Format the Rust code"
	@echo "  fuzz         - Run one fuzz target (TARGET=$(TARGET), SECONDS=$(SECONDS), needs cargo-fuzz)"
	@echo "  links        - Check the links in the documents (needs lychee, sends a request to each site)"
	@echo "  lint         - Run the prek hooks and cargo lint-core, and fix issues (formatting, linting, etc)"
	@echo "  msrv         - Check the workspace with the minimum Rust version ($(MSRV))"
	@echo "  package      - Build the tase2 package, and check that it has the license"
	@echo "  prek         - Run only the prek hooks of 'lint'"
	@echo "  test         - Run the Rust tests (cargo test-all), and the Go tests if Go is installed"
	@echo ""
	@echo "Go module (each target runs the same target of go/Makefile):"
	@echo "  go-check     - Run golangci-lint and change no file"
	@echo "  go-clean     - Remove the Go test cache, the golangci-lint cache, and coverage.out"
	@echo "  go-coverage  - Run the Go tests and show the total coverage"
	@echo "  go-format    - Format the Go code"
	@echo "  go-install   - Tidy go.mod and go.sum"
	@echo "  go-install-dev - Install the pinned golangci-lint"
	@echo "  go-lint      - Run golangci-lint and fix issues"
	@echo "  go-test      - Run the Go tests with the race detector"
	@echo "  go-vuln      - Check the Go module for known vulnerabilities"
	@echo ""
	@echo "Installation:"
	@echo "  install-dev  - Install the development tools and the Git hooks"
	@echo "  install-prek - Install prek $(PREK_VERSION) in ~/.local/bin"
	@echo ""
	@echo "Cleanup:"
	@echo "  clean        - Remove the build output, the Go test cache, and the golangci-lint cache"
	@echo ""
	@echo "Help:"
	@echo "  help         - Show this help message"
	@echo "  print-msrv   - Print the minimum Rust version"
	@echo "  version      - Show versions of installed tools"

all: lint test doc deny package

build:
	cargo build --workspace --all-features --locked

# prek runs all formatters and linters. `check` shows the diff if a hook changes
# a file. CI runs `check` without Clippy, because ci.yml runs Clippy.
check:
	$(call check-command,prek,Please install prek (run 'make install-dev' or see https://prek.j178.dev/installation/))
	prek run --all-files --show-diff-on-failure

# The lychee hook runs only at the manual stage, so `make lint` does not run it.
links:
	$(call check-command,prek,Please install prek (run 'make install-dev' or see https://prek.j178.dev/installation/))
	$(call check-command,lychee,Please install lychee (https://lychee.cli.rs))
	prek run --all-files --hook-stage manual lychee

# No hook runs `cargo lint-core`. CI runs it in ci.yml, so `check` does not.
lint: prek
	cargo lint-core

prek:
	$(call check-command,prek,Please install prek (run 'make install-dev' or see https://prek.j178.dev/installation/))
	prek run --all-files

format:
	cargo fmt --all

# fuzz/rust-toolchain.toml selects the toolchain, so the command has no `+nightly`.
# An input that takes more than 10 seconds counts as a crash.
fuzz:
	$(call check-command,cargo-fuzz,Please install cargo-fuzz (run 'cargo install --locked cargo-fuzz@$(CARGO_FUZZ_VERSION)'))
	cd fuzz && mkdir -p corpus/$(TARGET) && \
		cargo fuzz run $(TARGET) corpus/$(TARGET) seeds/$(TARGET) -- -max_total_time=$(SECONDS) -timeout=10

# The aliases `lint`, `lint-core`, and `test-all` are in .cargo/config.toml.
clippy:
	cargo lint
	cargo lint-core

test:
	cargo test-all
	@if command -v go > /dev/null; then $(MAKE) -C go test; else echo "Go is not installed: skipped the Go tests"; fi

# Each go-<name> target runs <name> in go/Makefile.
$(addprefix go-,$(GO_TARGETS)): go-%:
	@$(MAKE) -C go $*

doc:
	RUSTDOCFLAGS="--deny warnings" cargo doc --workspace --all-features --no-deps --locked

deny:
	$(call check-command,cargo-deny,Please install cargo-deny (run 'make install-dev' or see https://embarkstudios.github.io/cargo-deny/))
	cargo deny --all-features --locked check
	cargo deny --manifest-path fuzz/Cargo.toml --all-features --locked check

# --allow-dirty: `make all` runs before the commit. CI has a clean checkout.
# Cargo warns that the two files of tests/ are not in the package. That is correct:
# capture_replay.rs reads the reference capture, which is outside the package, and
# report_allocations.rs is a test for the developers of the crate only.
package:
	cargo package -p tase2 --locked --allow-dirty
	cargo package -p tase2 --locked --allow-dirty --list | grep -qx LICENSE

msrv:
	$(call check-command,rustup,Please install rustup (https://rustup.rs))
	cargo +$(MSRV) check --workspace --all-features --locked

print-msrv:
	@echo "$(MSRV)"

install-dev:
	$(call check-command,rustup,Please install rustup (https://rustup.rs))
	rustup toolchain install
	@if ! command -v prek > /dev/null; then $(MAKE) install-prek; fi
	@if ! command -v cargo-deny > /dev/null; then \
		cargo install --locked cargo-deny --version $(CARGO_DENY_VERSION); \
	fi
	PATH="$$HOME/.local/bin:$$PATH" prek install
	@if command -v go > /dev/null; then $(MAKE) -C go install-dev; else echo "Go is not installed: skipped the Go tools"; fi

install-prek:
	script="$$(curl --proto '=https' --tlsv1.2 -LsSf https://github.com/j178/prek/releases/download/v$(PREK_VERSION)/prek-installer.sh)" && \
		printf '%s\n' "$$script" | PREK_INSTALL_DIR="$$HOME/.local/bin" sh

clean:
	cargo clean
	cargo clean --manifest-path fuzz/Cargo.toml
	@if command -v go > /dev/null; then $(MAKE) -C go clean; fi

version:
	@echo "Tools Versions:"
	@echo "----------------------------------------------------------------"
	@printf "Rust:       " && (rustc --version 2>/dev/null || echo "Not installed")
	@printf "Cargo:      " && (cargo --version 2>/dev/null || echo "Not installed")
	@printf "Clippy:     " && (cargo clippy --version 2>/dev/null || echo "Not installed")
	@printf "cargo-deny: " && (cargo-deny --version 2>/dev/null || echo "Not installed")
	@printf "prek:       " && (prek --version 2>/dev/null || echo "Not installed")
	@printf "Go:         " && (go version 2>/dev/null || echo "Not installed")
	@printf "golangci:   " && (golangci-lint version --short 2>/dev/null || echo "Not installed")
	@printf "Python:     " && (python3 --version 2>/dev/null || echo "Not installed")
