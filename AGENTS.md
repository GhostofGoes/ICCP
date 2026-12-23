# AGENTS.md

Instructions for AI agents that change this repository. [CONTRIBUTING.md](CONTRIBUTING.md) also applies to you. Read it first. `AGENTS.md` is the only instruction file: do not add a `CLAUDE.md`.

## Status

Milestone 1 of the [plans](docs/plans/README.md) is complete: the `tase2` crate decodes and encodes the five layers below MMS. Part A of milestone 2 is also complete: the crate decodes and encodes the MMS PDUs. It has no association and no network I/O yet. [`docs/design.md`](docs/design.md) is the design, and [`docs/decisions.md`](docs/decisions.md) records the decisions of the maintainer. If neither file covers a point, do not settle the point in code or configuration without the maintainer's approval.

`go/doc.go` is a placeholder package for the Go tools.

## Rules

- This repository is public. A new file must not contain credentials, internal host names, or text from the IEC or ISO standards.
- Data from real systems enters only through the capture record in [`testdata/captures/`](testdata/captures/README.md), and only the maintainer adds a capture.
- When you read another ICCP or MMS implementation for research, record facts about its behavior with a link. Do not carry its code or structure into this repository.
- Do not publish packages, create releases, or change the configuration of the repository on GitHub.
- Do not edit `CHANGELOG.md`, and do not merge the release pull request. The release tool writes the changelog from the commit subjects.
- The maintainer commits directly to `main` or to branches when relevant. Contributors use a branch in a fork.

## Checks

- Run `make all` before you report that a change is complete. `make msrv` can need a second toolchain, so CI is its usual check.
- `make lint` changes files: the hooks fix whitespace, Markdown, TOML, workflows, and the Rust and Go formatting. Review the diff.
- During a plain `git commit`, the Git hook adds the whitespace, Markdown, TOML, Rust, and Go formatting fixes to the commit. `git commit -a`, a commit of named paths, and a commit that completes a merge do not get them. The zizmor fixes stay in the working tree, and the commit stops.
- prek checks only files that Git tracks. Run `prek run --files <path>` for a new file that is not staged yet.
- Run rumdl, codespell, hadolint, lychee, and the EditorConfig checker through prek. Their configuration is in the hook arguments in `prek.toml`, so a direct run of the tool gives other results.
- tombi formats and lints the TOML files, with its configuration in `.config/tombi.toml`. It puts the keys of a `Cargo.toml` in the order of the Cargo schema, so do not order them by hand. Its hooks download JSON Schemas from schemastore.org.
- The Go hooks are in `go/prek.toml`. prek finds that file from the root and runs its hooks in `go/`.
- `make links` sends a request to each site that the documents link to. Do not run it unless the maintainer asks for it.
- Make is often not installed on Windows. A command that CI runs on every platform must be a Cargo alias in `.cargo/config.toml`, and the Makefile must call that alias.

## Files to change together

- The `cargo-deny` version is in the `Makefile` and in `.github/workflows/ci.yml`.
- The `cargo-fuzz` version is in the `Makefile` and in `.github/workflows/fuzz.yml`.
- The names of the fuzz targets are in `fuzz/Cargo.toml` and in the matrix of `.github/workflows/fuzz.yml`. Each target also has a folder in `fuzz/seeds/`.
- The minimum Rust version is in the root `Cargo.toml`, `README.md`, `docs/design.md`, and `crates/tase2/src/lib.rs`. A new minimum also needs a new row in `docs/decisions.md`.
- The status of a `Deviation` is in `docs/evidence.md` and in the documentation of its module in `crates/tase2/src/`. A new variant needs a row in `docs/evidence.md`.
- The list of supported platforms is in `README.md`, `.cargo/deny.toml`, and the test matrix in `.github/workflows/ci.yml`.
- The commit types are in `prek.toml`, `.github/workflows/commits.yml`, `CONTRIBUTING.md`, and the parsers of `releasaurus.toml`.
- The crates of the workspace are in `crates/`. Each one except `tase2` must also be in the `sub_packages` key of `releasaurus.toml`. The file does not have that key now, because `tase2` is the only crate and the package has the same name.
- The Go version is in `go/go.mod`, `prek.toml`, `go/prek.toml`, `go/Makefile`, and `.devcontainer/devcontainer.json`. It is also in `CONTRIBUTING.md`, `docs/design.md`, and `GO_VERSION` in `ci.yml` and `lint.yml`. A new minimum also needs a new row in `docs/decisions.md`.
- The golangci-lint version is in `go/prek.toml` and `go/Makefile`.
- A new job in `ci.yml` must also be in the `needs` list of `ci-ok`.
