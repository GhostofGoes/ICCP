# Contributing to tase2

Thank you for your interest in contributing to tase2! This guide explains how to set up the project and submit a change.

The project is in early development, and the first of seven milestones is complete. The crate decodes the layers up to MMS, and it has no association and no network I/O yet. Read the [Contribution Policy](#contribution-policy) before you write code.

When you take part, you agree to follow the [Code of Conduct](.github/CODE_OF_CONDUCT.md). To report a security problem, do not open an issue. Follow [SECURITY.md](.github/SECURITY.md).

## Table of Contents

- [Contribution Policy](#contribution-policy)
- [Sources](#sources)
- [Getting Started](#getting-started)
- [Submitting Code](#submitting-code)
- [Rust Code](#rust-code)
- [Fuzzing](#fuzzing)
- [Go Code](#go-code)
- [GitHub Actions Workflows](#github-actions-workflows)
- [Releases](#releases)
- [License](#license)

## Contribution Policy

The maintainer writes most of this project. An outside contribution must be essential and of high quality.

- Open an [issue](https://github.com/GhostofGoes/ICCP/issues) first. Wait for the maintainer to agree to the change before you write code.
- A pull request without an agreed issue can be closed without a review.
- Keep each pull request to one complete change, with tests and documentation.
- You must understand each line that you submit, and you must be able to explain it.

Bug reports are welcome at any time. Include the steps that reproduce the bug, the log output, and the product and version of each peer.

### AI Policy

AI-assisted contributions are allowed. They must meet these requirements:

- Each commit that an AI wrote, in part or in full, has a `Co-Authored-By` trailer that names the AI.
- The pull request description states that an AI wrote part or all of the change.
- You reviewed each changed line before you opened the pull request.
- You wrote the pull request description and your replies to review comments in your own words.

The maintainer closes a pull request that does not meet these requirements. The maintainer also closes bulk changes that no person reviewed, and can block the account that sent them.

## Sources

This is an independent implementation, and the repository is public. Each contribution must follow these rules:

- Do not copy or translate code from other projects.
- Do not add text, tables, or figures from the IEC or ISO standards. Cite the standard and the clause instead.
- Do not add packet captures, configurations, host names, or addresses from real systems. The maintainer adds each reference capture in [`testdata/captures/`](testdata/captures/README.md), with a record of its source and its license.
- Do not add proprietary or sensitive information.

## Getting Started

1. Install [rustup](https://rustup.rs). It installs the Rust version in [`rust-toolchain.toml`](rust-toolchain.toml) the first time that you run `cargo`. For work on the Go module, also install [Go](https://go.dev/doc/install) 1.27 or later.

2. Fork the repository, then clone your fork:

    ```bash
    git clone https://github.com/<your-username>/ICCP.git
    ```

3. Install the development tools and the Git hooks:

    ```bash
    make install-dev
    ```

   If this command installed prek, restart your shell. The program is in `~/.local/bin`, and that folder must be on your `PATH`.

4. Run every check:

    ```bash
    make all
    ```

Run `make help` to see the other targets.

On Windows, install [prek](https://prek.j178.dev/installation/) and [cargo-deny](https://embarkstudios.github.io/cargo-deny/), then use these commands. They do not need Make:

| Task | Command |
| --- | --- |
| Install the Git hooks | `prek install` |
| Run all formatters and linters | `prek run --all-files` |
| Run Clippy | `cargo lint` |
| Run Clippy on the protocol crate with no features | `cargo lint-core` |
| Run the Rust tests | `cargo test-all` |
| Run the Go tests | `go -C go test ./...` |
| Check the dependencies | `cargo deny check` |
| Check the dependencies of the fuzz targets | `cargo deny --manifest-path fuzz/Cargo.toml --all-features --locked check` |

### Development Container

The repository has a [development container](https://containers.dev/) with the tools that `make all` needs. It does not have lychee, which only `make links` needs. To use the container, install Docker and the Dev Containers extension of VS Code, then run the command `Dev Containers: Reopen in Container`. The first start builds the image and installs the tools, which takes several minutes. When it is complete, run `make all` in the container terminal.

If your network inspects TLS, first put its root CA certificate in `.devcontainer/` as a PEM file with the extension `.crt`. Git ignores that file.

## Submitting Code

1. **Create a Branch**: Give the branch a short, descriptive name. A [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) type at the start helps, for example `feat-add-tpkt-decoder`. Branch names must not contain `/`. The Git hook tests only the characters: it permits letters, digits, `-`, and `_`.

2. **Make Your Changes**: Include tests for new logic. A bug fix needs a test that fails without the fix.

3. **Commit Your Changes**: Write the commit message in Conventional Commits notation, for example `fix(cotp): reject a TPDU that is too short`. The types for code are `feat`, `fix`, `perf`, `refactor`, `style`, and `test`. The other types are `docs`, `build`, `ci`, `chore`, and `revert`. The release tool writes the changelog from the commit subjects, so write a subject that a user can understand. Do not edit `CHANGELOG.md`.

4. **Run the Checks**: Run `make all`. The Git hook also runs the formatters on each commit. For a plain `git commit`, it adds their fixes to that commit. To check the links in the documents, install [lychee](https://lychee.cli.rs) and run `make links`.

5. **Open a Pull Request**: Describe the change and link the related issues. All CI checks must pass before a merge.

## Rust Code

The lint levels are in the root [`Cargo.toml`](Cargo.toml), and CI denies all warnings. The code reads network input that is not trusted, so the lints reject the common causes of a panic or an overflow. Return an error instead. The standard lints do not find every cause. [`clippy.toml`](clippy.toml) therefore also bans methods such as `split_at` and `copy_from_slice`, which panic on a wrong length.

- Start each source file with `// SPDX-License-Identifier: GPL-3.0-or-later`. A hook fails a Rust file that does not start with this line.
- Add `#![forbid(unsafe_code)]` to each crate that does not need unsafe code. Each unsafe block needs a `SAFETY` comment.
- Give each lint exception a reason: `#[expect(clippy::indexing_slicing, reason = "...")]`.
- A new dependency must have a license that [`.cargo/deny.toml`](.cargo/deny.toml) allows.
- Each new version in `Cargo.lock` must be at least 14 days old. A plain `cargo update` can select a newer one, and no check of the repository finds it. Examine the publish date of each changed version on [crates.io](https://crates.io).

[tombi](https://tombi-toml.github.io/tombi/) formats and lints the TOML files. It puts the keys of a `Cargo.toml` in the order of the Cargo schema. Its hooks download JSON Schemas from schemastore.org on the first run.

The `rust-version` field in `Cargo.toml` is the oldest Rust version that the project supports. It is separate from the version in `rust-toolchain.toml`, which is for development and can be newer. To check it, install that version with rustup and run `make msrv`. The minimum Rust version rises only in a minor release.

## Fuzzing

The folder [`fuzz/`](fuzz/) has the [cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html) targets. The BER reader, each protocol layer, the dissector, and the capture reader of the `decode` command have one target each. A target gives generated input to a decoder. A panic, an overflow, an endless loop, or too much memory is a failure. The targets of the layers also check that a decoded PDU encodes, and that the result decodes to the same value. cargo-fuzz works on Linux and macOS, and it needs a C++ compiler.

Run one target from the root of the repository:

```bash
make fuzz TARGET=acse SECONDS=60
```

If cargo-fuzz is missing, the command prints how to install it. rustup installs the nightly version in [`fuzz/rust-toolchain.toml`](fuzz/rust-toolchain.toml) on the first run. Only `cargo fmt` in `fuzz/` also needs that version.

- The names of the targets are in [`fuzz/Cargo.toml`](fuzz/Cargo.toml). The comment at the top of each target describes its input.
- libFuzzer starts from the files in `fuzz/seeds/`, and it writes new inputs to `fuzz/corpus/`. Git ignores the corpus.
- libFuzzer writes the input of a crash to `fuzz/artifacts/`. Fix the decoder, and add a unit test that holds the input. Do not commit the file.
- `make format` and the Git hook do not format these files. Run `cargo fmt` in `fuzz/`.
- Clippy does not examine these files. `make fuzz` shows the compiler warnings, and CI denies them.
- Raise the nightly version in `fuzz/rust-toolchain.toml` by hand, to one that is at least 14 days old. Dependabot does not propose it, because it always selects the newest one.

The [Fuzz workflow](.github/workflows/fuzz.yml) runs each target for a short time on each change, and for longer each week. After a crash, the run has the input as an artifact.

## Go Code

The Go module is in [`go/`](go/). [golangci-lint](https://golangci-lint.run/) formats and lints the code, with the configuration in [`go/.golangci.yml`](go/.golangci.yml). prek runs it through [`go/prek.toml`](go/prek.toml), so `make lint` and the Git hook also cover the Go code.

The folder has its own [`Makefile`](go/Makefile). Each `go-<name>` target of the root Makefile runs the target `<name>` there, for example `make go-test` and `make go-coverage`.

- Start each source file with `// SPDX-License-Identifier: GPL-3.0-or-later`. A hook fails a Go file that does not start with this line.
- Give each exported name a doc comment.
- Give each `//nolint` directive the name of the linter and a reason.

## GitHub Actions Workflows

The workflows in [`.github/workflows/`](.github/workflows/) refer to each action by a full version tag, such as `actions/checkout@v7.0.1`. The lockfile, [`.github/workflows/actions.lock`](.github/workflows/actions.lock), records the commit of each action. GitHub Actions runs only the recorded commits. See [Workflow dependency lockfiles](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles) for more information.

Do not edit the lockfile by hand. The [`gh actions-lock`](https://github.com/github/gh-actions-lock) extension of the [GitHub CLI](https://cli.github.com/) writes it. After you add a workflow or change a `uses:` line:

1. If you do not have the extension, install it:

    ```bash
    gh extension install github/gh-actions-lock
    ```

2. Update the lockfile from the root of the repository:

    ```bash
    gh actions-lock
    ```

3. Review the changes, then commit the lockfile together with the workflow files.

## Releases

[Releasaurus](https://releasaurus.rgon.io) makes each release from the commit history. Its configuration is in [`releasaurus.toml`](releasaurus.toml), and the [Release workflow](.github/workflows/release.yml) runs it on each push to `main`.

1. The workflow opens a release pull request, and it updates that pull request after each later push. The pull request raises the version and adds the new entries to `CHANGELOG.md`. It also raises the version of `tase2` in `fuzz/Cargo.lock`.
2. The maintainer merges the pull request.
3. The workflow puts the tag on the merge commit and publishes the GitHub release.

The changelog lists commits of the types `feat`, `fix`, `perf`, `revert`, and `build`. It also lists commits with a breaking change. A commit whose subject has no type is listed too. The exceptions are a merge commit and a subject that starts with `doc`, `ci`, `test`, `style`, `chore`, or `refactor`. Only those commits cause a release. To see the next release with no change to the repository, run `releasaurus release-pr --forge local --repo .`.

## License

By contributing to this project, you agree that your contributions will be licensed under the [GNU General Public License, version 3 or later](LICENSE).
