# Design decisions

This file records each decision for the design of the project, in the order that the owner made it. If two rows differ, the later row applies.

## Round 1 (2026-12-22)

| ID | Topic | Decision |
|---|---|---|
| A1 | Purpose | Emulation and security research first. The design favors wire-accurate behavior against real stacks, a ready-to-run simulator, and test hooks. Formal certification is not a target. |
| B1 | Roles | Client and server, including both roles on one association, from the first release. |
| C3 | Conformance blocks | All nine blocks are a goal. |
| D1 | Relation to existing code | Independent, pure Rust for every layer from TPKT up to TASE.2. Other projects are references and test peers only. |
| E1 | Go binding | cgo is acceptable. The Go module links a Rust static library, and prebuilt libraries ship with it. |
| F3 | Platforms | Linux x86_64 and aarch64 (glibc and musl), macOS arm64, and Windows are all first-class. |
| G2 | IEC standards | The project has no copy of the standards. It uses public sources only, and the plan lists each unconfirmed detail as a risk. |
| H1 | Test peers | Open tools only for now. A test against a commercial stack waits until one is available. |
| I1 | License | `GPL-3.0-or-later`. |

## Round 2 (2026-12-22)

| ID | Topic | Decision |
|---|---|---|
| R1 | Relation to `rusty-iccp` | Stay independent, as D1 says. `rusty-iccp` is a second implementation in the automated tests and a cited source of wire facts. The project reports its defects upstream. |
| S2 | Blocks after the 2014 editions | C3 stays. All nine blocks are a goal. Blocks 6 to 9 come after Blocks 1 to 5, and the documentation marks each of them as unverified. |
| T1 | Protocol versions | Both 1996-08 and 2000-08, in both roles, selected by configuration, with the 12-field and the 13-field transfer set. In tolerant mode the library accepts any version value from a peer. |
| U1 | Relation to `telcon-tase2` | Stay independent, as D1 and R1 say. `telcon-tase2` is a second test peer and the closest design reference. The plan compares each layer against it. |
| V1 | Minimum Rust version | 1.88, raised only in a minor release. |
| W1 | Dependency updates | Dependabot opens grouped pull requests each month. |
| P4 | Outside contributions | Contributions come in under the project license with no extra step. An outside contribution must be essential and of high quality. |
| Z1 | Capture with probable real utility data | One public capture appears to hold operational data from a real utility. The research note on prior art identifies it. The project uses it only as a local reference for wire structure. No file, excerpt, name, or value from it enters the repository, the tests, or the notes, and no test downloads it. |
| A12 | Eskom standard in the notes | The Eskom ICCP standard stays as a source in the industry note. It is on a public government site, and the note paraphrases its facts and quotes nothing. |
| B13 | The 2005 capture from the Wireshark wiki | The capture is a test fixture in `testdata/captures/`, with a record of its source, checksum, and license. Tests run offline. |
| J1 | Access to the lower layers | Every layer is public API. A user can build, send, and decode any PDU at any layer, including malformed ones. Each decoder has a strict mode and a tolerant mode. The project ships no attack tools. |
| K1 | Deliverables | The library, plus one command-line program that runs a server and a client from a file. A phēnix app and a PEAT module are later projects in their own repositories. |
| L1 | Secure ICCP | TLS with client certificates is in the design from the start and ships after plaintext Blocks 1 and 2 work. Application-level authentication ships only with enough public evidence. |
| M1 | Scale target | One process handles 64 associations and 250,000 points. Each binding delivers 100,000 point updates each second on one core. CI benchmarks measure both numbers. |
| N1 | Python API | A blocking API and an asyncio API over the same core. |
| Q1 | Unconfirmed details | The project implements the best-supported layout and marks the feature as unverified in the documentation and in a public register. A capture or a real peer corrects it later. |
| X1 | IccpTase2Tester | The project uses it as a test peer in local, manual tests only. It does not run in public CI, and the project does not redistribute it. |
| Y | Sources with no stated origin | The five maintainers with no stated location are normal sources. Sources from Taiwan are acceptable as references. |
| O1 | Copyright holder | Christopher Goes, as an individual, for now. |

## Round 3 (2026-12-22)

| ID | Topic | Decision |
|---|---|---|
| C11 | Core architecture | The protocol core holds no sockets, clocks, or runtime. Each layer is a state machine that takes bytes, events, and the time, and returns bytes and events. A separate driver crate runs the core on `tokio` and offers a blocking wrapper. |
| D11 | BER codec | A hand-written codec for the subset that MMS needs. Decoding borrows from the input buffer. Each decoder has a strict mode and a tolerant mode. No `.asn` file enters the repository. |
| F11 | Platforms with packages | Linux x86_64 and aarch64 (glibc and musl), macOS arm64, and Windows x86_64. |
| G13 | Server model in the bindings | The Rust core owns the point database of the server. Go or Python code pushes value updates in batches and pulls events from a queue. Optional callbacks exist for control decisions only. |
| H11 | Names | The project gets a distinct name, used on crates.io, on PyPI, and for the Go module. |
| E14 | Go module and its library | The Go module lives in this repository. The prebuilt static libraries are release assets on GitHub, and no binary enters git. A Go user runs one fetch command before the first build. The command downloads the library for the platform and makes sure that its checksum is correct. |
| O11 | Simulator file format | YAML for the main file, with optional CSV files for large point lists. A tool can generate JSON, because a YAML parser also reads JSON. |
| L11 | Capture repositories on GitHub by authors in China | The project uses them for files only. It downloads and classifies the captures as bytes, and takes no protocol facts from their text. |
| M13 | Workspace layout | Two crates: one protocol crate with a module for each layer, and one bindings crate. The driver is a feature of the protocol crate. This replaces the separate driver crate that C11 names. |
| N11 | Build order | Vertical slices, with bindings early. The first steps are the codec and lower layers, MMS, and Block 1 with the first bindings. Block 2 with both roles and the benchmarks comes next, then TLS. Blocks 5, 4, and 3 follow, and Blocks 6 to 9 come last. |
| P11 | Russian CTF capture set | The set stays skipped, under the research rule of the owner. |
| T12 | Project name | The name is `tase2`, on crates.io, on PyPI, and as the Go package name. The protocol crate is `tase2`, and the bindings crate is `tase2-ffi`. |
| U12 | Repository name | The repository keeps the name `ICCP` for now. |
| A21 | The 1996 drafts of the standard | The working group drafts of parts 503, 802, and 702, which the Internet Archive holds, are a source of facts. The notes cite the archive copies and mark each fact as from a 1996 draft. The project paraphrases, and it copies no text and no ASN.1 from them. A capture or a real peer decides a conflict. |
| X11 | Protocol parameters from the restricted capture | Protocol parameters that were read from the restricted capture count as structure, not as values under Z1. They stay in the notes. Names and point values stay out. |
| W12 | Layer access in Go and Python | The Go and Python packages expose the full codec of every layer, as the Rust crate does. |
| Y11 | Unpublished `igs-iec-tase2` code | The archive copy of this Rust project is a low-trust source. The project is no longer published, for an unknown reason, and the notes cite the archive and say so. No fact counts as proven on its word alone, and the project copies no code from it. |
| E21 | N3uron demo as a test peer | The demo of the N3uron ICCP Server is a test peer under the rule of X1: local, manual tests only. It does not run in public CI, and the project does not redistribute it. |
| G21 | Minimum Python version | The Python package needs Python 3.12 or later. |
| J21 | Minimum Go version | The Go module needs Go 1.27 or later. |
| K22 | Minimum Rust version, raised | 1.100, which is also the version of the development toolchain. This replaces the value in V1. The rule of V1 stays: a later raise occurs only in a minor release. |
| M21 | Release tool | Releasaurus makes each release: the version, the changelog, the tag, and the GitHub release. No person edits the changelog. |

## Round 4 (2026-12-23)

| ID | Topic | Decision |
|---|---|---|
| Z31 | Documentation site | The user documentation is a site that Zensical builds. The site is a part of the roadmap. |

## Round 5 (2026-12-24)

| ID | Topic | Decision |
|---|---|---|
| C42 | Capture replay | A replay test can encode each PDU of a capture again and compare the octets with the capture. The test holds and prints no name and no value of the capture. |

## Future work

- Rename the repository to the project name (U12).
- E15: Serve the Go module as zip files from static hosting through the Go module proxy protocol. `go get` then needs no fetch command, and no binary enters git. The module path must be a web address that the project controls. This route is not tested.

## Open points

- C3 and G2 pull against each other. The 2014 editions of the standard put Blocks 6 to 9 out of scope, and the public sources for those blocks are old and sparse. Q1 sets the rule for those blocks.
