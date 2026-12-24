# Design

This document describes what the project builds and why. The plan for the work follows from it.

[`decisions.md`](decisions.md) records each decision of the owner with an ID. This document cites those IDs in parentheses. A statement with an ID is a decision of the owner. A statement without an ID is a proposal of this document.

The notes in [`research/`](research/) hold the sources. This document cites a note by its number.

The project name is `tase2` (T12). The repository keeps the name `ICCP` for now (U12).

## Purpose

ICCP (IEC 60870-6, TASE.2) is the protocol that control centers of electric grids use to exchange real-time data. The project is an independent implementation of ICCP in Rust, with bindings for Go and Python.

The first use is emulation and security research (A1). In a cyber range, emulated control centers exchange ICCP traffic that a real product accepts. Researchers also build and inspect each protocol layer by hand.

The open implementations do not meet this need:

- FreeTase2 is a partial Python client with no server (note 06).
- `rusty-iccp` and `telcon-tase2` are partial Rust stacks with no test against a real product (notes 07 and 08).
- libiec61850 implements MMS but not TASE.2 (note 03).
- The opendatacon ICCPPort is a C++ port inside one application. An earlier design of it ran against a real peer. It has no Go or Python API, and it does not implement Blocks 4 and 6 to 9.

## Goals

- A client and a server, including both roles on one association (B1).
- Both protocol versions that peers announce, 1996-08 and 2000-08 (T1).
- All nine conformance blocks over time, in the order of the milestones (C3, S2).
- Wire behavior that real stacks accept, with recorded evidence for each layout (A1, Q1).
- Public access to each layer, with a strict decoder and a tolerant decoder (J1).
- Go and Python packages that install without a Rust toolchain (E1, E14).
- A measured scale (M1). One process handles 64 associations and 250,000 points. Each binding delivers 100,000 point updates each second on one core.
- A simulator program that runs a server and a client from a file (K1).

## Non-goals

- Formal conformance certification (A1).
- Production use at a utility. The design does not prevent it, but the project does not test for it.
- TASE.1, ELCOM, and IEC 61850. The MMS layer can serve IEC 61850 later.
- Full conformance to IEC 62351-3 for TLS (note 02, section 5).
- Attack tools (J1).
- Packages for Windows on ARM and for Intel Macs (F11).
- A phēnix app and a PEAT module. They are later projects in their own repositories (K1).

## Anti-goals

Each of these makes the project a failure, even with working code:

- The repository holds text from the IEC or ISO standards or from their drafts, or code translated from another project (D1, G2, A21).
- Network input from a peer can crash the library or make it use memory without a limit.
- The documentation presents an unconfirmed layout as confirmed (Q1).
- The repository holds a name or a point value from the restricted capture (Z1, X11).

## Constraints

- The license is `GPL-3.0-or-later` (I1). A program that links the library ships under compatible terms.
- Each dependency has a compatible license. The crypto dependency `aws-lc-sys` is version 0.39.0 or later (note 04, section 4).
- The project uses public sources only and has no copy of the IEC standards (G2).
- The 1996 working group drafts of parts 503, 802, and 702 are a source of facts (A21, note 14). The project paraphrases them and copies no text and no ASN.1 from them.
- No ASN.1 module file enters the repository (D11). Note 02, section 3, found no license grant for the MMS module.
- The code is independent (D1, R1, U1). Other projects are test peers and cited sources of wire facts.
- The minimum Rust version is 1.100 (K22).
- The minimum Python version is 3.12 (G21), and the minimum Go version is 1.27 (J21).
- Packages exist for Linux x86_64 and aarch64 with glibc and musl, macOS arm64, and Windows x86_64 (F11).
- Outside contributions are rare (P4), so the design assumes one maintainer.

## Approaches

### Core architecture

The project considered three approaches.

1. A protocol core with no I/O, and a separate driver. Each layer is a state machine that takes bytes, events, and the time.
2. Async code on `tokio` in each layer, as in `rusty-iccp`.
3. A Rust daemon that Go and Python reach over a socket.

The owner chose approach 1 (C11). A user can build or inject any PDU by hand, captures replay without a network, and tests are deterministic. The cost is more design work at the start.

Approach 2 has less code at first. Raw PDU injection and capture replay then need extra hooks in every layer.

Approach 3 does not fit. The owner accepts cgo (E1). A daemon adds work: the project must ship it, supervise it, and secure its socket (note 05, section 2.3).

### Codec

The owner chose a hand-written BER codec (D11). The alternative was the `rasn` crate with code generated from an ASN.1 module. No license grant exists for that module. `rasn-compiler` has an open defect in the tagging that MMS uses, and `rasn` has one in extension additions (note 04, section 1).

### Workspace layout

The project considered nine crates by concern, thirteen crates with one for each layer, and two crates.

The owner chose two crates (M13). This layout has the least release work, and code moves between layers without a public break. Its cost is that the compiler does not keep I/O out of the protocol modules. The section "Guard rules" replaces that protection.

### Delivery of the Go library

The Go tool runs no build step for a dependency. The module therefore holds the prebuilt libraries, or the user fetches them in a separate step. The project considered five routes:

1. A second repository with the libraries committed.
2. This repository with the libraries committed on release tags.
3. No prebuilt libraries, so that each Go user needs a Rust toolchain.
4. Libraries as release assets, with a fetch command.
5. Module files served from static hosting through the Go module proxy protocol.

The owner chose route 4 (E14). No binary enters git, and one repository holds all the code. Each Go user runs one fetch command. Route 5 is future work (E15).

### Existing Rust projects

The project stays independent of `rusty-iccp` and `telcon-tase2` (R1, U1). Neither project has evidence from a real product, and the two disagree on wire details (note 08). Both serve as test peers, and `telcon-tase2` is the closest design reference.

A third Rust project, `igs-iec-tase2`, exists only as an archive copy. Its crates and its repositories are no longer published, and the reason is unknown (note 15). That copy is a low-trust source (Y11).

## Architecture

### Workspace

The workspace has two crates (M13), one Go module, and the support folders.

| Path | Content |
|---|---|
| `crates/tase2` | The protocol crate. Modules `ber`, `tpkt`, `cotp`, `session`, `presentation`, `acse`, `mms`, and `tase2` hold no I/O |
| `crates/tase2-ffi` | The bindings crate. It holds the shared bridge, the C interface, and the Python module |
| `go/` | The Go module and its fetch command |
| `fuzz/` | The fuzz targets |
| `testdata/` | The reference captures, each with a provenance record |

The protocol crate has three features:

- `net` adds the `tokio` driver, TCP, and the blocking wrapper.
- `tls` adds TLS through `rustls`.
- `cli` adds the simulator program.

The bindings crate has two features. `capi` builds the C interface that the Go module links. `python` builds the Python module.

### Guard rules

Two rules in CI keep I/O out of the protocol modules:

- CI builds the protocol crate with every feature off. In that build `tokio` is absent, so a protocol module that imports it does not compile.
- A lint bans the socket calls and the clock calls of the standard library outside the `net` module.

The `unsafe` keyword is forbidden in the protocol crate. The bindings crate uses it only at the language boundary, and each use has a `SAFETY` comment.

### Core contract

Each layer offers two levels of API (J1).

- The codec level encodes and decodes each PDU of the layer. A user can build a PDU from fields or from raw bytes, including a malformed PDU.
- The machine level is the state machine of the layer. Its inputs are received bytes, requests from the layer above, raw PDUs, expired timers, and the current time. Its outputs are bytes to send, timers to set, and events for the layer above. The layer sends a raw PDU unchanged.

A layer never reads a clock, opens a socket, or starts a task. An association type composes the layers into one stack with the same contract. The association type and the driver expose the raw PDU input of each layer.

Decoding borrows from the input buffer (D11). The data path of a report makes no allocation for each point. That path runs from TPKT through COTP, session, and presentation to MMS.

### Codec and decoder modes

The codec covers the subset of BER that MMS and the upper layers use. It accepts definite and indefinite lengths.

Each decoder has two modes (J1):

- The strict mode rejects input that a conformant encoder never sends.
- The tolerant mode accepts the known deviations of real peers. It reports each deviation as an event, so that a user sees the dialect of the peer.

Each decoder enforces limits on PDU size, nesting depth, and element counts in both modes. The limits of the parser in note 19 serve as the first defaults, with one exception. The limit on BER elements in one PDU follows from the negotiated PDU size. The 4,096 elements of that parser are too few for a report of 800 points of the type `Data_RealQTimeTagExtended`.

### Limits of the decoders in milestone 1

The decoders of milestone 1 have these limits on purpose. Some of them reject input that a standard permits.

- A BER length has at most four octets after its first octet.
- A selector or a bit string in a BER field has the primitive form only.
- A constructed string has primitive parts only.
- An object identifier with an arc above 64 bits is an error.
- The COTP decoder does not support the TPDU error (ER), which X.224 permits in class 0. Both modes reject it as an unknown PDU.
- The session decoder does not support segments of the session layer, or a GIVE TOKENS SPDU with a parameter.
- The presentation decoders support neither the simple encoding of user data nor its bare form, which is a value with no element around it. The user data of a CP with no context definition list has the simple encoding, so `decode_cp` rejects that CP.
- The user information of an ACSE APDU holds at most one `EXTERNAL`.
- In one PDU, the search for the end of indefinite lengths passes at most `max_ber_elements` times `max_ber_depth` elements.
- After a gap that it cannot place, the dissector does not guess where a frame starts. It stops for that side until the program calls `resync`.
- The presentation context map comes only from the first TSDU of the caller, which is the side that opens the connection. Each loss on that side ends the use of the map.
- The capture reader holds the capture in memory, with limits of 1 GiB of capture data and 65,536 connections.
- The capture reader uses only packets with the link type Ethernet. The `decode` command reports the count of the other packets.
- Without the flag `--resync`, the `decode` command does not decode a connection whose start is not in the capture. It also does not decode a side after a lost framing.

Two rules of the modes need a statement:

- If a COTP TPDU repeats a parameter that the decoder reads, the strict mode rejects it. The tolerant mode uses the last value, as X.224 tells a receiver, and it reports the deviation.
- Both modes accept an AARE with no diagnostic, although X.227 requires that field.

Part 702 of IEC 60870-6 asks the presentation layer for three things (notes 12 and 14). They are default context negotiation, a default context name, and the simple encoding of user data. Milestone 1 decodes the default context name. It supports neither the negotiation nor the simple encoding.

### Limits of the MMS decoder

The MMS decoder has these limits on purpose:

- It does not decode the modifiers of a request, an alternate access, a variable description, or a scattered access. The same applies to the service-specific information of an error and to the action result of an event. The decoder gives the octets of such a part, which must be a series of complete BER elements.
- A service that the section [MMS](#mms) does not list is an element with its tag, for example Status. The detail that can follow a service has the same form.
- A string has the primitive form only. The decoder does not examine the characters of a string that is not an identifier.
- The sources have two layouts for the condition name of an event notification (note 20). The decoder accepts both, and its result records the layout. The sources also disagree on the action result, which is one of the parts that the decoder does not decode.
- An invoke ID and a modifier position have at most 32 bits, so the largest value is 4,294,967,295. A larger value is an error in both modes. The sources disagree on the largest invoke ID, and note 20 gives no largest modifier position.
- Data has at most 16 levels by default, and `max_mms_data_depth` changes this limit. A value that is not inside another value has the level 1.
- One data value has at most 1,048,576 octets of content by default, and `max_mms_value_len` changes this limit. It does not apply to a structure or an array, only to the values in them.
- No limit applies to the iterators of the views, because a decoder already examined the items. An iterator decodes each item again, but it only counts the items of a list inside an item. If the lengths are indefinite, the time to visit all the items grows with the nesting depth, as the time of the decoder does.
- The nesting of types has no limit of its own, and `max_ber_depth` bounds it. Each structure type uses four levels of BER. By default, a type in an MMS PDU can have seven nested structures around a type with a primitive encoding, for example a boolean. Around a floating-point type, an array of booleans, or the name of a type, the maximum is six.
- The two numbers of nested structures apply to the input of `mms::decode`. If a PDU on a connection has indefinite lengths, the levels of the lower layers can also count. The maximum can then be as low as four.

### Lower layers

The lower layers implement the subset that note 02, section 1, lists:

- TPKT framing.
- COTP class 0, with connection setup, disconnect request, TPDU size negotiation, and reassembly of segmented data.
- Session, with connect, accept, refuse, finish, disconnect, abort, and data transfer.
- Presentation, with connect, accept, reject, abort, and user data.
- ACSE, with association request, response, release, and abort.

Two behaviors come from real captures (note 02):

- Peers send the MMS application context name as `1.0.9506.1.1` or as `1.0.9506.2.3`. The decoder accepts both, and the configuration selects the name to send.
- A peer splits a session ACCEPT across two transport frames. Reassembly therefore applies to every PDU type.

The configuration of an association sets the transport, session, and presentation selectors, the AP title, and the AE qualifier. It also sets which end opens the connection, independently of the client and server roles (note 01, section 3.3).

### MMS

The MMS module implements the services that TASE.2 Blocks 1 to 5 use: Initiate, Conclude, Abort, Reject, Read, Write, InformationReport, GetNameList, GetVariableAccessAttributes, Identify, and the three services for named variable lists. It also implements EventNotification, which reports a device action. If Block 7 is not in use, the server does not send it. The sources disagree on this service (notes 01, 11, 16, and 19). It decodes a Cancel request, because real peers announce that service (note 02).

Blocks 6 to 9 need more MMS services. They arrive with those blocks.

### TASE.2

The TASE.2 module holds one object model for the client and the server:

- Scopes: the VCC (VMD scope) and the ICC (domain scope).
- Bilateral Tables, with access control that denies by default on the server.
- Data values in each type of the object model, data sets, and DS transfer sets with their reports.
- Device control with select and operate, and tags (Block 5).
- Information messages (Block 4) and block data (Block 3).

The configuration selects the protocol version (T1). Version 1996-08 uses the transfer set with 12 fields, and version 2000-08 uses 13 fields and millisecond time stamps. In tolerant mode, the library accepts any version value from a peer (T1).

The configuration also selects the spelling of the version variable. Deployed peers use `TASE2_Version` (note 01), and the parser in note 19 expects `TASE.2_Version`.

One association can carry a client role and a server role at the same time (B1).

The tolerant mode accepts the dialect differences that the notes record. Two examples:

- A state value with quality has two forms (note 01). A real peer sends one bit string, and the text of Amendment 1 gives a structure.
- A client writes a transfer set as one structure, or attribute by attribute (note 10).

### Server point database

The server keeps its points in a database inside the protocol crate (G13). The database resolves each name once and gives each point an integer index. An update is a batch of index, value, quality, time stamp, and an optional change-of-value counter.

The report scheduler reads the database and takes the time as a parameter. It produces periodic reports, integrity reports, and reports by exception.

### Driver

The `net` feature adds the driver. One `tokio` task for each association reads the socket, feeds the core, and writes the output. A transport trait lets a test replace the socket with a memory pipe or a capture.

The blocking wrapper owns a runtime and offers the same operations as blocking calls.

The `tls` feature adds TLS with client certificates on port 3782 (L1). It uses `rustls` with the `aws-lc-rs` provider. `rustls` has no renegotiation and no cipher suites without forward secrecy, so the project does not claim conformance to IEC 62351-3 (note 02, section 5). Application-level authentication waits for more public evidence (L1).

The wheels, the static libraries, and the simulator include the `tls` feature. The configuration of an association holds the certificate, the key, and the trusted CA certificates.

### Bindings

The bridge in the bindings crate owns the runtime and the associations. Both languages use it.

- A caller holds an opaque 64-bit handle for each object.
- Events cross the boundary in batches. A batch of point updates is a set of parallel arrays: index, value, quality, time stamp, and an optional change-of-value counter.
- The caller pulls batches from a bounded queue with a timeout (G13). Rust never calls Go or Python code.
- If the queue of point updates is full, the bridge drops the oldest batch and counts the loss. It reports the overflow to the caller as an event.
- The bridge never drops a control request or a write. If the queue for these events is full, the server answers the peer with a failure.
- The bridge keeps one pending state event for each association. A newer state replaces an older one that the caller did not read, so these events cannot fill a queue.
- The server side pushes point updates in batches and pulls events such as control requests and writes (G13).
- A caller answers a control request by its ID before a deadline. After the deadline, the server answers the peer with a failure.

The callbacks for control decisions (G13) live in the Go layer and the Python layer. A dispatcher in the language layer pulls control requests and calls the function of the user. This keeps the rule that Rust never calls foreign code.

Each error has a stable code. Go receives `error` values, and Python receives exception classes. A cancelled control operation reports that its outcome is unknown (note 05, section 4).

The Go and Python packages expose the codec of every layer and raw PDU sending, as the Rust crate does (W12, J1). A caller sends a raw PDU on an association handle, and pulls received PDUs as events. A generator produces the Go and Python types for each PDU from the Rust types, so that the three cannot drift apart. The codec level arrives with the first bindings in milestone 3 and grows with each block.

Go:

- The Go module in `go/` uses cgo over the C interface and links a static library (E1).
- It needs Go 1.27 or later (J21). Go 1.27 needs macOS 13 or later (note 05, section 2.1).
- The module path is `github.com/GhostofGoes/ICCP/go`. It changes with the name of the repository (U12).
- The module ships a fetch command (E14). The command downloads the library for the module version and the platform from the GitHub release. It compares the SHA-256 value of the download with a value that the module source holds.
- For a build with no network, a user places the library in a documented folder by hand.

Python:

- The Python module uses PyO3 and maturin (note 05, section 1). It needs Python 3.12 or later (G21).
- It offers a blocking API and an asyncio API over the same bridge (N1). A blocking call releases the interpreter lock.
- Wheels cover each platform of F11, for the stable ABI from Python 3.12 and for free-threaded builds.

### Simulator

The `cli` feature adds one program (K1). It reads a YAML file, with CSV files for large point lists (O11). The file defines the local identity, the peers, the protocol version, the Bilateral Tables, the points, the data sets, and the playback of values.

The program has three commands in this proposal:

- `serve` runs a server, or a server and a client on each association.
- `connect` runs a client that subscribes to data sets and prints reports.
- `decode` prints the PDUs of a capture file, layer by layer.

## Evidence

The project keeps a public register of wire facts in `docs/evidence.md` (Q1). Each entry holds the fact, its sources, and one status:

| Status | Meaning |
|---|---|
| Confirmed | A capture of a real product shows the fact, or two independent sources agree |
| Unverified | One source supports the fact |
| Conflicting | Sources disagree |
| From a draft | A 1996 draft of the standard supports the fact, and no other source does (A21). The published text can differ |

The open questions of notes 01 and 02, and the conflicts in notes 08, 10 to 16, and 19, give the first entries. The API documentation of a feature names its status. A capture or a real peer moves an entry to "Confirmed".

While any source disagrees, the status is "Conflicting", also for a fact that two sources support. Only a capture of a real product or a real peer ends the conflict.

Rules for reference material:

- The 2005 capture from the Wireshark wiki is a test fixture (B13). It is the only public capture of a real product at version 1996-08.
- One capture that appears to hold real utility data is a local reference only (Z1). No file, excerpt, name, or value from it enters the repository. No test downloads it, and the download script does not list it. Protocol parameters that were read from it count as structure, and they can appear in the notes (X11).
- A capture with no license statement is a local reference. A script downloads it by URL and SHA-256 value on the machine of a developer. CI uses only the files in `testdata/`.
- Capture repositories on GitHub by authors in China serve for files only (L11). The project takes no protocol facts from their text.
- Synthetic captures and test bytes with a license can enter `testdata/` with their notices.

## Testing

- Unit tests and property tests cover each codec. An encoded PDU decodes to the same value, and no input makes a decoder panic.
- Fuzz targets exist for each codec and each state machine from the first milestone. CI runs them for a short time on each change and for longer on a schedule.
- Capture replay runs each reference capture through the tolerant decoder. Tests assert on structure only. A test can also encode each decoded PDU again and compare the octets with the capture (C42). Such a test holds and prints no name and no value of a capture.
- Peer tests run the stack against libiec61850 for the layers up to MMS. `telcon-tase2` is the peer for TASE.2 Blocks 1, 2, and 5 at version 2000-08, with the limit in the next item. `rusty-iccp` is a second peer for the lower layers and for its partial TASE.2 client. These peers are separate programs. The tests build them from pinned commits and run them in containers. They are not Cargo dependencies, so `.cargo/deny.toml` does not change for them. This also avoids a clash with the crate named `tase2` inside `telcon-tase2`.
- The transfer set decoder of `telcon-tase2` accepts only a data set name with no scope. This differs from the other sources (notes 08 and 19). The tests against this peer cover what agrees. The transfer set tests need a dialect configuration, or a correction in that project.
- `telcon-tase2` and `rusty-iccp` do not support version 1996-08. The opendatacon ICCPPort supports it in both roles and is the candidate peer for it. Its [README](https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md) reports builds with MSVC only, so a Linux container for it is unproven. The proof for that version is replay of the reference capture in both directions, and tests between the client and the server of the project.
- The `iccpsim` server of cB-Sigma is a candidate peer for the client side of Blocks 3, 4, and 7 (note 03). Its authors state that no independent TASE.2 peer tested it.
- Blocks 6, 8, and 9 have no automated peer. The proof for Blocks 4 and 6 to 9 is tests between the client and the server of the project. The synthetic captures of note 09 are input for the decoders, and they prove no exchange. The ICCPPort is also the candidate peer for Block 3. Until that peer runs, Block 3 has the same proof as Block 4.
- `telcon-tase2` and `rusty-iccp` do not support both roles on one association (notes 07 and 08). The ICCPPort is the candidate peer for this role. Two endpoints of the project also test it, with the same invoke ID in use in both directions.
- TLS tests use certificates that the tests create. They make sure that a server refuses a missing or untrusted client certificate. The TLS peers are libiec61850 and `telcon-tase2` (notes 02 and 08).
- IccpTase2Tester is a peer in local, manual tests (X1), and the demo of the N3uron ICCP Server is a second one (E21, note 17).
- Binding tests run from the built wheel and from the Go module with a fetched library. For the codec level, a PDU that one language encodes decodes to the same value in the other two.
- Zeek with the `icsnpp-iccp` parser of Idaho National Laboratory decodes the traffic that the stack produces at version 2000-08 (note 19). The parser is an independent decoder, and the Malcolm suite includes it. It does not decode version 1996-08, and it expects the name `TASE.2_Version`.
- Benchmarks measure the two numbers of M1 in CI. The 250,000 points are the total in one process, and 64 associations share them. The update rate is measured in both directions for the Go binding and for the Python binding. In one direction, a client receives reports over loopback TCP. In the other direction, a server pushes updates.
- Note 01, section 7, lists published defects of ICCP stacks. Each defect class becomes a test. One example is a time stamp far in the future.

## Documentation

The project has a documentation site for users (Z31). Zensical builds it from Markdown files in this repository.

- The pages are in `docs/site/`, and the configuration is the file `zensical.toml` in the root of the repository.
- The site explains how to install and use the crate, the simulator, and each binding. It also states the protocol coverage: the conformance blocks, the dialect options, and the limits of the decoders. It links to the evidence register.
- The API reference of the Rust crate is on docs.rs, and that of the Go module is on pkg.go.dev. The site links to both. The Python reference is a part of the site, through the `mkdocstrings` support of Zensical.
- The site starts in milestone 3, with the first bindings and the simulator. Each later milestone adds its pages.
- CI builds the site in strict mode on each change, so a broken internal link fails the build. The link job that exists examines the external links.
- The site is published on GitHub Pages with the first public release. Before that release, CI only builds it.
- The version of Zensical is pinned. The first pin is 0.1.7. A later version must be at least 14 days old. Zensical is in beta, so an update can need a change of the configuration.

## Packaging and release

- Releasaurus makes each release (M21). It reads the commit history, and it keeps a release pull request that raises the version and adds to `CHANGELOG.md`. After the maintainer merges that pull request, the tool tags the commit and publishes the GitHub release. No person edits the changelog.
- The changelog lists the commits that a user can notice: the types `feat`, `fix`, `perf`, `revert`, and `build`, and each breaking change. A commit whose subject has no type is also listed. The exceptions are a merge commit and a subject that starts with `doc`, `ci`, `test`, `style`, `chore`, or `refactor`. Only the listed commits cause a release.
- The crates, the wheels, and the Go module share one version number (note 05, section 5). The tool holds them as one package, so one release pull request raises each version.
- The crates go to crates.io and the wheels go to PyPI, both with trusted publishing. The first release of each crate is a manual publish with an API token (note 04, section 7.3, and note 05, section 5.3).
- The Go module uses tags with the prefix `go/`, because the module is in a subfolder. The tool puts the tag `v<version>`, and release CI puts the `go/` tag.
- Release CI builds one static library for each platform and attaches the libraries to the GitHub release. It builds the libraries first, commits their SHA-256 values into `go/`, and then puts the `go/` tag on that commit. That commit has the type `chore`, so it starts no new release.
- The static library for Go on Windows is built for `x86_64-pc-windows-gnu`, because cgo uses a MinGW toolchain there (note 05, section 2). The wheels use the MSVC target. The GNU target joins the CI matrix and `.cargo/deny.toml` as part of that work.
- Release CI attaches a simulator binary for each platform to the GitHub release. The second route is `cargo install tase2 --features cli`.
- GitHub [starts no workflow run](https://docs.github.com/en/actions/concepts/security/github_token#when-github_token-triggers-workflow-runs) for a tag that the default token of a workflow creates. For a release pull request from that token, the CI runs wait until a user with write access approves them. The workflow of the tool must run or dispatch the jobs that build and publish, or the tool needs its own token.
- The workflow of the release tool exists from the start. The jobs that build and publish arrive with the first bindings, in milestone 3.
- The first public release has both roles on one association (B1). It follows milestone 4, and earlier builds are pre-releases. The tool gives each of them a version of the form `0.1.0-alpha.1`.
- Before version 1.0, a breaking change raises the minor version. During the pre-releases, it raises only the pre-release number, for example from `0.1.0-alpha.1` to `0.1.0-alpha.2`.

## Milestones

The order is the decision N11. Each milestone ends with passing tests and updated documentation. Each milestone after milestone 3 adds its features to the simulator and its pages to the documentation site. Milestone 4 adds the protocol version to the file format of the simulator.

1. The codec and the five lower layers. They decode the reference capture up to the MMS PDU. Fuzzing, CI, and the `decode` command start here.
2. MMS, the association state machine, and the driver, with peer tests against libiec61850, `rusty-iccp`, and `telcon-tase2`.
3. Block 1 as client and server in both protocol versions, with a minimal simulator. The first Python and Go bindings arrive here, with batch delivery and the codec level. The jobs that build and publish the packages also arrive here. The documentation site starts here.
4. Block 2, both roles on one association, the asyncio API, and the M1 benchmarks.
5. TLS.
6. Block 5, then Block 4, then Block 3.
7. Blocks 6 to 9, each marked as unverified (S2).

## Risks

| Risk | Response |
|---|---|
| A layout is wrong, because the project has no copy of the standard | The evidence register, the tolerant decoder, the reference capture, and tests against other implementations |
| Two public captures of real products are known. One is the test fixture, at version 1996-08. The other, at version 2000-08, is restricted (Z1) | The owner can request captures from the research groups that note 10 names |
| No commercial stack runs in the automated tests (H1). Two free tools are peers in local, manual tests only (X1, E21). Until such a test passes, acceptance by a real product stays unproven | The documentation states this limit |
| `rustls` cannot meet every rule of IEC 62351-3 | The project documents the limit. An OpenSSL backend is a later choice |
| The asyncio bridge for PyO3 has open defects (note 05) | The blocking API comes first, and the asyncio API follows after tests |
| The compiler does not enforce the layer boundaries (M13) | The guard rules in CI |
| A Go build needs the network for the fetch command | A documented manual placement of the library |
| The GPL applies to each program that links a binding | The README states it |

## Left to the builder

- The names and types of the Rust API, and the layout of the error types.
- The buffer strategy inside the stack.
- The crates for YAML, CSV, and capture files.
- The benchmark tooling.
- The mechanism behind the asyncio API, and the Python type for a batch.
- The details of the fetch command and of the folder that holds the library.
- The layout of the CI jobs and the run time of the fuzz jobs.
- The token of the release tool in CI, and the link from a new tag to the jobs that build and publish.
- The generator for the Go and Python PDU types, and its place in the workspace.
- The split of each milestone into tasks.
- The pages, the navigation, and the theme of the documentation site.

## References

| Note | Subject |
|---|---|
| [01](research/01-tase2-application-layer.md) | The TASE.2 application layer |
| [02](research/02-osi-mms-stack-and-security.md) | The layers below TASE.2, and Secure ICCP |
| [03](research/03-prior-art-and-test-assets.md) | Existing implementations and test material |
| [04](research/04-rust-building-blocks.md) | Rust components and practice |
| [05](research/05-language-bindings.md) | Bindings for Go and Python |
| [06](research/06-freetase2-review.md) | Review of FreeTase2 |
| [07](research/07-rusty-iccp-review.md) | Review of `rusty-iccp` |
| [08](research/08-telcon-tase2-review.md) | Review of `telcon-tase2` |
| [09](research/09-traffic-captures.md) | Public captures of ICCP and MMS traffic |
| [10](research/10-literature-academic.md) | Academic literature |
| [11](research/11-literature-industry.md) | Industry documents |
| [12](research/12-literature-community.md) | Community documentation |
| [13](research/13-more-academic-sources.md) | More academic, laboratory, and government sources |
| [14](research/14-more-industry-sources.md) | More industry documents, in several languages |
| [15](research/15-more-implementations-and-community-sources.md) | The archived `igs-iec-tase2` project |
| [16](research/16-blog-posts.md) | Blog posts and support articles |
| [17](research/17-more-implementations-and-forums.md) | More implementations, the N3uron demo, and forum records |
| [19](research/19-icsnpp-iccp-review.md) | Review of the `icsnpp-iccp` parser |
| [20](research/20-mms-service-encodings.md) | MMS service encodings, errors, types, and peer behavior |
| [21](research/21-peer-programs-for-tests.md) | Peer programs for the tests, with their build and run steps |
