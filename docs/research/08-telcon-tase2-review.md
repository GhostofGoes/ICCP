# telcon-tase2 code review

This note records what the `telcon-tase2` project implements, as read from its source.

- Repository: <https://github.com/janfietz/telcon-tase2>
- Commit reviewed: `c84e119` (2026-06-11). Nothing was built or run.
- License: `MIT OR Apache-2.0` (`Cargo.toml:11-18`, with both license files).
- Version `0.1.0-dev`, Rust edition 2021, minimum Rust version 1.83.
- Project facts from the GitHub API on 2026-12-22: created and last pushed on 2026-06-11, 1 star, no forks.

File references below use the form `path:line` at commit `c84e119`.

## Summary

`telcon-tase2` is a pure-Rust stack from TPKT up to TASE.2, with a client and a server. Its README reports Blocks 1, 2, and 5 as implemented and tested in loopback (`README.md:12-16`).

The protocol logic holds no sockets and no runtime. A separate crate drives it with `tokio`. The BER codec is written by hand.

No test connects the TASE.2 layer to a real ICCP product. The project has had no commit since its first push.

## Workspace

| Crate | Source lines | Purpose |
|---|---|---|
| `mms-proto` | 11,041 | BER, TPKT, COTP, Session, Presentation, ACSE, and MMS |
| `tase2-proto` | 3,927 | TASE.2 object model |
| `tase2` | 4,721 | Client and server on `tokio`, with optional TLS |
| `tase2-test-tools` | 3,577 | Test programs. Not published |

The two protocol crates depend on `bytes` and `thiserror` only. Neither crate depends on `tokio`.

## I/O model

The central call is `MmsConnection::handle(input, now)`, which returns a list of actions (`crates/mms-proto/src/assoc/state.rs:243`). The caller passes the received bytes and the current time. The actions hold the bytes to send.

The transfer set scheduler also takes the time as a parameter.

The only driver uses `tokio` (`crates/tase2/src/driver.rs`). A blocking driver does not exist.

Each input and each output is an owned byte vector, and each call returns a new vector of actions.

## Coverage by layer

| Layer | Present | Missing |
|---|---|---|
| TPKT | Encode and decode | Nothing found |
| COTP | CR, CC, DR, DT, ER, with segmentation and reassembly | Classes above 0 |
| Session | CONNECT, ACCEPT, REFUSE, FINISH, DISCONNECT, ABORT, DATA | Other SPDUs |
| Presentation | CP, CPA, user data | Other PPDUs |
| ACSE | AARQ, AARE, RLRQ, RLRE, ABRT | Authentication |
| MMS | Initiate, Conclude, Reject, confirmed error, GetNameList, Read, Write, InformationReport, define and delete of a named variable list | Identify, GetVariableAccessAttributes, GetNamedVariableListAttributes, and all other services |

Two behaviors differ from a full stack:

- A release sends the MMS Conclude only. The code does not send an ACSE release or a Session FINISH (`crates/mms-proto/src/assoc/state.rs:284`).
- An abort sends no bytes (`crates/mms-proto/src/assoc/state.rs:298`).

The source has no `todo!` or `unimplemented!` call and no `unsafe` block. The decode paths have no `unwrap`, `expect`, or `panic!` call outside the tests.

## TASE.2 coverage

| Item | Client | Server |
|---|---|---|
| `Bilateral_Table_ID` and access control that denies by default | Yes | Yes |
| `TASE2_Version` and `Supported_Features` | No | No. The names exist, but no code serves or reads them |
| Data values, 15 kinds | Yes | Yes |
| Data sets | Yes | Yes |
| DS transfer sets with interval, integrity, and object-change reports | Yes | Yes |
| Report by exception | Partial | Partial. A report carries every member, not only the changed ones |
| Critical transfers and their acknowledgment | No | No |
| Block data (Block 3) | No | No |
| Information messages (Block 4) | No | No |
| Device control with select and operate, and tags | Yes | Yes |
| Both roles on one association | No | No |

## Wire facts that the code fixes

These facts come from one implementation that has no test against a real peer. Make sure that another source agrees with each fact before you rely on it.

- Real values use the MMS floating-point type with an exponent width of 8. Discrete values use an integer. State uses a bit string of 8 bits (`crates/tase2-proto/src/value.rs:16-18`).
- State values: between `0`, closed `1`, tripped `2`, invalid `3` (`crates/tase2-proto/src/value.rs:62-69`).
- Component order for the types with quality: value, then flags. With a time tag: value, flags, time stamp. Extended: value, flags, change counter, time stamp.
- The extended type with a time tag puts the time stamp before the change counter. The time stamp is a structure of seconds and milliseconds (`crates/tase2-proto/src/value.rs:425-561`).
- The source calls the order of the change counter and the time stamp the one ambiguous point in the public references (`crates/tase2-proto/src/value.rs:31-32`).
- Quality flags as octet weights: validity in weights 4 and 8, source in weights 16 and 32, normal value 64, timestamp quality 128 (`crates/tase2-proto/src/quality.rs:38-41`).
- Validity values: valid `0`, suspect `4`, held `8`, not valid `12`. Source values: telemetered `0`, entered `16`, calculated `32`, estimated `48`.
- Bit index 0 of the bit string is the most significant bit of the octet (`crates/tase2-proto/src/quality.rs:21`).
- Conditions bit string of 5 bits, in this order: interval, integrity, object change, operator request, external event (`crates/tase2-proto/src/transfer_set.rs:66-70`).
- DS Transfer Set: a structure of exactly 13 fields. The decoder rejects 12 fields (`crates/tase2-proto/src/transfer_set.rs:343-350`).
- The data set name inside the transfer set is a structure of two strings, the domain and the name. It has no scope integer.
- Transfer report: an InformationReport that names the variable list, with the results in the order of the data set. The decoder finds the special variables by name at any position (`crates/tase2-proto/src/report.rs:101`).
- MMS Initiate: local detail 65000, 10 outstanding services each way, nesting level 5, version 1. The bit strings for the parameters and the services come from libiec61850 (`docs/protocol-notes.md:285-292`).
- Default selectors: transport `00 01`, session `00 01`, presentation `00 00 00 01`. Ports 102 and 3782.
- Device control: select is a read of `<device>_SBO`. Operate is a write of the device variable. The tag is `<device>_TAG`, and the source marks its layout as uncertain (`crates/tase2-proto/src/control.rs:44-51`).

## Where it disagrees with `rusty-iccp`

| Fact | `telcon-tase2` | `rusty-iccp` |
|---|---|---|
| Data set name in the transfer set | Two strings | A scope integer and two strings |
| Validity value `01` | Suspect | Held |
| Source value `01` | Entered | Calculated |
| MMS nesting level | 5 | 2 |

The bit numbering of the two projects differs, so the validity and source rows need a capture to settle them.

## Disagreements inside the code

- The documentation gives state with quality as a structure. The code encodes a bare bit string (`crates/tase2-proto/src/value.rs:19`, `crates/tase2-proto/src/value.rs:443`).
- The documentation says that a plain state value has all other bits at zero. The code sends a default quality of `0xC0` (`crates/tase2-proto/src/value.rs:702`).
- The documentation says that report by exception sends only the changed objects. A report carries all members (`crates/tase2/src/reporter.rs:342-385`).
- The documentation says that an unsupported service gets a Reject PDU. The server sends a confirmed error.
- Two modules encode a VMD-scoped name in two different forms (`crates/tase2/src/reporter.rs:420-440`, `crates/tase2-proto/src/report.rs:120`).

## Quality signals

- 387 tests, with property tests. 334 are inside the source files and 53 are integration tests.
- Almost all tests run against the project's own stack. Five fixtures hold 41 frames from libiec61850 1.6.1. They cover the layers up to MMS, not TASE.2 (`crates/mms-proto/tests/golden_libiec61850.rs:1-22`).
- Seven fuzz targets: BER, TPKT, COTP, the upper OSI layers, MMS decode, the MMS state machine, and the transfer set scheduler.
- CI runs format, lint, tests on three operating systems, the minimum Rust version, documentation, and a coverage gate of 80 percent (`.github/workflows/ci.yml`).
- Each library crate has one error enum.

## Sources that the author names

The protocol notes list these sources (`docs/protocol-notes.md:550-560`):

- The libtase2 developer guide and API documentation
- The FreeTase2 client
- libiec61850
- IEC 60870-6-503 and -802, with no edition named

The notes say that the ASN.1 of the DS Transfer Set is not fully public (`docs/protocol-notes.md:442`).

## Facts that bear on reuse

- The license permits use, study, and reuse of the code in a `GPL-3.0-or-later` project, with the notices kept.
- The architecture separates protocol logic from I/O, which is the model that the building-blocks research recommends.
- The project supports one version of the transfer set, one role for each association, and Blocks 1, 2, and 5.
- The project is not on a release schedule. Its only push was on 2026-06-11.
- The project can act as a second implementation in automated tests, for the features that it has.
