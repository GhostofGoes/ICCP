# rusty-iccp code review

This note records what the `rusty-iccp` project implements, as read from its source.

- Repository: <https://github.com/gazzasaur/rusty-iccp>
- Commit reviewed: `57f1315` (2026-11-24). Nothing was built or run.
- License: `MIT OR Apache-2.0` in `Cargo.toml:9`. The `LICENSE` file holds the MIT text only.
- Published on crates.io as `rusty-iccp` 0.9.3, with one crate for each layer.
- Project facts from the GitHub API on 2026-12-22: created 2025-08-07, 302 commits, one contributor, 1 star, 1 fork.

File references below use the form `path:line` at commit `57f1315`.

## Summary

`rusty-iccp` is a pure-Rust stack from TPKT up to TASE.2. Its author reports the four lowest layers as complete and the TASE.2 layer as in progress (`README.md:57-68`). The same README also marks Session conformance as being implemented (`README.md:53-55`), so the status of that layer is unclear.

The lower layers support the client role and the server role. The TASE.2 layer is a partial client. Its server type is a wrapper with a constructor and no behavior (`rusty-iccp/src/lib.rs:369-378`).

The author works from the open ITU-T and RFC documents because the ISO standards need payment (`README.md:58`). This project has the same limit.

## Workspace

| Crate | Version | Source lines | Layer | Author's status |
|---|---|---|---|---|
| `rusty-tpkt` | 1.3.1 | 617 | TPKT (RFC 2126) | Complete |
| `rusty-cotp` | 1.3.1 | 1878 | COTP class 0 | Complete |
| `rusty-cosp` | 1.3.1 | 2782 | Session (X.225), kernel and duplex | Complete |
| `rusty-copp` | 1.3.1 | 2033 | Presentation (X.226), kernel | Complete |
| `rusty-acse` | 0.9.3 | 1301 | ACSE (X.227) | Pre-release |
| `rusty-mms` | 0.9.3 | 3301 | MMS subset | Pre-release |
| `rusty-mms-service` | 0.9.3 | 2024 | MMS service API | Pre-release |
| `rusty-iccp` | 0.9.3 | 958 | TASE.2 | In progress |

The line counts include the tests inside each source file.

Design facts:

- Every crate uses `tokio` with the `full` feature set (`Cargo.toml:36`). The I/O is inside each layer.
- The API is async only. A caller pulls incoming reports with `receive_message()`. The API has no callback and no stream.
- BER decoding uses the `der-parser` crate, version 10.0 (`Cargo.toml:38`). The TPKT, COTP, and Session codecs are written by hand.
- The Rust edition is 2024. The workspace sets no minimum Rust version.
- The source has no `unsafe` block.

## Coverage by layer

| Layer | Present | Missing |
|---|---|---|
| TPKT | Framing in both directions | Nothing found |
| COTP | CR, CC, and DT encode and decode. DR and ER decode | DR and ER encode |
| Session | CONNECT, ACCEPT, REFUSE, FINISH, DISCONNECT, ABORT, DATA, GIVE TOKENS | ABORT ACCEPT |
| Presentation | CP, CPA, CPR, user data, both abort PDUs | Functional units above the kernel |
| ACSE | AARQ, AARE, RLRQ, RLRE | ABRT. Two `todo!` calls on abort paths |
| MMS | Initiate, Conclude, GetNameList, Identify, Read, Write, InformationReport, GetVariableAccessAttributes, and the three named variable list services | Confirmed error, Reject, Cancel. Several data types, including binary time |

An MMS PDU that the service layer does not expect reaches a `todo!` call (`rusty-mms-service/src/lib.rs:448`). A `todo!` call stops the task with a panic.

## TASE.2 coverage

| Item | Client | Server |
|---|---|---|
| `TASE2_Version`, `Bilateral_Table_ID`, `Supported_Features` | Reads them | No handling |
| Bilateral Table access control | None | None |
| Read data values | VMD scope only | Passes the read to the application |
| Write data values | None | Passes the raw write to the application |
| Data sets | Create, delete, list | Create only. Delete is a `todo!` call (`rusty-iccp/src/lib.rs:664-666`) |
| DS transfer sets | Start only | Parses the start request |
| Transfer reports | Receives them | No send method |
| Information messages (Block 4) | None | None |
| Device control (Block 5) | None | None |
| Both roles on one association | None | None |

## Wire facts that the code fixes

These facts come from a second independent implementation. Make sure that another source agrees with each fact before you rely on it.

- Three data value types are present (`rusty-iccp/src/lib.rs:731-793`). State is a bare bit string. Real with quality is a structure of a floating-point value and a bit string. Discrete with quality is a structure of an integer and a bit string. Time-tagged and extended types are absent.
- Floating point: one exponent-width byte with the value 8, then 4 bytes (`rusty-mms-service/src/data.rs:28-31`).
- The quality bit string has 8 bits (`rusty-iccp/src/lib.rs:796-876`). Bits 0 and 1 hold the state. Bits 2 and 3 hold the validity. Bits 4 and 5 hold the source. Bit 6 is the normal flag. Bit 7 is the timestamp quality.
- Validity values: valid `00`, held `01`, suspect `10`, not valid `11`. Source values: telemetered `00`, calculated `01`, entered `10`, estimated `11`.
- DS Transfer Set: a structure of 13 fields (`rusty-iccp/src/lib.rs:545-560`). The first six are the data set name, start time, interval, TLE, buffer time, and `IntegrityCheck`. The next seven are the conditions, block data, critical, RBE, all changes reported, status, and event code.
- The data set name is a structure of a scope integer, a domain name, and an object name.
- Conditions bit string of 5 bits, in this order: interval timeout, integrity timeout, object change, operator request, other external event.
- `Next_DSTransfer_Set` has domain scope and holds a scope integer, a domain name, and a transfer set name (`rusty-iccp/src/lib.rs:529-540`).
- `Supported_Features`: bit 0 is Block 1, bit 1 is Block 2, and bit 4 is Block 5 (`rusty-iccp/src/lib.rs:461`).
- MMS Initiate: 10 outstanding services each way, nesting level 2, version 1, and parameter support for `str1`, `str2`, `vnam`, and `vlis` (`rusty-mms-service/src/lib.rs:83-108`).

The code does not handle the special variables at the start of a transfer report. It decodes every entry of a report as a data value.

## Disagreements inside the code

- The state bits differ by direction. Decoding maps `01` to tripped and `10` to closed. Encoding maps closed to `01` and tripped to `10` (`rusty-iccp/src/lib.rs:796-811`).
- If the integrity flag is not set, the server does not read the interval. The server also labels the two report modes the wrong way around (`rusty-iccp/src/lib.rs:643-649`).
- The client lists data sets as named variable lists. The server maps a request for named variables to the data set list (`rusty-iccp/src/lib.rs:496`, `rusty-iccp/src/lib.rs:583`).
- If the application answers an item of a read, the server sends no read response (`rusty-iccp/src/lib.rs:340-350`). This comes from the code, not from a test run.
- The conversion of an 8-byte floating-point value reads only 4 bytes (`rusty-mms-service/src/data.rs:53`).

## Quality signals

- 81 tests, all inside the source files. Most are in the COTP and Session crates. The TASE.2 crate has 1.
- Each test runs against the project's own stack. No test uses another implementation or a packet capture.
- The repository has no fuzz target and no CI workflow.
- Each crate has one error enum. Most variants carry a text message.

## Facts that bear on reuse

- The license permits use as a dependency of a `GPL-3.0-or-later` project, and it permits study and reuse of the code.
- The four lowest layers are the most complete part: about 7,300 lines and 62 tests.
- The I/O model is fixed to `tokio` inside every layer.
- The project has one maintainer, with commits up to 2026-11-24.
- The project can act as a second implementation in automated tests, for the features that it has.
