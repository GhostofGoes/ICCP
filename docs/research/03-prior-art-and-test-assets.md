# Prior art and test assets for ICCP / TASE.2 and MMS

Status date: 2026-12-22.

This note surveys software libraries, their licenses, and interoperability test material.
Vulnerabilities and security tools are out of scope.
Projects whose maintainers appear to be based in China or Russia are left out.

A fact with the mark unconfirmed has no source that states it directly.
Dates are the last commit or release that the linked source shows.

## Summary

- Several independent TASE.2 implementations exist. Each one is young, partial, closed in part, or untested against a second TASE.2 stack.
- The strongest open C base for the layers below TASE.2 is [libiec61850](https://github.com/mz-automation/libiec61850) (GPL-3.0-or-later). It has no TASE.2 layer.
- Other Rust projects besides `rusty-iccp` implement TASE.2. They are [telcon-tase2](https://github.com/janfietz/telcon-tase2), its copy inside [iccp-sim](https://github.com/boosali/iccp-sim), and `igs-iec-tase2` (archive copy only, low trust, [note 15](15-more-implementations-and-community-sources.md)). [ferrofire](https://github.com/adamsrnmsu/ferrofire) has a TASE.2 server (`MIT`, layouts from memory, [note 12](12-literature-community.md)).
- Free TASE.2 peers exist: [json-scada](https://github.com/riclolsen/json-scada) binaries, [IccpTase2Tester](https://sourceforge.net/projects/iccptase2tester/), telcon-tase2, the [opendatacon ICCPPort](https://github.com/neilstephens/opendatacon/tree/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort), and [iccpsim](https://github.com/cB-Sigma/iec61850-sim).
- Wireshark has no ICCP / TASE.2 decoding. It decodes the MMS layer only.
- No public TASE.2 conformance test procedure was found.

## 1. Open-source TASE.2 implementations

| Project | Language | License (SPDX) | Activity | Roles | TASE.2 coverage | Automated tests |
|---|---|---|---|---|---|---|
| [telcon-tase2](https://github.com/janfietz/telcon-tase2) | Rust | [`MIT OR Apache-2.0`](https://github.com/janfietz/telcon-tase2/blob/c84e119/Cargo.toml) | 18 commits, 2026-06-04 to [2026-06-11](https://github.com/janfietz/telcon-tase2/commits/main), version 0.1.0-dev | Client, server | [Blocks 1, 2, 5](https://github.com/janfietz/telcon-tase2/blob/c84e119/README.md). Critical transfer sets, block data, and blocks 3, 4, 6-9 are deferred | [Unit, property, loopback, 12 shell specs, fuzz](https://github.com/janfietz/telcon-tase2/blob/c84e119/README.md). The [latest CI run](https://github.com/janfietz/telcon-tase2/actions) (2026-06-11) failed |
| [iccp-sim](https://github.com/boosali/iccp-sim) | Rust | Crates declare `MIT OR Apache-2.0`. No root license file | [2026-10-29](https://github.com/boosali/iccp-sim/commits) | Client, server (simulator) | [Copies of the telcon-tase2 crates](https://github.com/boosali/iccp-sim/blob/eb0ced6/README.md) plus a JSON configuration. No TLS | Self-test and the copied crate tests |
| [cB-Sigma/iec61850](https://github.com/cB-Sigma/iec61850) `tase2` and [iec61850-sim](https://github.com/cB-Sigma/iec61850-sim) `tase2/sim`, `cmd/iccpsim` | Go, no cgo | `Apache-2.0` | One commit, [2026-10-11](https://github.com/cB-Sigma/iec61850/commits) | [Client through the MMS client](https://github.com/cB-Sigma/iec61850/blob/f121ba3/README.md), [server simulator](https://github.com/cB-Sigma/iec61850-sim/blob/92530d8/README.md) | Types and encodings for blocks 1-5 and 7. The simulator covers transfer sets, critical reports, information messages, and devices. Blocks 6, 8, 9 are absent | Go tests. The authors state that [no independent TASE.2 peer tested it](https://github.com/cB-Sigma/iec61850-sim/blob/92530d8/README.md) |
| [json-scada ICCP drivers](https://github.com/riclolsen/json-scada/tree/4366559/src/iccp) | Go | Driver code [GPL version 3 only](https://github.com/riclolsen/json-scada/blob/4366559/src/iccp/iccp-server/main.go). The TASE.2 library is [closed source](https://github.com/riclolsen/json-scada/blob/4366559/src/iccp/AGENTS.md) | ICCP commits from 2026-06-05 to [2026-12-12](https://github.com/riclolsen/json-scada/commits/master/src/iccp) | [Client](https://github.com/riclolsen/json-scada/blob/4366559/src/iccp/iccp-client/README.md), [server](https://github.com/riclolsen/json-scada/blob/4366559/src/iccp/iccp-server/README.md) | DS transfer sets, information messages, SBO control, bilateral tables, TLS. Block data is not supported. A block list is unconfirmed | Go unit and loopback tests in each driver |
| [opendatacon ICCPPort](https://github.com/neilstephens/opendatacon/tree/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort) | C++ | `Apache-2.0` ([note 09](09-traffic-captures.md)) | 2026, commit 2b4ad03 | [Client, server, and both on one association](https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md) | [Blocks 1, 2, 3, and 5](https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/PICS.md) | ICCP tests that hold octets (note 09). The README reports a live test against a real peer, with the previous design |
| [pyiec61850-ng](https://github.com/f0rw4rd/pyiec61850-ng) `tase2` | Python over libiec61850 | `GPL-3.0` ("or later" not stated) | [v1.6.3.1, 2026-12-21](https://github.com/f0rw4rd/pyiec61850-ng/releases) | Client only | [Discovery, reads, writes, transfer sets, information messages, device control](https://github.com/f0rw4rd/pyiec61850-ng/blob/853a699/README.md). The authors call it "highly experimental" | 416 TASE.2 test functions. The [connection tests mock the native binding](https://github.com/f0rw4rd/pyiec61850-ng/blob/853a699/tests/test_tase2_connection.py) |
| [FreeTase2](https://github.com/aklira/FreeTase2) | Python over pyiec61850 | `GPL-3.0` ("or later" not stated) | 2020-04-29 | Client only | telcon-tase2 reports that it needs a [private patched binding](https://github.com/janfietz/telcon-tase2/blob/c84e119/crates/tase2-test-tools/interop/Dockerfile) | Scripts in `tests/` |
| [fcovatti/iccp](https://github.com/fcovatti/iccp) | C over a [modified libiec61850](https://github.com/fcovatti/libiec_iccp_mod) | README says GPLv3, no license file. The modified library is GPL-3.0-or-later | 2018-07-23 | Client only | [Feeds an HMI from an ICCP server](https://github.com/fcovatti/iccp/blob/4aa1b5d/README.md). Block list unconfirmed | None found |
| [fledge-south-tase2](https://github.com/fledge-power/fledge-south-tase2) | C++ plugin | `Apache-2.0` | 2024-06-14 | Client | [Needs a licensed libtase2](https://github.com/fledge-power/fledge-south-tase2/blob/e90c376/README.md). Not an independent stack | Connection, control, and reporting tests |
| [fledge-north-tase2](https://github.com/fledge-power/fledge-north-tase2) | C++ plugin | `Apache-2.0` | 2024-03-20 (commit), 2024-05-14 (push) | Server | [Needs a licensed libtase2](https://github.com/fledge-power/fledge-north-tase2/blob/50da378/README.md) | Connection, control, and data set tests |
| [fledgepower-filter-tase2topivot](https://github.com/fledge-power/fledgepower-filter-tase2topivot) | C++ plugin | `Apache-2.0` | 2024-06-05 | Data mapping only | No protocol code | Yes |

FogLAMP (Dianomic) TASE.2 plugins: unconfirmed. No public FogLAMP page or repository for one was found.

[hus9an/tase2](https://github.com/hus9an/tase2) and [vaishalichitte8-lang/Tase2](https://github.com/vaishalichitte8-lang/Tase2) have the name but no protocol code.
GitLab project searches for [`tase2`](https://gitlab.com/api/v4/projects?search=tase2) and [`iccp`](https://gitlab.com/api/v4/projects?search=iccp) show no relevant project.

### Conclusions

telcon-tase2 is a readable, permissively licensed Rust reference besides `rusty-iccp`, but its development ran for eight days.
json-scada is the most active implementation, but its protocol code is not readable.
The two projects from cB-Sigma state that no open TASE.2 peer exists to test with.
That statement conflicts with telcon-tase2, which published an open client and server in June 2026.

## 2. Open-source MMS implementations

"MMS" here means ISO 9506 over TPKT, COTP, Session, Presentation, and ACSE.

| Project | Language | License | Activity | Roles | Coverage | Automated tests |
|---|---|---|---|---|---|---|
| [libiec61850](https://github.com/mz-automation/libiec61850) | C, .NET and Python bindings | [`GPL-3.0-or-later`](https://github.com/mz-automation/libiec61850/blob/852d5ec/src/mms/iso_mms/client/mms_client_connection.c), or commercial | [v1.6.3, 2026-12-16](https://github.com/mz-automation/libiec61850/releases) | Client, server | [Initiate, Identify, Status, name lists, variable attributes, read, write, named variable lists, information report, journals, files](https://github.com/mz-automation/libiec61850/tree/852d5ec/src/mms/iso_mms) | Fuzz targets. The [main native suite is a separate repository](https://github.com/mz-automation/libiec61850/blob/852d5ec/bitbucket-pipelines.yml) cloned over SSH |
| [beanit IEC61850bean](https://github.com/beanit/iec61850bean) (was OpenIEC61850) | Java | `Apache-2.0` | 2023-06-23 | Client, server | IEC 61850 services, not a general MMS API | JUnit integration tests |
| [otfabric/go-mms](https://github.com/otfabric/go-mms) | Go | `MIT` | v1.27.0, 2026-12-22 | Client, server | [Read, write, name lists, variable lists, information reports, files, journals](https://github.com/otfabric/go-mms/blob/aa71744/README.md) | Unit tests and [interop tests against libiec61850 and others](https://github.com/otfabric/go-mms/blob/aa71744/INTEROP.md) |
| [otfabric/go-iec61850](https://github.com/otfabric/go-iec61850) | Go | `MIT` | v1.37.0, 2026-12-22 | Client, server | IEC 61850 services | Unit and interop tests |
| [cB-Sigma/iec61850](https://github.com/cB-Sigma/iec61850) `mms` | Go | `Apache-2.0` | 2026-10-11 | Client, server association | [Also event management and journals. No program invocation](https://github.com/cB-Sigma/iec61850/blob/f121ba3/README.md) | Unit tests and [libiec61850 interop in Docker](https://github.com/cB-Sigma/iec61850/blob/f121ba3/README.md) |
| [dscsystems/go-iec61850](https://github.com/dscsystems/go-iec61850) | Go | `GPL-3.0` (its interop manifest says `GPL-3.0-only`) | v0.12.0, 2026-12-22 | Client, server | IEC 61850 services | [libiec61850 interop](https://github.com/dscsystems/go-iec61850/tree/main/interop) |
| [py61850](https://github.com/GuilhermeMarini/py61850) | Pure Python | `AGPL-3.0-or-later` | v0.6.0, 2026-09-29 | Client only | [Discovery, reads, file transfer](https://github.com/GuilhermeMarini/py61850/blob/8a81636/README.md) | Yes |
| [pyiec61850-ng](https://github.com/f0rw4rd/pyiec61850-ng) | Python over libiec61850 | `GPL-3.0` | v1.6.3.1, 2026-12-21 | Client, server | As libiec61850 | Unit and integration tests |
| [bluehaze/node-iec61850](https://github.com/bluehaze/node-iec61850) | Node binding to libiec61850 | No license detected | 2024-11-05 | unconfirmed | unconfirmed | unconfirmed |
| [Scapy](https://github.com/secdev/scapy) | Python | Mostly `GPL-2.0-only` file headers | v2.8.0, 2026-10-02 | None for MMS | [No TPKT, COTP, or MMS layer](https://github.com/secdev/scapy/tree/master/scapy) in the tree at 2e0a851 | Not applicable |

No native MMS stack in C# or Node was found.
C# code uses the [libiec61850 .NET API](https://support.mz-automation.de/doc/libiec61850/net/latest/) or a commercial stack.

[otfabric/iec61850-interop](https://github.com/otfabric/iec61850-interop) (`MIT`, v1.8.0, 2026-11-15) publishes one container image per stack.
The stacks are libiec61850, iec61850bean, dscsystems, iec61850-rust, and cB-Sigma, with common fixtures.
It tests MMS and IEC 61850, not TASE.2.

### Conclusions

libiec61850 is the best open reference for the MMS wire format. It has 1,273 GitHub stars, the most of the MMS libraries here.
Use it as an external peer and as a behavior reference.
otfabric/iec61850-interop gives a ready test setup for the layers below TASE.2.

## 3. MZ Automation libtase2

| Fact | Source |
|---|---|
| Commercial license, with a "Source code available" statement. No public source repository appears in the [MZ Automation GitHub organization](https://github.com/mz-automation) | [Product page](https://www.mz-automation.de/iccp-protocol-library-tase-2-iec60870-6/) |
| Blocks 1, 2, 4, 5. C, .NET, and Java APIs. Linux and Windows | [Product page](https://www.mz-automation.de/iccp-protocol-library-tase-2-iec60870-6/) |
| Editions 1996.08 and 2000.08. Client, server, and dual role. TLS | [Developer guide 2.4](https://support.mz-automation.de/doc/libtase2/manual/latest/tase2_developer_guide.html), updated 2025-04-02 |
| Public API references | [C](https://support.mz-automation.de/doc/libtase2/c/latest/), [.NET](https://support.mz-automation.de/doc/libtase2/net/latest/) |
| Version 2.4.0 (2025-04-07) adds Java example GUI client and server applications | [Release article](https://www.mz-automation.de/13084/tase2libraryupdate/) |
| Evaluation: "We offer free trial licenses." Duration, limits, and redistribution terms are not published | [Product page](https://www.mz-automation.de/iccp-protocol-library-tase-2-iec60870-6/) |

## 4. Rust

### TASE.2, MMS, and ISO layer crates

| Crate or repository | Version | License | Downloads | Last release or commit | Covers |
|---|---|---|---|---|---|
| [rusty-iccp](https://crates.io/crates/rusty-iccp) | 0.9.3 | `MIT OR Apache-2.0` | 211 (25 recent) | 2026-11-07 | TASE.2 (2000.8) |
| [rusty-mms-service](https://crates.io/crates/rusty-mms-service) | 0.9.3 | `MIT OR Apache-2.0` | 362 | 2026-11-07 | MMS service API |
| [rusty-mms](https://crates.io/crates/rusty-mms) | 0.9.3 | `MIT OR Apache-2.0` | 519 | 2026-11-07 | MMS |
| [rusty-acse](https://crates.io/crates/rusty-acse) | 0.9.3 | `MIT OR Apache-2.0` | 690 | 2026-11-07 | ACSE |
| [rusty-copp](https://crates.io/crates/rusty-copp) / [cosp](https://crates.io/crates/rusty-cosp) / [cotp](https://crates.io/crates/rusty-cotp) / [tpkt](https://crates.io/crates/rusty-tpkt) | 1.3.1 | `MIT OR Apache-2.0` | 889 / 1,070 / 1,259 / 1,389 | 2026-11-07 | Presentation, Session, COTP, TPKT |
| [telcon-tase2](https://github.com/janfietz/telcon-tase2) (`mms-proto`, `tase2-proto`, `tase2`) | 0.1.0-dev, no crates.io release found | `MIT OR Apache-2.0` | - | 2026-06-11 | TPKT to MMS (no I/O), TASE.2 |
| [csp0924/iec61850-rust](https://github.com/csp0924/iec61850-rust) (`iec61850-mms` and others) | [0.4.0](https://crates.io/crates/iec61850-mms) | `MIT OR Apache-2.0` | 1,214 (`iec61850-mms`) | 2026-11-01 | COTP to MMS, IEC 61850 client and server. Maintainer origin unconfirmed (accepted, [decision Y](../decisions.md)). About 3,800 tests, [not certified](https://github.com/csp0924/iec61850-rust/blob/824e96e/README.md) |
| [iec61850-kit](https://crates.io/crates/iec61850-kit) | 0.9.0 | `MIT OR Apache-2.0` | 1,010 | 2026-12-05 | MMS client and server, IEC 61850 |
| [iec61850](https://crates.io/crates/iec61850) ([mzaniolo](https://github.com/mzaniolo/iec61850)) | 0.1.0 | `MIT` | 112 | crate 2025-11-22, commit 2026-08-14 | MMS client for IEC 61850 |
| [OpenEnergyStack/iso9506-mms](https://github.com/OpenEnergyStack/iso9506-mms) | 0.1.10 | `Apache-2.0` | - | 2026-03-16 | TPKT to MMS, client side, "under construction" |
| [Daan4/rumms](https://github.com/Daan4/rumms) | 0.1.0 | `MIT` | - | 2025-10-08 | MMS, "in progress", no tests |
| [dscsystems/rs-iec61850](https://github.com/dscsystems/rs-iec61850) | - | [Non-commercial source-available](https://github.com/dscsystems/rs-iec61850/blob/main/LICENSE) | - | 2026-12-22 | MMS client and server, IEC 61850 |
| [tpkt](https://crates.io/crates/tpkt) | 0.1.0 | unconfirmed | 4,920 | 2023-05-21 | TPKT only |

[OpenEnergyStack/iec61850](https://github.com/OpenEnergyStack/iec61850) and [crabiec61850](https://github.com/matheusromaneli/crabiec61850) cover GOOSE and Sampled Values, not MMS.

### The crate named `iccp`

| Fact | Source |
|---|---|
| Owner: `skynavga` (Glenn Adams) | [Owners API](https://crates.io/api/v1/crates/iccp/owners) |
| A placeholder "not yet usable", `Unlicense OR MIT`, 1,451 downloads, released 2021-12-05 | [Crate API](https://crates.io/api/v1/crates/iccp) |
| The listed repository `github.com/skynav/iccp` does not resolve | GitHub |
| Version conflict: the crate record shows `0.0.0`. The version list shows one release, `0.0.1`, which is yanked | [Crate API](https://crates.io/api/v1/crates/iccp) |
| The same project held the name [`mms`](https://crates.io/api/v1/crates/mms) as a placeholder. All its releases are yanked | crates.io |

### `rusty-iccp`: public record

| Fact | Source |
|---|---|
| Created 2026-02-03. 12 releases from 0.1.0 to 0.9.3 (2026-11-07), none yanked | [Crate API](https://crates.io/api/v1/crates/rusty-iccp) |
| No dependent crates | [Reverse dependencies](https://crates.io/api/v1/crates/rusty-iccp/reverse_dependencies) |
| The dependents of `rusty-tpkt` are all crates of the same workspace | [Reverse dependencies](https://crates.io/api/v1/crates/rusty-tpkt/reverse_dependencies) |
| One public issue (2026-09-21): a user wants to build a control center proof of concept. The author answered on 2026-10-04: heavy development, and one connection cannot yet serve both directions | [Issue 1](https://github.com/gazzasaur/rusty-iccp/issues/1) |
| No forum discussion found | - |

## 5. Commercial stacks as interoperability peers

| Product | Free evaluation | Terms | Platform | TASE.2 coverage |
|---|---|---|---|---|
| [MZ Automation libtase2](https://www.mz-automation.de/iccp-protocol-library-tase-2-iec60870-6/) | Trial license on request | Not published | Linux, Windows | Blocks 1, 2, 4, 5 |
| [Triangle MicroWorks Iron](https://www.trianglemicroworks.com/products/testing-and-configuration-tools/iron-pages/overview) test tool | Download | [10-day or 21-day trial on a physical PC](https://www.trianglemicroworks.com/docs/default-source/referenced-documents/tmw-licensing-guide.pdf?sfvrsn=6a7af2ea_0). A virtual machine needs a key from support | Windows | Blocks 1, 2, 5. 1996.8 and 2000.8. Client and server |
| [Triangle MicroWorks libraries](https://www.trianglemicroworks.com/products/source-code-libraries/iec-60870-6) (ANSI C, C++, .NET) | [.NET and C++ evaluation downloads](https://www.trianglemicroworks.com/products/downloads) | As above (unconfirmed for libraries) | .NET: Windows, Linux. C++ evaluation: Windows | Blocks 1, 2, 5 |
| [SISCO AX-S4 ICCP](https://sisconet.com/our-products/ax-s4-iccp/) | No trial on the product page, only "Request a Demo". A 30-day trial in older manuals is unconfirmed | Not published | [Windows](https://www.sisconet.com/products/ax-s4-iccp/sisco-ax-s4-iccp-product-sheet.pdf) | Blocks 1-5, client and server, 1996-08 and 2000-08 |
| [SISCO ICCP PLUS](https://sisconet.com/products/iccp-plus) source toolkit | None stated | Licensed source | ANSI C: Linux, Windows, RTOS | Blocks 1-5, client and server |
| [IccpTase2Tester](https://sourceforge.net/projects/iccptase2tester/) 1.3.0 (DSC Systems) | Free for education, non-commercial use, and evaluation | [Source-available license](https://sourceforge.net/projects/iccptase2tester/files/). "Commissioning, testing or troubleshooting done by or for a business" needs a commercial license | Desktop: Windows. Command line: Linux, macOS, Windows | Client and server simulator, with "Conformance-lite" suites for both directions |
| [json-scada ICCP binaries](https://github.com/riclolsen/json-scada/tree/4366559/src/iccp) | Free | Binaries are committed to a GPL-3.0 repository, but the [library is closed](https://github.com/riclolsen/json-scada/blob/4366559/src/iccp/AGENTS.md). License terms of the binaries are unconfirmed. Needs MongoDB | Linux amd64 and arm64, Windows | See section 1 |
| [AG Test6](https://axongroup.com.co/en/products/ag-test6) (Axon Group) | Demo mode and temporary license | Demo: 10 minutes per session | Windows 10 and 11 | Blocks 1-5, client and server, TLS |
| [JPEmbedded ICCP library](https://www.jpembedded.eu/en/product/iccptase-2-library/) | Evaluation by email request | Not published | Windows, Linux | Client and server. Blocks unconfirmed |
| [DNV UniCA TASE.2](https://www.dnv.com/services/power-grids/digital-system-operations/protocol-testing-for-robust-and-compliant-smart-grids/) simulator and analyzer | None stated | Commercial | unconfirmed | unconfirmed |
| [ABB zenon Process Gateway ICCP](https://new.abb.com/products/1SAS053090R0760/zenon-process-gateway-iccp-tase-2-iec-60870-6) (COPA-DATA) | unconfirmed | unconfirmed | unconfirmed | unconfirmed |
| Oracle Live Energy Connect ([formerly LiveData](https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-cm-guide/G39143.pdf)) | None found | - | Windows services in the guide | ICCP (TASE.2) |
| Emerson / AspenTech OSI OpenICCP | None found | - | unconfirmed | unconfirmed |
| GE Vernova, Siemens, Hitachi Energy | None found. ICCP is part of their control center suites (unconfirmed) | - | - | - |
| [FreyrSCADA](https://www.freyrscada.com/) | No ICCP product listed | - | - | - |

### Conclusions

No commercial vendor publishes a no-cost TASE.2 peer without a limit. The demo of the N3uron ICCP Server comes closest: it limits the run time of each start, not the number of starts ([note 17](17-more-implementations-and-forums.md)).
IccpTase2Tester is a good first peer for a lab without a purchase, because it acts as both ends and ships a Linux command line.
Whether that command line alone can run the server role is unconfirmed.
Version 1.3.0 is new and had no downloads on 2026-12-22.
Its license limits who can use it, so a public CI job must not depend on it without written permission.
json-scada binaries run on Linux at no charge and give a second peer.
IccpTase2Tester and json-scada have the same author, so their libraries can share behavior (unconfirmed).
For a vendor stack with no shared author, request an MZ Automation trial or use the Triangle MicroWorks evaluation.

## 6. Wireshark decoding

No Wireshark release adds ICCP / TASE.2 decoding.

| Fact | Source |
|---|---|
| The source at [9872f11](https://github.com/wireshark/wireshark/tree/9872f11/epan/dissectors/asn1/mms) (2026-12-22) has no TASE.2 code | Repository |
| The display filter reference for [`mms`](https://www.wireshark.org/docs/dfref/m/mms.html) (1.0.0 to 5.0.1) has no ICCP or TASE.2 field. No `iccp` reference page exists | Wireshark documentation |
| MMS source files: `mms.asn`, `mms.cnf`, `packet-mms-template.c` and `.h`, which generate `packet-mms.c` | [epan/dissectors/asn1/mms](https://github.com/wireshark/wireshark/tree/9872f11/epan/dissectors/asn1/mms) |
| It registers abstract syntaxes `1.0.9506.2.1` and `1.0.9506.2.3` and a heuristic over COTP | [packet-mms-template.c](https://github.com/wireshark/wireshark/blob/9872f11/epan/dissectors/asn1/mms/packet-mms-template.c) |
| The preference "Dissect MMS as IEC-61850" is on by default | Same file |
| The `mms.iec61850.*` fields exist from 4.4.0 | [Filter reference](https://www.wireshark.org/docs/dfref/m/mms.html) |

A third-party plugin adds TASE.2 meaning: [chaugan/wireshark-iccp-dissector](https://github.com/chaugan/wireshark-iccp-dissector) (`GPL-2.0-or-later`, v0.8.0, 2026-05-28).
It provides [builds for Wireshark 4.2, 4.4, and 4.6](https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84f/README.md) of the plugin.
It classifies reserved object names by conformance block, decodes point values and quality, and tracks select-before-operate.
The author validated device control with synthetic traffic only.

Conflict: the plugin author states that Wireshark 4.2.3 fixed an MMS abort on reports with many items.
The [4.2.3 release notes](https://www.wireshark.org/docs/relnotes/wireshark-4.2.3.html) name MMS only under updated protocol support and list no such fix.

## 7. Test material

### Packet captures

| Capture | Size | License | Content |
|---|---|---|---|
| [idaholab/icsnpp-iccp `testing/traces`](https://github.com/idaholab/icsnpp-iccp/tree/f27644b/testing/traces) | 46 files in `synthetic` and 10 in `malformed`, about 100 B to 2 KB each | `BSD-3-Clause` (repository) | [Synthetic ICCP parser fixtures](https://github.com/idaholab/icsnpp-iccp/blob/f27644b/testing/traces/README.md): initiate, release, abort, data sets, transfer set parameters, device actions, information messages. The `malformed` files test error handling. Not production-like |
| [chaugan `pcaps/generated/iccp-fictional.pcap`](https://github.com/chaugan/wireshark-iccp-dissector/tree/332a84f/pcaps/generated) | 549 KB | `GPL-2.0-or-later` (repository) | [Generated traffic with invented names](https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84f/README.md): data set definitions and periodic reports. A generator script is included |
| `iccp-phase1.pcap` (same folder) | 42 KB | Same | 310 packets. [Read requests for names from all nine conformance blocks](https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84f/README.md). The server answers each Read that the object does not exist. Only Identify and one name list succeed, so no data or control exchange of a block succeeds |
| [Wireshark `test/captures/mms_coverage.pcapng.gz`](https://github.com/wireshark/wireshark/tree/9872f11/test/captures) | 20.5 KB | `GPL-2.0-or-later`, from the generator script | [Synthetic MMS: every `confirmed` service, IEC 61850 reads, writes, reports](https://github.com/wireshark/wireshark/blob/9872f11/test/suite_dissection.py) |
| [Wireshark wiki `mms.pcap.gz`](https://wiki.wireshark.org/SampleCaptures) | 11.8 KB | GNU GPL with no version stated, from the license page of the wiki. Whether it covers captures is unconfirmed ([note 09](09-traffic-captures.md)) | Real ICCP traffic from 2005, version 1996-08 (note 09) |
| [Wireshark wiki `COTP_Example.pcapng.gz`](https://wiki.wireshark.org/SampleCaptures) | unconfirmed | GNU GPL with no version stated, from the license page of the wiki. Whether it covers captures is unconfirmed ([note 09](09-traffic-captures.md)) | COTP over RFC 1006 |
| [telcon-tase2 hex logs](https://github.com/janfietz/telcon-tase2/tree/c84e119/crates/mms-proto/tests/fixtures/libiec61850) | 5 text files | `MIT OR Apache-2.0` | PDUs exchanged with libiec61850: identify, browse, reads |

Use `pcaps/iccp_with_switchover_anon.pcap` from the chaugan repository only as a local reference for wire structure ([decision Z1](../decisions.md)).
No file, excerpt, name, or point value from it enters the repository, and no test downloads it.
Protocol parameters that were read from it can appear in the notes (decision X11).
Its [commit message](https://github.com/chaugan/wireshark-iccp-dissector/commit/332a84f) says that only IP addresses were rewritten.
It also says that variable names, point values, and payloads are untouched.
The names look like real grid equipment, and the plugin README reports results on real-world captures.
The repository states no permission from an operator.
Treat it as possibly real operational data, and do not copy it into a repository.

No capture of real TASE.2 traffic with a clear publication permission was found. The wiki file `mms.pcap.gz` holds real traffic, and note 09 records its open license point.

### Bilateral Tables and configuration files

| Item | Content |
|---|---|
| [ISO New England OP-18 Appendix A](https://www.iso-ne.com/static-assets/documents/rules_proceds/operating/isone/op18/op18a_rto_final.pdf), rev. 11.1, 2025-08-20 | Column layout of the bilateral table with example rows, the association information form, AP title rules, and commissioning tests. Marked "ISO-NE PUBLIC". No reuse license stated, so link to it |
| [iccp-sim example configurations](https://github.com/boosali/iccp-sim) | JSON for client and server: domain, bilateral table, points, data sets |
| [json-scada ICCP server README](https://github.com/riclolsen/json-scada/blob/4366559/src/iccp/iccp-server/README.md) | Connection parameters and transfer set fields |
| [fcovatti/iccp](https://github.com/fcovatti/iccp/tree/4aa1b5d/client) `iccp_config.txt`, `point_list.txt` | Client connection and point list |
| [IccpTase2Tester](https://sourceforge.net/projects/iccptase2tester/files/) | The guide names `samples/sim.yaml` and `samples/plans` |

No standard file format for a Bilateral Table was found.
One blog reports a CIM profile, `ICCPBLT01`, for the exchange of these tables ([note 12](12-literature-community.md), unconfirmed).
[Note 14](14-more-industry-sources.md) lists a CIM class for the table.
[EPRI TR-113652](https://restservice.epri.com/publicdownload/TR-113652/0/Product) defines the table as the computer form of the agreement.

### Conformance test procedures

| Item | What it gives |
|---|---|
| [IEC 60870-6-702:2014](https://cdn.standards.iteh.ai/samples/19460/492c66592a574c6498538114f262bee3/IEC-60870-6-702-2014.pdf) (preview) | Annex A holds the implementation conformance statement lists for TASE.2, MMS, ACSE, Presentation, and Session. The full annex is paid |
| Same preview, foreword | Blocks 6, 7, 8, and 9 are out of scope in this edition |
| [DNV GL report 10096704 for Adnet](https://adnet.hr/wp-content/uploads/2022/06/19-2152-DNV-GL-Verification-Report-ADNET-ICCP-test-v1.0-for-customer.pdf), 2019-02-25 | Eight test groups: association, periodic data, spontaneous data, commands, connection management, configuration errors, redundancy, documentation. It says the test is not a complete conformance test and gives no certificate. It carries a DNV GL copyright and confidentiality notice, so do not copy its text |
| [ISO New England OP-18A, section V](https://www.iso-ne.com/static-assets/documents/rules_proceds/operating/isone/op18/op18a_rto_final.pdf) | Field acceptance steps: association, data sets, data values, quality |
| [DNV](https://www.dnv.com/services/power-grids/digital-system-operations/protocol-testing-for-robust-and-compliant-smart-grids/) | Commercial TASE.2 test system |

No public TASE.2 test procedure from the UCA International Users Group was found.

### Interoperability reports

| Report | Status |
|---|---|
| [EPRI TR-105552, "ICCP Interoperability Test Version 5.1"](https://www.osti.gov/biblio/103144-inter-control-center-communications-protocol-iccp-interoperability-test-version), 1995 | Four energy management system vendors. OSTI has no full text |
| [EPRI TR-113652, implementation guidelines](https://restservice.epri.com/publicdownload/TR-113652/0/Product), 1999 | Free. Public since 2006, under copyright. Has interoperability case studies (GPU, PEPCO) |
| [Secure ICCP interoperability report, August 2003](https://cdn.osisoft.com/corp/en/media/presentations/td/T_D_2003_West/20b.pdf) | Not retrieved |

## 8. Licensing facts for a `GPL-3.0-or-later` project

| Source license | Can the project include the code? | Basis |
|---|---|---|
| `Apache-2.0` | Yes, in one direction only. Keep the notices | [Apache Software Foundation](https://www.apache.org/licenses/GPL-compatibility.html) |
| `MIT` (Expat) | Yes. Keep the copyright and permission notice | [FSF license list, mirror copy](https://ftp.gwdg.de/pub/gnu/www/licenses/license-list.html), [MIT text](https://github.com/janfietz/telcon-tase2/blob/c84e119/LICENSE-MIT) |
| `MIT OR Apache-2.0` | Yes, under either one | As above |
| `BSD-3-Clause` | Yes | [FSF license list, mirror copy](https://ftp.gwdg.de/pub/gnu/www/licenses/license-list.html) |
| `GPL-3.0-or-later` | Yes | [GPLv3 section 14](https://github.com/mz-automation/libiec61850/blob/852d5ec/COPYING) |
| `GPL-3.0-only`, or a GPLv3 file with no "or later" grant | Yes, but the combined work can then ship only under version 3 (inference from section 14) | Same |
| `GPL-2.0-or-later` | Yes, by taking version 3 (inference) | - |
| `GPL-2.0-only` | No (unconfirmed here) | - |
| `AGPL-3.0-or-later` | Combining is allowed. The AGPL network clause then applies to the combination | [GPLv3 section 13](https://github.com/mz-automation/libiec61850/blob/852d5ec/COPYING) |
| Non-commercial or source-available | No. GPLv3 forbids further restrictions | [GPLv3 section 10](https://github.com/mz-automation/libiec61850/blob/852d5ec/COPYING) |
| Commercial (libtase2) | No. Use it only as an external peer (inference) | - |

Other facts:

- A `GPL-3.0-or-later` project cannot pass GPL code back into the `MIT OR Apache-2.0` Rust projects ([one-way compatibility](https://www.apache.org/licenses/GPL-compatibility.html), inference for MIT).
- libiec61850 is dual licensed. Its authors require a [contributor license agreement](https://github.com/mz-automation/libiec61850/blob/852d5ec/README.md) for more than trivial changes.
- A Go or Python binding that links libiec61850 must ship under the GPL (inference).

### Patents and trademarks

- The [IEC 60870-6-702:2014 foreword](https://cdn.standards.iteh.ai/samples/19460/492c66592a574c6498538114f262bee3/IEC-60870-6-702-2014.pdf) has the general IEC notice: parts can be the subject of patent rights, and IEC does not identify them.
- No patent declaration that names TASE.2 was found. The IEC patent database was not searched directly.
- No trademark statement about "ICCP" or "TASE.2" was found. No trademark register was searched directly.
- cB-Sigma states that [IEC, ISO, and UCA are trademarks](https://github.com/cB-Sigma/iec61850/blob/f121ba3/NOTICE) of their owners.
- The IEC standards are under copyright. cB-Sigma [keeps IEC machine-readable files out of its repository](https://github.com/cB-Sigma/iec61850/blob/f121ba3/PROVENANCE.md).

## Not retrieved

| URL | Result |
|---|---|
| <https://www.gnu.org/licenses/license-list.html> and <https://www.gnu.org/licenses/gpl-faq.html> | No answer. A mirror copy at ftp.gwdg.de is old |
| <https://cdn.osisoft.com/corp/en/media/presentations/td/T_D_2003_West/20b.pdf> | HTTP 526 |
| <https://pdfcoffee.com/usergdaxs4iccp142095pdf-pdf-free.html> | HTTP 403 |
| <https://sisconet.com/images/ax-s4-iccp/MktLit_AX-S4%20ICCP_2022.pdf> | HTTP 404 |
| <https://www.dnv.com/services/iec-60870-6-tase-2-compliance-and-verification-66820/> | HTTP 404 |
| <https://verit.dnv.com/services/tase-2-test-tools-66834> | Host name does not resolve |
| <https://www.oracle.com/industries/utilities/what-is-live-energy-connect/> | HTTP 403 |
| <https://download.copadata.com/fileadmin/user_upload/Downloads/Dokumentation/1100SP0/ENGLISH/Release%20notes/Release_Notes_zenon_Software_Platform_11.pdf> | HTTP 502 |
| <https://docs.copadata.com/?articleId=56052&lang=en&product=supervisor&ver=1500> | Page text did not load |
| `LICENSE.md` of IccpTase2Tester | Not published outside the release archives, which were not downloaded |

## Sources

P means primary (the project, vendor, author, or standards body). S means secondary.

| Title | Publisher | Year | URL | P/S |
|---|---|---|---|---|
| libiec61850 repository | MZ Automation | 2026 | <https://github.com/mz-automation/libiec61850> | P |
| ICCP/TASE.2 product page | MZ Automation | n.d. | <https://www.mz-automation.de/iccp-protocol-library-tase-2-iec60870-6/> | P |
| libtase2 developer guide 2.4 | MZ Automation | 2025 | <https://support.mz-automation.de/doc/libtase2/manual/latest/tase2_developer_guide.html> | P |
| libtase2 2.4.0 release article | MZ Automation | 2025 | <https://www.mz-automation.de/13084/tase2libraryupdate/> | P |
| telcon-tase2 | Jan Fietz | 2026 | <https://github.com/janfietz/telcon-tase2> | P |
| iccp-sim | boosali | 2026 | <https://github.com/boosali/iccp-sim> | P |
| iec61850 and iec61850-sim | cB-Sigma | 2026 | <https://github.com/cB-Sigma/iec61850> | P |
| json-scada | Ricardo Olsen | 2026 | <https://github.com/riclolsen/json-scada> | P |
| opendatacon ICCPPort | opendatacon | 2026 | <https://github.com/neilstephens/opendatacon/tree/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort> | P |
| IccpTase2Tester | DSC Systems (SourceForge) | 2026 | <https://sourceforge.net/projects/iccptase2tester/> | P |
| pyiec61850-ng | f0rw4rd | 2026 | <https://github.com/f0rw4rd/pyiec61850-ng> | P |
| FreeTase2 | AkliRa | 2020 | <https://github.com/aklira/FreeTase2> | P |
| iccp client | Fernando Covatti | 2018 | <https://github.com/fcovatti/iccp> | P |
| Fledge TASE.2 plugins | FledgePOWER (LF Energy) | 2024 | <https://github.com/fledge-power> | P |
| go-mms, go-iec61850, iec61850-interop | OT Fabric | 2026 | <https://github.com/otfabric> | P |
| IEC61850bean | beanit | 2023 | <https://github.com/beanit/iec61850bean> | P |
| go-iec61850, rs-iec61850 | DSC Systems | 2026 | <https://github.com/dscsystems> | P |
| py61850 | Guilherme Marini | 2026 | <https://github.com/GuilhermeMarini/py61850> | P |
| crates.io API | Rust Foundation | 2026 | <https://crates.io/api/v1/crates> | P |
| Wireshark source and documentation | Wireshark Foundation | 2026 | <https://github.com/wireshark/wireshark> | P |
| wireshark-iccp-dissector | chaugan | 2026 | <https://github.com/chaugan/wireshark-iccp-dissector> | P |
| ICSNPP-ICCP test traces | Idaho National Laboratory | 2026 | <https://github.com/idaholab/icsnpp-iccp> | P |
| AX-S4 ICCP page and product sheet, ICCP PLUS page | SISCO | 2026 | <https://sisconet.com/our-products/ax-s4-iccp/> | P |
| Iron, libraries, downloads, licensing guide | Triangle MicroWorks | 2021-2026 | <https://www.trianglemicroworks.com/products/downloads> | P |
| AG Test6 | Axon Group | n.d. | <https://axongroup.com.co/en/products/ag-test6> | P |
| ICCP/TASE.2 library | JPEmbedded | n.d. | <https://www.jpembedded.eu/en/product/iccptase-2-library/> | P |
| Protocol testing | DNV | n.d. | <https://www.dnv.com/services/power-grids/digital-system-operations/protocol-testing-for-robust-and-compliant-smart-grids/> | P |
| Verification report 10096704 (NetVision FEP) | DNV GL, hosted by Adnet | 2019 | <https://adnet.hr/wp-content/uploads/2022/06/19-2152-DNV-GL-Verification-Report-ADNET-ICCP-test-v1.0-for-customer.pdf> | P |
| Live Energy Connect Configuration Manager guide | Oracle | 2025 | <https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-cm-guide/G39143.pdf> | P |
| zenon Process Gateway ICCP catalog entry | ABB | n.d. | <https://new.abb.com/products/1SAS053090R0760/zenon-process-gateway-iccp-tase-2-iec-60870-6> | P |
| IEC 60870-6-702:2014 preview | IEC (iTeh) | 2014 | <https://cdn.standards.iteh.ai/samples/19460/492c66592a574c6498538114f262bee3/IEC-60870-6-702-2014.pdf> | P |
| TR-105552 record | EPRI (OSTI) | 1995 | <https://www.osti.gov/biblio/103144-inter-control-center-communications-protocol-iccp-interoperability-test-version> | P |
| TR-113652 | EPRI | 1999 | <https://restservice.epri.com/publicdownload/TR-113652/0/Product> | P |
| OP-18 Appendix A | ISO New England | 2025 | <https://www.iso-ne.com/static-assets/documents/rules_proceds/operating/isone/op18/op18a_rto_final.pdf> | P |
| GPL compatibility | Apache Software Foundation | n.d. | <https://www.apache.org/licenses/GPL-compatibility.html> | P |
| License list (old mirror copy) | FSF, mirrored by GWDG | n.d. | <https://ftp.gwdg.de/pub/gnu/www/licenses/license-list.html> | S |

## Open questions

1. Does testing for this project count as "non-commercial" or "evaluation" use of IccpTase2Tester? Only DSC Systems can give that answer.
2. Under what terms can the committed json-scada ICCP binaries run in a test lab or in CI?
3. Do you want to request an MZ Automation trial? Its duration and its rules for published test results are unknown. Settled by [decision H1](../decisions.md): open tools only for now.
4. Are these maintainers acceptable sources? f0rw4rd, boosali, chaugan, and OpenEnergyStack give no location. csp0924 gives none and publishes a Traditional Chinese (zh-TW) README. Settled by decision Y: they are normal sources.
5. Are conformance blocks 6-9 in scope, given that the 2014 editions put them out of scope? Settled by decisions C3 and S2: they are a goal, and they come after Blocks 1 to 5.
6. Will the project buy IEC 60870-6-503, -702, and -802 and ISO 9506? Settled by decision G2: the project uses public sources only.
7. The crate name `iccp` is taken. Do you want to ask its owner for it? Settled by decision T12: the name is `tase2`.
8. Does anyone know a utility or vendor that can donate a sanitized capture with written permission?
