# More implementations, one more free test peer, and forum records

Status as of 2026-12-22.

This note adds to [the prior art note](03-prior-art-and-test-assets.md) and [the community note](12-literature-community.md). It paraphrases all sources. Vulnerabilities and security tools are out of scope.

## Summary

- [N3uron](#n3uron-iccp-server) sells an ICCP server module with a free demo mode. A module runs for two hours, and the user can restart it without a count limit.
- The [COPA-DATA knowledge base](#copa-data-knowledge-base-zenon-process-gateway) records more defects of a real TASE.2 client and server.
- No new open-source TASE.2 implementation appears here. The new code covers MMS, the lower layers, and decoding.
- [open61850](#open61850) is an MMS client and server in pure Python under `Apache-2.0`. Its server rejects the services that create data sets.
- [go-mms-trace](#otfabric-go-tpkt-go-cotp-and-go-mms-trace) is a capture decoder under `MIT`. It ships recorded captures of open IEC 61850 stacks.

Section 5 of the prior art note includes the N3uron peer. Its license still limits the use to evaluation.

Trust words used here:

- Vendor statement: a vendor describes its own product.
- Implementation: the behavior or the claim of one code base.
- Forum statement: a post by a user or a developer, with no test here.

No code was built or run for this note.

## Test peer

### N3uron ICCP Server

| Item | Value |
|---|---|
| Author | N3uron Connectivity Systems |
| Last activity | platform image v1.22.8, 2026-12-08. [Configuration page][n3-cfg] updated 2026-12-10 |
| Language | not stated (closed source) |
| License | commercial, with a free [evaluation instance][n3-eula] |
| Role | server only |
| Conformance blocks | [1, 2, and 5][n3-prod] |
| Platforms | [Windows and Linux][n3-dl], with a [Docker image][n3-docker] for amd64 and arm64 |
| Trust | vendor statement |

Terms of use:

- Each module runs for two hours, and then it stops. The user restarts the demo [in the web interface][n3-lic], as often as necessary.
- The [license agreement][n3-eula] (2022-03-19, section 2c) permits evaluation use at no charge, limited to that run time.
- Section 2d forbids reverse engineering and any way around a license restriction.
- A scripted restart for CI is unconfirmed. Whether a CI job counts as evaluation use is also unconfirmed.
- The image is `n3uronhub/n3uron`. Whether it contains the ICCP module is unconfirmed.

What the module does:

- It serves [State, Discrete, and Real indications][n3-cfg], in the Q, QTimeTag, QTimeTagExtended, and Extended forms.
- It accepts commands, discrete setpoints, and real setpoints. Each one is direct operate or select before operate.
- Select before operate needs a check-back ID and a select timeout.
- The configuration has Virtual Control Center points, domains, bilateral table IDs, data sets, and data set members.
- The default port is 102. It offers TLS with optional client certificates, an IP allow list, and an optional password.
- One server instance takes at most 100 connections.
- For a State source value, 0 gives intermediate, 1 gives off, and 2 gives on. Each other value gives invalid.

The pages state no TASE.2 edition, AP title, AE qualifier, or selector values.

## Product behavior records

### COPA-DATA knowledge base, zenon Process Gateway

| Item | Value |
|---|---|
| Author | COPA-DATA |
| Last activity | 2026-09-15 |
| Language | English |
| URL | <https://selfservice.copadata.com/portal/en/kb/search/iccp> |
| Covers | ICCP client and server of the gateway |
| Trust | vendor statement, short texts with no captures |

The [community note](12-literature-community.md) and [the blog note](16-blog-posts.md) already give five of these records. The table lists others. Each date is the fix date that the article gives. The last three rows have no fix date, so they show the article date.

| Behavior | Fixed |
|---|---|
| A client retried about every 50 ms after a server refused it. The fix waits the set delay of 20 s | [2016-11-18][cd-retry] |
| A server answered a Read with `specificationWithResult` true with a malformed list of VMD-specific names | [2016-07-04][cd-swr] |
| A client expected another extended type than the server sent, and put values on the wrong points. This occurred on change reports only | [2016-06-29][cd-type] |
| A server told the client at Initiate that it supports DeleteNamedVariableList and GetNamedVariableListAttributes, but did not answer them | [2014-06-12][cd-nvl] |
| The order of the items in a report by exception was undefined | [2018-09-06][cd-rbe] |
| A client set all DSConditions together with `RBE` true. The stack hard-coded these values | [2018-02-22][cd-cond] |
| A server did not send the integrity report that the client asked for | [2018-02-22][cd-integ] |
| After the fix, only the invalid bit of the product reaches ICCP quality, as Validity. Other status bits have no effect | [2019-03-08][cd-qual] |
| Time stamps lost the part below 1 ms by truncation, not by rounding | [2021-03-04][cd-time] |
| Under high CPU load the gateway sent the COTP CC TPDU too late for the peer | [2021-01-25][cd-cpu] |
| The T-selector was static. It is now configurable. With a value that is not the default, the gateway checks it and can refuse the connection | [2019-02-15][cd-tsel] |
| A client can check which configured points the server has, and create the data set with those only | [2016-07-15][cd-missing] |
| A client with an empty point list connects and only reads the bilateral table | [2013-12-23][cd-empty] |
| A client can now operate a device with select before operate. Select reads the check-back ID and compares it | [2025-08-29][cd-sbo] |
| The client always addresses a device object as domain-specific | [2025-08-29][cd-sbo] |
| A server accepted a Select but never passed the operate step to the driver, so the remote client got a timeout and a negative response | [2026-09-15][cd-route] |

The type mismatch article adds one wire fact. Change reports listed the variables with VMD-specific names. Integrity reports used the domain-specific form, and the defect did not occur there.

## MMS implementations and lower layers

### open61850

| Item | Value |
|---|---|
| Author | GitHub account `insatomcat` |
| Last activity | version 0.9.32, commit [b22753d][o6], 2026-11-29 |
| Language | Python, with an optional Rust engine for Sampled Values |
| License | `Apache-2.0` |
| Roles | MMS client and server over TCP |
| Trust | implementation |

- The server answers GetNameList, Identify, Read, Write, GetVariableAccessAttributes, GetNamedVariableListAttributes, and Conclude. It [rejects all other services][o6-srv] (`server.py:13-17`).
- Thus a TASE.2 client cannot create a data set on it. It is a peer for the lower layers and for reads and writes.
- The author reports tests against two relay families and [against libiec61850][o6-readme] (`README.md:311`). The project calls itself alpha.

### iec61850 on PyPI (csp0924/iec61850-python)

- Python client and server over the [iec61850-rust](https://github.com/csp0924/iec61850-rust) crates, which the prior art note lists.
- Version 0.16.0, 2026-11-01. License `MIT OR Apache-2.0`. IEC 61850 services only.
- URL: <https://github.com/csp0924/iec61850-python>.

### libiec61850-Go

- A Go port of libiec61850 without cgo, by `PVKonovalov`. License `GPL-3.0`.
- Commit [4bed5af][pvk], 2026-06-19. It has packages for COTP, session, presentation, ACSE, BER, and MMS.
- It covers an MMS client and server for IEC 61850. Trust: implementation, young, with six test files.

### iec61850-cmd

- A Rust IEC 61850 client and server by `alfred-hong`. The crate is version 0.0.1, 2026-10-31, `MIT`.
- The client commands run. The [server does not yet serve][icmd].
- Maintainer origin unconfirmed. No protocol fact is taken from it.

### otfabric go-tpkt, go-cotp, and go-mms-trace

All three are Go libraries under `MIT`.

| Library | Content | Last commit |
|---|---|---|
| [go-tpkt](https://github.com/otfabric/go-tpkt) | TPKT framing of RFC 1006 and RFC 2126 | 2026-12-22 |
| [go-cotp](https://github.com/otfabric/go-cotp) | COTP class 0 service and a full X.224 TPDU codec | 2026-12-22 |
| [go-mms-trace](https://github.com/otfabric/go-mms-trace) | reads pcap and pcapng files. Lists associations, authentication mechanism, services, and reports | 2026-12-09 |

- go-cotp accepts TPDU size codes `0x07` to `0x10` in class 0, although X.224 stops at `0x0B`. It states that [libiec61850 and iec61850bean negotiate the larger codes][cotp-size] (`TP0_API_DESIGN.md:504`). Trust: implementation.
- This adds iec61850bean to what the stack note records for libiec61850 on TPDU size.
- No PLC or IED was [tested from the go-cotp repository][cotp-lim].
- go-mms-trace holds [12 recorded captures of open stacks][trace-cap], with a manifest that records peers and licenses. The traffic is IEC 61850, not TASE.2.
- Its authors compared the decoded MMS PDUs with Wireshark by hand.

### Small Rust building blocks

| Item | Content | License, version |
|---|---|---|
| [tpkt3](https://github.com/JonathanWilbur/asn1.rs/tree/master/tpkt3) | TPKT decoding, `no_std`, no dependencies. Not on crates.io | `MIT`, 1.0.0 |
| [presentation-address](https://crates.io/crates/presentation-address) | the OSI presentation address type with its three selectors | `MIT`, 1.0.1, 2025-08-31 |
| [osi-net](https://github.com/JonathanWilbur/asn1.rs/tree/master/osi-net) | planned OSI transport, session, and presentation stack. The task list is open | 0.1.0 |
| [snap7-proto](https://crates.io/crates/snap7-proto) | TPKT and COTP framing inside a Siemens S7 library | `MIT`, 0.1.0, 2026-05-06 |

### ASN.1 types and framing in JavaScript

- [Wildboar asn1-typescript-libraries](https://github.com/Wildboar-Software/asn1-typescript-libraries) has `mms`, `acse`, and `copp` packages. They describe PDU data types, not a network stack. `MIT`, commit 5e53505, 2026-12-22.
- [st-one-io/iso-on-tcp](https://github.com/st-one-io/iso-on-tcp) has a TPKT and COTP parser and client for S7. `GPL-3.0-or-later`, commit 847f702, 2026-10-16.

### Other tools and stacks

| Item | What it is | License and state |
|---|---|---|
| [IEDExplorer](https://sourceforge.net/projects/iedexplorer/) | C# MMS browser for IEC 61850 with its own MMS ASN.1 parser. It has read, write, select before operate, data sets, reports, and files. Its server simulation uses libiec61850 | `GPL-3.0`, Windows, updated 2025-04-18 |
| [Tester61850](https://sourceforge.net/projects/tester61850/) | IEC 61850 test client by the author of IccpTase2Tester | free for non-commercial and evaluation use, 2026-12-22 |
| [Monfox DynamicOSI](https://www.monfox.com/dosi/) | Java stack for transport, session, presentation, and ACSE over RFC 1006 | commercial. The page offers an evaluation download, terms not read |
| [boeboe/iec61850](https://github.com/boeboe/iec61850) | Go binding to libiec61850 | `GPL-3.0` |

None of these four has a TASE.2 layer that its page states.

## Forum records

### Wireshark question site and mailing list

These posts are about MMS decoding. Trust: forum statement, several of them by Wireshark developers.

| Fact | Source |
|---|---|
| A capture that starts after Initiate does not decode as MMS. Only the setup tells what each presentation context identifier means | [2011 question](https://osqa-ask.wireshark.org/questions/6298/wireshark-cannot-dissect-mms-packets-that-dont-begin-with-initiate/), [2006 list reply](https://lists.wireshark.org/archives/wireshark-users/200608/msg00033.html) |
| The fix is an entry in the Presentation "User Context List", for example identifier 3 as `1.0.9506.2.3` | [2011 question](https://osqa-ask.wireshark.org/questions/1971/problem-with-mms-disector/) |
| Another answer gives identifier 3 as `1.0.9506.2.1`. The prior art note says that Wireshark registers both values | [2021 answer](https://ask.wireshark.org/question/18251/mms-protocol-is-captured/) |
| In Wireshark 4.4.6, the COTP option "Decode ATN TPDUs" stopped MMS decoding. The user cleared it | [2025 answer](https://ask.wireshark.org/question/37033/tpkt-decode-to-mms-is-not-working-in-latest-versions-446/) |
| An MMS floating point value starts with the exponent width. Width 8 with four more octets is IEEE 754 single precision. The answer cites ISO 9506-2 clause 14.4.2.2 | [2023 answer](https://ask.wireshark.org/question/24687/converting-floating-point-mms/) |
| A user captured MMS over the full OSI stack on CLNP and Ethernet | [2006 list post](https://lists.wireshark.org/archives/wireshark-users/200608/msg00032.html) |

### control.com threads

The live site refuses automated reads, so the links go to Internet Archive copies. Trust: forum statement.

| Thread | Content |
|---|---|
| [ICCP over VSAT][cc-vsat], 2001 | A SISCO engineer states that TASE.2 runs over any routed IP network on TCP port 102. Another vendor states that both ends need the same transport profile |
| [ICCP Problems][cc-prob], 2002 | Pointers to vendor and committee pages only |
| [Redundancy of AX-S4 ICCP][cc-red], 2008 | A site peers AX-S4 ICCP with Siemens Spectrum. One logical link stays active, and the standby server then shows bad quality data |
| [MODBUS and ICCP integration][cc-mb], 2014 | Names gateway products from Kalkitech, Cooper, SUBNET, and SISCO |

### Inductive Automation forum

These threads give product choices, not wire behavior.

- A reply in [2024](https://forum.inductiveautomation.com/t/96533) says that Ignition has no TASE.2 support.
- A [2019 to 2024 thread](https://forum.inductiveautomation.com/t/27027) names Triangle MicroWorks and SISCO as sources of ICCP support.
- A [2024 post](https://forum.inductiveautomation.com/t/99583) describes a SISCO server that carries ICCP to system operators, next to Ignition.

## Not retrieved

| Item | Result |
|---|---|
| gitlab.com project search | HTTP 429, rate limit for the address |
| Codeberg repository search | HTTP 403 |
| Bitbucket | no public search across all repositories |
| git.rwth-aachen.de, gitlab.fraunhofer.de, opencode.de project search | HTTP 502, no answer, HTTP 404 |
| Marginalia Search API, public key | HTTP 429 on each query |
| Reddit | HTTP 403 |
| [Elia communication requirements guide, 2025](https://www.elia.be/-/media/project/elia/elia-site/electricity-market-and-system/system-services/how-to-become-provider-documents-technical/20250827_guide-communication-requirements.pdf) | HTTP 403 |
| `aklira/igs-iec-tase2` | no GitHub fork found, no Internet Archive copy of the repository. [The implementations note](15-more-implementations-and-community-sources.md) has a Software Heritage copy of the crates |
| Public TASE.2 project on 16 self-hosted GitLab sites of universities and institutes | not found |

Skipped by origin:

- `slonegd/go61850`, a Go MMS client with its documentation in Russian.
- The `Amigo909090` Node.js add-ons for libiec61850, which have Russian source comments, and the ioBroker adapter that bundles one.
- A NuGet power quality package with its home page on a `.cn` domain.

## Sources

| Title | URL |
|---|---|
| N3uron ICCP Server product page and documentation | <https://n3uron.com/iiot-platform-modules/iccp-server/> , <https://docs.n3uron.com/docs/iccp-server-introduction> , <https://docs.n3uron.com/docs/iccp-server-configuration> |
| N3uron licensing, agreement, downloads, image | <https://docs.n3uron.com/docs/platform-licensing> , <https://n3uron.com/eula/> , <https://n3uron.com/downloads/> , <https://hub.docker.com/r/n3uronhub/n3uron> |
| COPA-DATA knowledge base | <https://selfservice.copadata.com/portal/en/kb/search/iccp> |
| open61850, commit b22753d | <https://github.com/insatomcat/open61850> |
| iec61850-python, commit 32783d9 | <https://github.com/csp0924/iec61850-python> |
| libiec61850-Go, commit 4bed5af | <https://github.com/PVKonovalov/libiec61850-Go> |
| iec61850-cmd, commit ea33cdb | <https://github.com/alfred-hong/iec61850-cmd> |
| go-tpkt, go-cotp, go-mms-trace | <https://github.com/otfabric> |
| asn1.rs, commit b75ceea | <https://github.com/JonathanWilbur/asn1.rs> |
| asn1-typescript-libraries, iso-on-tcp | <https://github.com/Wildboar-Software/asn1-typescript-libraries> , <https://github.com/st-one-io/iso-on-tcp> |
| IEDExplorer, Tester61850, DynamicOSI, iec61850 binding | <https://sourceforge.net/projects/iedexplorer/> , <https://sourceforge.net/projects/tester61850/> , <https://www.monfox.com/dosi/> , <https://github.com/boeboe/iec61850> |
| Wireshark questions and list posts | <https://ask.wireshark.org> , <https://osqa-ask.wireshark.org> , <https://lists.wireshark.org/archives/wireshark-users/> |
| control.com threads, archived | <https://web.archive.org> |
| Inductive Automation forum | <https://forum.inductiveautomation.com> |

[n3-prod]: https://n3uron.com/iiot-platform-modules/iccp-server/
[n3-cfg]: https://docs.n3uron.com/docs/iccp-server-configuration
[n3-lic]: https://docs.n3uron.com/docs/platform-licensing
[n3-eula]: https://n3uron.com/eula/
[n3-dl]: https://n3uron.com/downloads/
[n3-docker]: https://hub.docker.com/r/n3uronhub/n3uron
[cd-retry]: https://selfservice.copadata.com/portal/en/kb/articles/zenpg-iccp-tase-2-when-remote-iccp-server-refuses-association-then-the-client-constantly-attempts-to-reconnect-19-7-2022
[cd-swr]: https://selfservice.copadata.com/portal/en/kb/articles/zenpg-iccp-responds-with-malformed-frame-when-a-remote-iccp-client-sends-mms-read-request-with-flag-specificationwithresult-true-19-7-2022
[cd-type]: https://selfservice.copadata.com/portal/en/kb/articles/while-type-mismatches-zenon-process-gateway-iccp-tase-2-as-client-on-data-set-reception-is-corrupting-value-of-not-mismatched-variables-19-7-2022
[cd-nvl]: https://selfservice.copadata.com/portal/en/kb/articles/process-gateway-iccp-does-not-react-on-services-deletenamedvariablelist-and-getnamedvariablelistattributes-19-7-2022
[cd-rbe]: https://selfservice.copadata.com/portal/en/kb/articles/iccp-driver-in-zenpg-does-not-send-rbe-always-in-the-same-way-19-7-2022
[cd-cond]: https://selfservice.copadata.com/portal/en/kb/articles/iccp-acting-as-client-activate-all-the-dsconditions-plus-the-rbe-true-this-combination-is-not-correct-19-7-2022
[cd-integ]: https://selfservice.copadata.com/portal/en/kb/articles/iccp-acting-as-server-does-not-send-integrity-report-as-decided-by-the-client-during-dataset-creation-19-7-2022
[cd-qual]: https://selfservice.copadata.com/portal/en/kb/articles/in-zenpg-with-iccp-tase-2-server-the-external-variable-quality-flags-are-not-mapped-correctly-19-7-2022
[cd-time]: https://selfservice.copadata.com/portal/en/kb/articles/iccp-process-gateway-external-timestamp-is-deviating-by-1ms-19-7-2022
[cd-cpu]: https://selfservice.copadata.com/portal/en/kb/articles/accessiccp-high-cpu-load-on-startup-and-high-cpu-load-on-connect-of-an-iccp-client-results-in-no-connection-being-established
[cd-tsel]: https://selfservice.copadata.com/portal/en/kb/articles/accessiccp-the-transport-selector-used-by-the-iccp-process-gateway-is-defined-statically-and-cannot-be-changed-19-7-2022
[cd-missing]: https://selfservice.copadata.com/portal/en/kb/articles/optional-check-for-not-existing-variables-in-dataset-in-zenon-process-gateway-iccp-tase-2-as-client-19-7-2022
[cd-empty]: https://selfservice.copadata.com/portal/en/kb/articles/process-gateway-iccp-does-not-start-when-its-client-is-configured-to-not-request-any-variables-19-7-2022
[cd-sbo]: https://selfservice.copadata.com/portal/en/kb/articles/accessiccp-support-for-sbo-as-iccp-client-via-command-processing
[cd-route]: https://selfservice.copadata.com/portal/en/kb/articles/in-pgw-iccp-server-the-feature-sbo-routing-does-not-work
[o6]: https://github.com/insatomcat/open61850/tree/b22753d
[o6-srv]: https://github.com/insatomcat/open61850/blob/b22753d/src/open61850/server/server.py#L13-L17
[o6-readme]: https://github.com/insatomcat/open61850/blob/b22753d/README.md?plain=1#L311
[pvk]: https://github.com/PVKonovalov/libiec61850-Go/tree/4bed5af
[icmd]: https://github.com/alfred-hong/iec61850-cmd/blob/ea33cdb/README.md
[cotp-size]: https://github.com/otfabric/go-cotp/blob/914d346/docs/TP0_API_DESIGN.md?plain=1#L504
[cotp-lim]: https://github.com/otfabric/go-cotp/blob/914d346/LIMITATIONS.md?plain=1#L38
[trace-cap]: https://github.com/otfabric/go-mms-trace/tree/f20ce7d/testdata/captures/interop
[cc-vsat]: https://web.archive.org/web/20240305083715/https://control.com/forums/threads/iccp-over-vsat.4362/
[cc-prob]: https://web.archive.org/web/20240305003031/https://control.com/forums/threads/iccp-problems.6733/
[cc-red]: https://web.archive.org/web/20240525151858/https://control.com/forums/threads/redundancy-of-sisco-ax-s4-iccp-linkmaster-kepserverex.29419/
[cc-mb]: https://web.archive.org/web/20230201025539/https://control.com/forums/threads/modbus-and-iccp-integration.42414/
