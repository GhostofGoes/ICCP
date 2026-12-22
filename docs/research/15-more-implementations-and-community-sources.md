# More implementations: an archived Rust TASE.2 and MMS stack

Status as of 2026-12-22.

This note adds to [the prior art note](03-prior-art-and-test-assets.md) and [the community note](12-literature-community.md). It adds no community article. It is not a complete survey.

## Summary

- Software Heritage holds version 1.0.0 of the `igs-iec-tase2` and `igs-iso9506-mms` Rust crates. The community note lists this project as not retrieved.
- The set has eight crates: a TASE.2 client and server, two command-line tools, and an MMS stack with TLS and two more tools.
- The manifests declare `Apache-2.0`.
- Generated types give component orders and widths that the earlier notes leave open. Examples are the protection event and Device Outage types.
- The code has interoperability limits. Its MMS client proposes application context `1.0.9506.2.5`. Its server omits `Transfer_Set_Name` from reports.
- crates.io reports that the crates do not exist, and the GitHub repositories answer HTTP 404. The reason is not known.

## How to read the entries

- Standard reading: the code cites a clause of the IEC or ISO text. The text was not checked here.
- Implementation: the behavior of this code.
- Recorded test: a test file asserts a result against a peer. The test was not run here.
- Inference: a conclusion from the code that no source states.

No code was built or run for this note. The test project [ferrofire][ff] calls this stack young and possibly AI-assisted.

## Where the archive copy is

Software Heritage visited each crate on 2026-11-08. The releases are dated 2026-11-07. The TASE.2 crates name commit `352519598e6ad60f1cef8d2b374bcf9ef0a198af`. The ferrofire build pins two other commits (`66a7a581`, `075a7984`), and the archive does not hold them.

| Crate | Content | Archive origin |
|---|---|---|
| `igs-iec-tase2-model` | TASE.2 types and MMS conversion | <https://archive.softwareheritage.org/browse/origin/?origin_url=https://crates.io/crates/igs-iec-tase2-model> |
| `igs-iec-tase2-link` | Bilateral tables, data sets, transfer sets, devices, no I/O | <https://archive.softwareheritage.org/browse/origin/?origin_url=https://crates.io/crates/igs-iec-tase2-link> |
| `igs-iec-tase2` | Async TASE.2 client and server | <https://archive.softwareheritage.org/browse/origin/?origin_url=https://crates.io/crates/igs-iec-tase2> |
| `igstase2-client` | Command-line TASE.2 client | <https://archive.softwareheritage.org/browse/origin/?origin_url=https://crates.io/crates/igstase2-client> |
| `igstase2-server` | Demonstration TASE.2 server | <https://archive.softwareheritage.org/browse/origin/?origin_url=https://crates.io/crates/igstase2-server> |
| `igs-iso9506-mms-codec` | BER, TPKT, COTP, session, presentation, ACSE, MMS PDUs | <https://archive.softwareheritage.org/browse/origin/?origin_url=https://crates.io/crates/igs-iso9506-mms-codec> |
| `igs-iso9506-mms-link` | Upper-layer and association state machines, no I/O | <https://archive.softwareheritage.org/browse/origin/?origin_url=https://crates.io/crates/igs-iso9506-mms-link> |
| `igs-iso9506-mms` | Async MMS client and server, `rustls` TLS | <https://archive.softwareheritage.org/browse/origin/?origin_url=https://crates.io/crates/igs-iso9506-mms> |

## Entry 1: igs-iec-tase2 (TASE.2 library)

- Author: the GitHub account `aklira`, which also published FreeTase2. The file headers say "The igs-iec-tase2 contributors".
- Last activity: release 1.0.0, 2026-11-07.
- License: `Apache-2.0` in the manifest ([Cargo.toml][s1]). The crate archive has no license file.
- Roles: client and server, on `tokio`.
- Trust: low ([decision Y11](../decisions.md)), from implementation and standard reading. No vendor peer is recorded.

### What it covers

The client associates, reads and writes data values and data sets, creates and deletes data sets, and starts and stops transfer sets. It receives reports and information messages, and it operates and tags devices ([client.rs:173-204][s2]).

The server enforces a bilateral table for each client. Its module comment lists four gaps: GetNameList, block data reports, critical report acknowledgement, and device events ([server.rs:18-22][s3]).

The server announces only Block 1 in `Supported_Features`, although it also serves devices and information messages ([server.rs:497][s4]).

The MMS services that the client uses are Read, Write, InformationReport, GetVariableAccessAttributes, and the three named variable list services.

### Types (standard reading)

The types are generated from parts 503 and 802 of IEC 60870-6. Each cites a clause and a page.

| Fact | Source |
|---|---|
| RealQTimeTag and DiscreteQTimeTag: value, time stamp, flags. StateQTimeTag: time stamp, state | [iso802.rs:1604-1700][s5] |
| Extended types: value, time stamp, flags, COV. StateExtended: time stamp, state, COV | [iso802.rs:1721-1845][s6] |
| QTimeTagExtended types: value, {seconds, milliseconds}, flags. StateQTimeTagExtended: {seconds, milliseconds}, state | [iso802.rs:1850-1960][s7] |
| Data_Real is `floating-point` 32/8. Data_Discrete is 32 bits. COV is unsigned 16. Commands, discrete setpoints, and CheckBackID are integers of 16 bits | [iso802.rs][s8] |
| Flag bits: validity at bits 2 and 3, current source 4 and 5, normal value 6, time stamp quality 7 | [iso802.rs:1337-1352][s9] |
| DSTransferSet has 13 members. StartTime, Interval, TLE, BufferTime, and IntegrityCheck are integers of 32 bits. EventCodeRequested has 16 | [iso503.rs:831-865][s10] |
| DSConditions bits 0 to 4: IntervalTimeOut, IntegrityTimeOut, ObjectChange, OperatorRequest, OtherExternalEvent | [iso503.rs:893-906][s11] |
| Supported_Features has 12 bits, and bit n-1 is block n. The 8.2.9 type names blocks 1, 2, 4, 5, 11, and 12. An annex G type names all 12 | [iso503.rs:1410-1430][s12] |
| Time stamps are GMT seconds since 1970 (32 bits) plus milliseconds (16 bits). The code limits milliseconds to 999 by its own decision | [time.rs:21-22][s13] |

This code gives these layouts for protection events and Device Outage. The community note lists them as not found.

| Type | Components or bits | Source |
|---|---|---|
| SingleProtectionEvent | event flags, operating time (16 bits), event time (seconds and milliseconds) | [iso802.rs:3162-3190][s14] |
| PackedProtectionEvent | packed event, event flags, operating time, event time | [iso802.rs:3192-3222][s15] |
| Single event flags | bit 0 elapsed time validity, 1 blocked, 2 substituted, 3 topical, 4 event validity, 6 and 7 event state | [iso802.rs:2865-2900][s16] |
| Packed event | bit 0 general, 1 to 3 phases 1 to 3, 4 earth, 5 reverse | [iso802.rs:2970-3000][s17] |
| Outage: new or revised schedule, cancel, actual | three structures. The first seven members are reference ID, owning utility, time stamp, station name, device name, device type, and device number | [iso802.rs:3705-3900][s18] |

The project copies no code from this archive ([decision Y11](../decisions.md)). The generated files derive from IEC text, which has its own copyright (inference).

### Behavior (implementation)

| Area | Behavior | Source |
|---|---|---|
| After Initiate | The client reads `Bilateral_Table_ID` (domain), `TASE2_Version`, and `Supported_Features` (VMD) in one Read | [client.rs:139-171][s19] |
| Mismatch | The table ID is compared first, then the version. A mismatch concludes the association (503 5.3.3.3) | [version.rs:53-63][s20] |
| Designated initiator | A server that is the designated initiator for a peer answers Initiate with error class initiate, code other (503 7.2.2.2.1) | [association.rs:58-63][s21] |
| Start of a transfer set | StartTime 0 means now. A zero interval with IntervalTimeOut is refused. Changes before StartTime are not reported | [transfer.rs:171-188][s22], [transfer.rs:293-296][before] |
| Integrity check | It runs only with RBE | [transfer.rs:380-383][s23] |
| AllChangesReported | One report lists every change, so one point can appear more than once | [transfer.rs:436-448][s24] |
| Block data | The engine picks rule 0 without RBE, rule 1 for positions up to 255, and rule 2 above. The server refuses block data | [transfer.rs:494-535][s25], [server.rs:779-782][s26] |
| Report form | RBE reports list the variables. Other reports name the data set | [server.rs:809-835][s27] |
| Information message | Buffer sizes are 64, 256, 1024, 4096, 16384, and 65536. The first three are examples in 802 6.4, and the rest are a local choice | [information.rs:25-30][s28] |
| IM transfer set | `IM_Transfer_Set` is an association-specific boolean (503 8.3.9) | [client.rs:511-512][s29] |
| Select and Operate | Select reads `<device>_SBO`. Operate writes `<device>` and does not send the CheckBackID. The tag is `<device>_TAG` | [client.rs:407-438][s30] |
| Refused control | A device that is selected, busy, or tagged answers temporarily-unavailable | [device.rs:213-218][s31] |
| Errors | ServiceError access 1, 2, 3 mean unsupported, non-existent, denied. Definition 1, 5, 6 mean undefined, exists, inconsistent | [server.rs:148-175][s32] |

### Limits that affect interoperability (inference)

- When the server takes values, it skips the special members, such as `Transfer_Set_Name` ([server.rs:761-763][s33]). A report then has fewer values than the data set has members.
- The client writes a transfer set without a read of `Next_DSTransfer_Set`, and it sends no `Transfer_Report_ACK` ([client.rs:344-355][s34]).
- The scope in an object name is a signed integer, and the decoder refuses an unsigned one ([iso503.rs:634-655][s35]). The ferrofire project saw the server refuse such a write with DataAccessError 7 ([testing notes][ff]).
- The tag code maps `tag_hi` to value 1 and `tag_lo` to value 2 ([client.rs:522-539][s36]). The validity code of the same project gives the high bit the value 2 ([indication.rs:9][s37]).

## Entry 2: igstase2-client and igstase2-server (test tools)

- Author and date: as entry 1. License: `Apache-2.0`.
- Server: TOML file with domains, points, data sets, transfer sets, devices, bilateral tables, simulated changes, and timed information messages ([config.rs:31-65][s38]).
- Client: get, set, type, members, read, write, create and delete data sets, start and stop transfer, select, operate, and tags ([main.rs][s39]).
- Client defaults: AP-title `1.3.9999.1`, domain `ICC1`, table ID `BT-2026-001`.
- Neither tool has a TLS option.
- Use as a test peer: free under its license. The [ferrofire][ff] project runs both tools as independent peers.

A build from the archive needs local path overrides, because the crates name each other by crates.io version (inference). The documents `docs/igstase2-server.md` and `docs/igstase2-client.md` are not in the crates.

The ferrofire notes give two more observations, on the commits that it pins:

- The client proposes nesting level 2 and rejects a larger negotiated level.
- The client sends a session abort after it receives the RLRE.

## Entry 3: igs-iso9506-mms (MMS stack)

- Author and date: as entry 1. License: `Apache-2.0`. Minimum Rust version 1.85.
- Layers: TPKT, COTP class 0, session, presentation, ACSE, and MMS, as client and server.
- Tools: `igsmms-client` (identify, names, read, write, attributes) and `igsmms-server` (serves a TOML description) ([igsmms-client.rs:71-112][s40], [igsmms-server.rs:32-60][s41]).
- Trust: implementation and recorded tests against one open peer.

| Fact | Source |
|---|---|
| The initiator proposes application context `1.0.9506.2.5`. The responder accepts `.2.5` and `.2.3` and rejects all others | [association.rs:36-41][s42], [association.rs:414-417][s43] |
| Default nesting level is 2, the TASE.2 minimum. A lower negotiated level refuses the association | [association.rs:45-48][s44] |
| Defaults: TPDU size 8192, 8 outstanding requests each way, no selectors | [config.rs:78-95][s45] |

Recorded tests against `server_example_basic_io` of libiec61850 v1.6.2.1 give these quirks:

| Quirk of the peer | Source |
|---|---|
| It negotiates no parameter CBB, so a strict client refuses some requests. The stack has a lenient option | [interop_matrix.rs:165-181][s46] |
| It lists identifiers longer than 32 characters | [interop_matrix.rs:208-221][s47] |
| It answers with data nested deeper than 2 | [interop_matrix.rs:61-62][s48] |
| It refuses a named variable list with a domain-specific name | [interop_matrix.rs:47-48][s49] |
| It proposes application context `1.0.9506.2.3` | [association.rs:38-41][s50] |
| It does not answer the ACSE release request after Conclude | [interop.rs:205-211][s51] |

## Conflicts with the earlier notes

1. The community note says that the two repositories return 404. That stays true, but crate archives exist.
2. [The Rust note](04-rust-building-blocks.md) describes two Rust projects. This is another one, and [the prior art note](03-prior-art-and-test-assets.md) lists it.
3. [The stack note](02-osi-mms-stack-and-security.md) records `1.0.9506.2.3` and `1.0.9506.1.1` from real peers. This stack proposes `.2.5` and rejects `.1.1`.
4. The stack note shows a non-empty parameter CBB in the libiec61850 server answer. The recorded test says that the server negotiates none.
5. The stack note shows that libiec61850 sends RLRE. The recorded test says that the server does not answer the release request.
6. [The application layer note](01-tase2-application-layer.md) says to accept any length of `Supported_Features`. This code refuses fewer than 12 bits.
7. Transfer set widths of 32 bits agree with the INL parser. They differ from the DVGW profile and the json-scada server.
8. A signed scope differs from the INL parser and from the public captures, which use unsigned.
9. One report for all changes differs from opendatacon, which sends consecutive reports.
10. The DVGW profile gives 3072 octets as a usual information buffer. This code cannot send that size.
11. The QTimeTag order agrees with the INL parser and the DVGW profile. It differs from telcon-tase2.

## Not retrieved

| Item | Result |
|---|---|
| <https://github.com/aklira/igs-iec-tase2> and <https://github.com/aklira/igs-iso9506-mms> | HTTP 404 from the GitHub API |
| Commits `66a7a581`, `075a7984`, and `352519598e6a` | not in Software Heritage |
| `docs/capabilities.md`, `PROVENANCE.md`, tool documents, and the test bench of the project | not in the crate archives |
| Test key files in the MMS crate | not opened |
| <https://docs.rs/igs-iec-tase2> | the Internet Archive index lists no capture |

## Sources

| Title | URL |
|---|---|
| Software Heritage, crate origins and file contents | <https://archive.softwareheritage.org/api/1/origin/search/igs-iec-tase2/> |
| Software Heritage, MMS crate origins | <https://archive.softwareheritage.org/api/1/origin/search/igs-iso9506-mms/> |
| Software Heritage, tool crate origins | <https://archive.softwareheritage.org/api/1/origin/search/igstase2/> |
| crates.io API (crate does not exist) | <https://crates.io/api/v1/crates/igs-iec-tase2> |
| ferrofire testing notes, commit 4395d9b | <https://github.com/adamsrnmsu/ferrofire/blob/4395d9bcd6cbab4721eac0c2b3da317a73c210d6/docs/testing.md> |

[ff]: https://github.com/adamsrnmsu/ferrofire/blob/4395d9bcd6cbab4721eac0c2b3da317a73c210d6/docs/testing.md

[s1]: https://archive.softwareheritage.org/browse/content/sha1_git:1b90694bae526ecb0df00edb9af20248b9e32954/
[s2]: https://archive.softwareheritage.org/browse/content/sha1_git:1f30ec2aca7c2fde7ea1b90e7acd1dea8dbe2b47/#L173-L204
[s3]: https://archive.softwareheritage.org/browse/content/sha1_git:4acde3d93d3ccac214c6ec337211a8e224bf4c3b/#L18-L22
[s4]: https://archive.softwareheritage.org/browse/content/sha1_git:4acde3d93d3ccac214c6ec337211a8e224bf4c3b/#L497-L497
[s5]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L1604-L1700
[s6]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L1721-L1845
[s7]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L1850-L1960
[s8]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/
[s9]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L1337-L1352
[s10]: https://archive.softwareheritage.org/browse/content/sha1_git:097498be57c751ac5eca07b94e92528adf96890c/#L831-L865
[s11]: https://archive.softwareheritage.org/browse/content/sha1_git:097498be57c751ac5eca07b94e92528adf96890c/#L893-L906
[s12]: https://archive.softwareheritage.org/browse/content/sha1_git:097498be57c751ac5eca07b94e92528adf96890c/#L1410-L1430
[s13]: https://archive.softwareheritage.org/browse/content/sha1_git:5cc610f50a1600bba23d401eac0020b1c745a4bf/#L21-L22
[s14]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L3162-L3190
[s15]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L3192-L3222
[s16]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L2865-L2900
[s17]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L2970-L3000
[s18]: https://archive.softwareheritage.org/browse/content/sha1_git:2b1670e7043a75593942c47dd87bf572689265e4/#L3705-L3900
[s19]: https://archive.softwareheritage.org/browse/content/sha1_git:1f30ec2aca7c2fde7ea1b90e7acd1dea8dbe2b47/#L139-L171
[s20]: https://archive.softwareheritage.org/browse/content/sha1_git:17427dd1da030453c1adaf007ab675f2b6eb34d4/#L53-L63
[s21]: https://archive.softwareheritage.org/browse/content/sha1_git:42dbca25339a0f514c8309bbd9b9177c89907be5/#L58-L63
[s22]: https://archive.softwareheritage.org/browse/content/sha1_git:6a0f0b2fad73c410a4e8859db62b3c0a7bceb8e8/#L171-L188
[s23]: https://archive.softwareheritage.org/browse/content/sha1_git:6a0f0b2fad73c410a4e8859db62b3c0a7bceb8e8/#L380-L383
[s24]: https://archive.softwareheritage.org/browse/content/sha1_git:6a0f0b2fad73c410a4e8859db62b3c0a7bceb8e8/#L436-L448
[s25]: https://archive.softwareheritage.org/browse/content/sha1_git:6a0f0b2fad73c410a4e8859db62b3c0a7bceb8e8/#L494-L535
[s26]: https://archive.softwareheritage.org/browse/content/sha1_git:4acde3d93d3ccac214c6ec337211a8e224bf4c3b/#L779-L782
[s27]: https://archive.softwareheritage.org/browse/content/sha1_git:4acde3d93d3ccac214c6ec337211a8e224bf4c3b/#L809-L835
[s28]: https://archive.softwareheritage.org/browse/content/sha1_git:514846e8061483994ab6b6c229498c80348cf57b/#L25-L30
[s29]: https://archive.softwareheritage.org/browse/content/sha1_git:1f30ec2aca7c2fde7ea1b90e7acd1dea8dbe2b47/#L511-L512
[s30]: https://archive.softwareheritage.org/browse/content/sha1_git:1f30ec2aca7c2fde7ea1b90e7acd1dea8dbe2b47/#L407-L438
[s31]: https://archive.softwareheritage.org/browse/content/sha1_git:243b8cc292029d7145213da90c718e6e458a49f6/#L213-L218
[s32]: https://archive.softwareheritage.org/browse/content/sha1_git:4acde3d93d3ccac214c6ec337211a8e224bf4c3b/#L148-L175
[s33]: https://archive.softwareheritage.org/browse/content/sha1_git:4acde3d93d3ccac214c6ec337211a8e224bf4c3b/#L761-L763
[s34]: https://archive.softwareheritage.org/browse/content/sha1_git:1f30ec2aca7c2fde7ea1b90e7acd1dea8dbe2b47/#L344-L355
[s35]: https://archive.softwareheritage.org/browse/content/sha1_git:097498be57c751ac5eca07b94e92528adf96890c/#L634-L655
[s36]: https://archive.softwareheritage.org/browse/content/sha1_git:1f30ec2aca7c2fde7ea1b90e7acd1dea8dbe2b47/#L522-L539
[s37]: https://archive.softwareheritage.org/browse/content/sha1_git:344f023365d6a510b455963413cd0b92dc47cfea/#L9-L9
[s38]: https://archive.softwareheritage.org/browse/content/sha1_git:f4bd81008afbf1f7bbb44180029d2c867f006980/#L31-L65
[s39]: https://archive.softwareheritage.org/browse/content/sha1_git:93afd887dba0d87389e636ab7c721b7f3308cdc6/
[s40]: https://archive.softwareheritage.org/browse/content/sha1_git:b1d7075703b5d93631a73075980f6042ed46d488/#L71-L112
[s41]: https://archive.softwareheritage.org/browse/content/sha1_git:2e996b738a5a0a436170fb52c4a5e4b385d24e79/#L32-L60
[s42]: https://archive.softwareheritage.org/browse/content/sha1_git:fa58a9a7b5d49184c47a257642d8abbcf53a34e5/#L36-L41
[s43]: https://archive.softwareheritage.org/browse/content/sha1_git:fa58a9a7b5d49184c47a257642d8abbcf53a34e5/#L414-L417
[s44]: https://archive.softwareheritage.org/browse/content/sha1_git:fa58a9a7b5d49184c47a257642d8abbcf53a34e5/#L45-L48
[s45]: https://archive.softwareheritage.org/browse/content/sha1_git:1d7fbea3602c98e5e2ef556562df5515c0f77d0e/#L78-L95
[s46]: https://archive.softwareheritage.org/browse/content/sha1_git:516eefca5e104f2909a4c7e42f6576dad5f358d2/#L165-L181
[s47]: https://archive.softwareheritage.org/browse/content/sha1_git:516eefca5e104f2909a4c7e42f6576dad5f358d2/#L208-L221
[s48]: https://archive.softwareheritage.org/browse/content/sha1_git:516eefca5e104f2909a4c7e42f6576dad5f358d2/#L61-L62
[s49]: https://archive.softwareheritage.org/browse/content/sha1_git:516eefca5e104f2909a4c7e42f6576dad5f358d2/#L47-L48
[s50]: https://archive.softwareheritage.org/browse/content/sha1_git:fa58a9a7b5d49184c47a257642d8abbcf53a34e5/#L38-L41
[s51]: https://archive.softwareheritage.org/browse/content/sha1_git:7c6dd30b2c374d0090d3091096dfeb59b4f2fa8f/#L205-L211
[before]: https://archive.softwareheritage.org/browse/content/sha1_git:6a0f0b2fad73c410a4e8859db62b3c0a7bceb8e8/#L293-L296
