# Public ICCP / TASE.2 and MMS captures

Status as of 2026-12-22.

This note lists the public packet captures of ICCP / TASE.2 (IEC 60870-6) and of the layers below it. They are reference input for the tests of `tase2`. ICCP runs as MMS over TCP port 102.

The note paraphrases all sources. Sizes are in bytes. A SHA-256 value is for the file as downloaded, unless the text says otherwise. The word "unconfirmed" marks a statement that no source settles.

Related notes: [prior art](03-prior-art-and-test-assets.md), [academic literature](10-literature-academic.md), and [the ICSNPP-ICCP review](19-icsnpp-iccp-review.md).

## 1. Summary

- Exactly one public capture of real ICCP traffic is usable. It is from 2005, with the same AREVA product at both ends, at version 1996-08.
- That capture is the test fixture of the project. At least ten other places hold the same bytes, often under a name that says IEC 61850.
- One other public capture appears to hold operational data of a real utility. It is restricted.
- Six synthetic or laboratory sets carry TASE.2 names. They hold 70 files. None shows two named ICCP products.
- Nine MMS sets with a license hold 52 files that the project can commit. Their traffic is IEC 61850 or plain MMS.
- Eleven more sources hold 95 MMS files without a clear license. They serve as local references only.
- No public capture of ICCP over TLS was found.
- Real utility captures exist in at least two research groups. Neither group published them.

## 2. Real ICCP captures

### The fixture: Wireshark wiki, 2005

| Item | Value |
|---|---|
| Direct URL | <https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/mms.pcap.gz> |
| Listed on | [Wireshark sample captures][ws-samples], as Manufacturing Message Specification traffic. The page does not name ICCP |
| Local copy | [`testdata/captures/wireshark-wiki/mms.pcap.gz`](../../testdata/captures/README.md), decision B13 |
| Size | 12,049 compressed, 54,287 unpacked |
| SHA-256, compressed | `52b32c696bdb3f6b50cf70375aef072116f4d5cede75adc161ff772b32904b68` |
| SHA-256, unpacked | `9a84e82e438a599d51d3651f188999a2f1f141ee6edb51c3b507558bf4992410` |
| Content | 498 packets in 163.75 s, one TCP connection to port 102 |
| Date of traffic | 2005-07-29 |
| License | GNU GPL, with no version stated, from the [license page of the wiki][ws-license] |

Provenance:

- A sender whose forwarding line names INEEL, a US national laboratory, posted the file to the [Ethereal developer list][ethereal-post] on 2005-09-12. The post calls it the capture of a session startup.
- The post states no terms.
- The wiki repository records the file from 2020-08-11, the date of its import. The person who uploaded it to the wiki is unknown.
- No source states whether the systems were in a laboratory or in production.
- The wiki states that its original content is under the GPL. Whether a capture counts as original content is unconfirmed.

What the capture shows:

- Both ends answer Identify with vendor AREVA T&D Corporation, model `e-terracomm`, revision 2.3.1.
- `TASE2_Version` is 1996-08, and `Bilateral_Table_ID` is `1.0`.
- `Supported_Features` is the octets `fb 00` with 4 unused bits, from both ends.
- COTP is class 0 with a TPDU size of 1024. The TSAPs are `0001` and `0002`.
- The session selectors are `0001` and `0002`. The presentation selectors are `00000001` and `00000002`.
- The application context is `1.0.9506.1.1`. The MMS abstract syntax is `1.0.9506.2.1`. No authentication field appears.
- Both ends propose the same Initiate values: PDU size 32000, 20 outstanding calls in each direction, nesting level 4, and CBB `fb 00`.
- The one association carries requests in both directions.

| Exchange | Count |
|---|---|
| Identify | 7 pairs |
| Read | 6 pairs: version, features, table identifier, and `Next_DSTransfer_Set` |
| GetNameList | 2 pairs, for named variable lists |
| GetNamedVariableListAttributes | 4 pairs |
| Write to a transfer set | 4 pairs, each with a structure of 12 elements, all successful |
| InformationReport | 115, of which 112 come from the port 102 side |

Details for the decoder tests:

- 114 reports name a data set. One report lists 7 variables in its place.
- The detected conditions are `80` in 114 reports and `20` in one report.
- The data types are structure, floating point, bit string, visible string, integer, unsigned, and boolean.
- The values have little variety: 497 of the 514 floating-point values are zero.

The capture has no data set definition or deletion, `Transfer_Report_ACK`, device control, information message, release, abort, or TLS. It stops in the middle of the session. It holds site names.

### Other places with the same bytes

Each file here has the unpacked SHA-256 value above, unless the row says otherwise.

| Place | File | License of the place |
|---|---|---|
| [Ethereal developer list][ethereal-post] | [attachment `bin9hjDSV2pkT.bin`][ethereal-bin] | none stated |
| [Wireshark issue 1229][ws-1229] | [`OID_1.0.9506.1.1.cap`][ws-1229-file] | none stated |
| [ITI/ICS-Security-Tools][iti] | `pcaps/IEC61850/8d7c7db0-9804-012b-b2a6-0016cb8cea27.pcap` | CC BY 4.0 for the repository |
| [ControlThings-io/ctp-samples-protocols][ctp] | same name, folder `IEC61850` | none stated |
| [xeno6696/ct-samples][ct-samples] | same name, folder `Protocols/IEC61850` | GPL v3 |
| [gopacket/gopacket][gopacket] | `layers/testdata/iec61850_mms.pcap` | BSD style |
| [LeargasSecurity/suricata-ics-parsers][leargas] | `tests/mms-iccp/input.pcap` | GPL v2 text |
| [otfabric/go-mms-trace][trace] | in `testdata/captures/public/iti/` | MIT for the repository |
| [f0rw4rd/oida][oida] | `goosestalker_mms_acse.pcap` and `iti_iec61850_session.pcap`, in `tests/fixtures/pcap/mms/` | not recorded |
| [yzy9951/pcap][yzy] | same Git object, not retrieved | not recorded |
| pcapr.net | upload of 2008, no longer available | [terms of 2009][pcapr-tos] restrict copies |

The ITI repository took the file from pcapr.net, as [its README states][iti-readme]. Its license is not a grant from the owner of the capture. The project uses the wiki copy, so this question does not affect the fixture.

One merged file also holds all of the capture: `MMS.pcap` of a Malcolm test repository. It has 1,240 packets in 133,893 bytes, SHA-256 `4d1d087b7f9744df63f9765ddaa1065e64fef259598cf1e6ca5712c9cab60014`. The rest of it is IEC 61850 and MMS service samples, with no more ICCP traffic.

Three sources hold data derived from the capture:

- [netkitty][netkitty] has 6 frames as hex files, under MIT.
- [iso9506-mms][iso9506] has test vectors from public Wireshark captures, under `Apache-2.0`.
- [Wireshark issue 711][ws-711] has a fuzzed copy, `editcap.out.1137891906`. It has 54,287 bytes, SHA-256 `0a960443cafd27d207c65d6cf572df626c00035b0dbe945131dc9864f73a05ef`. No license is stated.

### The restricted capture

One other public capture appears to hold operational data of a real utility, so decision Z1 restricts it. The [prior-art note](03-prior-art-and-test-assets.md) identifies it. It is a local reference for wire structure only, and no test downloads it.

Its protocol version is 2000-08 and it holds 1,896 reports. It shows association setup, identification, name lists, reads, writes, definition and deletion of data sets, and error responses. It shows no release, device control, information message, or TLS. Copies of it inside merged files have the same restriction.

## 3. Synthetic and laboratory ICCP captures

These sets test a decoder. They are not evidence of how real products behave.

| Set | License | Files | Content | Known flaw |
|---|---|---|---|---|
| [idaholab/icsnpp-iccp, `testing/traces`][inl] | `BSD-3-Clause` | 59, of which 14 hold TASE.2 names | initiate, release, abort, data sets, transfer set parameters, reports, information messages, device control, and 10 malformed inputs | See below. The README says that the files do not represent production traffic |
| [DINA-community/icsnpp-pres, `testing/Traces`][dina-pres] | `BSD-3-Clause` | 2 | loopback session at version 2000-08: 15 name lists, 519 reads, 3 writes, 513 type requests, one release | No Identify, so the products are unknown. No reports |
| [ferrofire, `tests/pcaps/iccp`][ferrofire] | `MIT` | 4 | association, reports with one segmented in COTP, malformed inputs, mutated inputs | Built by hand. The author did not compare them with the standard |
| [ConduitScope, `sample_iccp.pcap`][conduit-iccp] | `Apache-2.0` | 1 | 21 packets: association, table identifier read, control object writes, name list | Generated by a script |
| [Arkime, `ot_synthetic.pcap`][arkime] | `Apache-2.0` | 1 | 476 packets of mixed protocols, with 19 MMS frames | Generated by a script. It is only in the Git history |
| Generated set, see the [prior-art note](03-prior-art-and-test-assets.md) | `GPL-2.0-or-later` | 3 | two libiec61850 loopback captures with TASE.2 names, and one scripted capture | The server answers that the objects do not exist. The scripted file has no TASE.2 name, and its layers are incomplete |

Flaws of the icsnpp-iccp set:

- In the `direct-mms-*` files, data PDUs carry one session header `01 00`. Traffic of libiec61850 carries `01 00 01 00`.
- Wireshark decodes those PDUs only as COTP data.
- A second analysis says that several files put data directly into COTP, with no session or presentation layer. The two analyses disagree, and the question is open.
- Do not use these files as proof of the wire format.
- `mms-comparison.pcap` has 7 bare MMS PDUs and no TCP. Its link type is 147.

### Files of the synthetic sets

The hashes of the icsnpp-iccp set are in its file `testing/traces/SHA256SUMS`.

| File | Size | SHA-256 |
|---|---|---|
| [`open_read_write_close.pcap`][dina-open], 4,273 packets | 378,369 | `4ea0c2099b5bb08379ce34a4fa97f5f36dfd93418eb5a98349c56f05ef868406` |
| [`trace.pcap`][dina-trace], 18 packets | 2,030 | `c91699fb8740efb6640eba102a1014216d23cd9fa6ae250316242c6fe3891138` |
| ferrofire `tase2_assoc.pcap` | not recorded | `e48866e8bfb943173e354d1abd76df16f41f9e216c19e90b0b2db60c83719f61` |
| ferrofire `tase2_report.pcap` | not recorded | `30cc5470c00c05cb908c790a26398bc01bdeeeb0e19ee8bc2e23fd2455e23d25` |
| ferrofire `malformed.pcap` | not recorded | `6491fac59b33748e609f61bf61d09da4177542bb0036b7a18a4035a7e6c0fb8d` |
| ferrofire `fuzz.pcap` | not recorded | `25c0be496b845e690b44c271fbe11ef690a4a59eab455eeaeb847cf3f4c62e48` |
| [ConduitScope `sample_iccp.pcap`][conduit-iccp] | 2,785 | `d633e6172395c69471b53b8ab7ed423a2690c4fa31b3467f604e554cde41f9e3` |
| [Arkime `ot_synthetic.pcap`][arkime] | 116,751 | `250ef177d48b051ce758f0f85c64c1b1cdd44cd82a910f265607f8c57b5e71f5` |
| Generated set, loopback capture, 310 packets | 42,204 | `450722feb214b422657889d8a06e1bcbfd049211f9081ef0b6ce2d7ff3124216` |
| Generated set, first loopback capture, 282 packets | 38,428 | `9eefaa76fdd7e8c33782086ec67b10081313db3f9d78e0f8283dfd5e4dd97725` |
| Generated set, scripted capture, 2,429 packets | 549,272 | `c965866886fec3abf8557b8d843f0571c2019164e67c6b873400616c6f9d8e33` |

### Test vectors that are not captures

[opendatacon][odc] is under `Apache-2.0`. Its ICCP tests hold octets, not capture files:

- `InteropVectorsTest.cpp` has two associations. They keep the octet structure of field associations, with invented values.
- `BlockedTransferTest.cpp` has layouts of Block 3 reports. A tag marks the cases that follow captures of real peers.
- `MaceTest.cpp` has an authentication value in the layout of a real peer.

The project does not name the vendors of the real peers. Its README says that peers in captures use version 1996-08.

## 4. MMS captures with a license

The project can commit these files with the notice of their license. None holds a TASE.2 name.

| Set | License | Files | Content |
|---|---|---|---|
| [Wireshark, `mms_coverage.pcapng.gz`][ws-test] | `GPL-2.0-or-later`, from the generator script | 1 | 581 packets: PDUs for each `confirmed` service, errors, and rejects. Synthetic. Most frames have no association |
| [ADSC Zeek MMS parser, `tests/Traces`][adsc] | `BSD-3-Clause` | 23 | one file for each MMS service: files, named variable lists, status, identify, read, write, conclude. Made with libiec61850 1.4.0 and samples from a laboratory |
| [go-mms-trace, `interop`][trace-interop] | `MIT` | 9 | sessions between five open IEC 61850 stacks, on TCP port 1102 |
| [iec61850-explorer, `demo/captures`][explorer] | `MIT` | 6 | browse, reports, select-before-operate, files, logs, and faults |
| [QUT-ZSS-2023-MMS][qut] | GPL v3, see below | 6 | simulated substation with libiec61850: name lists, identify, reads, writes, reports, journals, and rejects |
| [ConduitScope][conduit] | `Apache-2.0` | 2 | a libiec61850 loopback session and a sample file |
| [qnx-iec61850, `evidence`][qnx] | GPL-3.0 | 2 | two demonstration sessions, one with authentication |
| [DINA-community/icsnpp-mms, `testing/Traces`][dina-mms] | `BSD-3-Clause` | 2 | write of a variable list, and an invalid BER input |
| [nDPI, `iso9506-1-mms.pcap`][ndpi] | LGPL-3.0 for the repository | 1 | 22 packets: association, type request, read, error, conclude. The origin of the capture is unconfirmed |

Sources disagree on the license of the QUT set. The file `.dataherb/metadata.yml` of the repository says GNU v3, and a signed declaration says open access. One survey of the repository found no license file. Record the metadata file as the license source before a commit.

The go-mms-trace repository also holds copies of at least 11 ADSC files.

### Files of the licensed sets

| File | Size | SHA-256 |
|---|---|---|
| [`Action 1.pcapng`](https://github.com/CSCRC-SCREED/QUT-ZSS-2023-MMS/raw/6680a7c79c426db88115fffd7f1ff189e36a7842/Datasets/Action%201.pcapng) | 50,854 | `c2e92174ac2b19f771983585f9e53c0795a39eedb88da17156a4fb8c940f72d2` |
| [`Action 2.pcapng`](https://github.com/CSCRC-SCREED/QUT-ZSS-2023-MMS/raw/6680a7c79c426db88115fffd7f1ff189e36a7842/Datasets/Action%202.pcapng) | 50,238 | `f5d4648a01a02c287a309f0a42793364f849160f9eb2a667fbfcf4a06e10a465` |
| [`Action 3.pcapng`](https://github.com/CSCRC-SCREED/QUT-ZSS-2023-MMS/raw/6680a7c79c426db88115fffd7f1ff189e36a7842/Datasets/Action%203.pcapng) | 343,053 | `289cd5737475db449ceb72f80b8c9a126228d2521174a6ffa06fd81bc7292cba` |
| [`Action 4.pcapng`](https://github.com/CSCRC-SCREED/QUT-ZSS-2023-MMS/raw/6680a7c79c426db88115fffd7f1ff189e36a7842/Datasets/Action%204.pcapng) | 271,751 | `7b574a854b3f0cd36c3a611c5939641be15f9aa80144bf6f1864da1b194e2ee0` |
| [`Action 5.pcapng`](https://github.com/CSCRC-SCREED/QUT-ZSS-2023-MMS/raw/6680a7c79c426db88115fffd7f1ff189e36a7842/Datasets/Action%205.pcapng) | 69,168 | `97e8ec6d7a737d0794ba6a8da65b6e97279cd0c194884fe2752cd6d5294e2e6e` |
| [`Action 6.pcapng`](https://github.com/CSCRC-SCREED/QUT-ZSS-2023-MMS/raw/6680a7c79c426db88115fffd7f1ff189e36a7842/Datasets/Action%206.pcapng) | 49,428 | `531ed3aca5c9b75cb47e246c6fb2e0f6b504813863ee1e5b7eb97e7ef23407d9` |
| [nDPI `iso9506-1-mms.pcap`][ndpi] | 2,283 | `f4950e357733e51877a8804bcadb0ec87b7397f4a74a4e4b92fcfa3310dc03e0` |

The sources state no size for the next files.

| Set and file | SHA-256 |
|---|---|
| ADSC `conclude.pcap` | `dacda4438c9b38f7b874100fb198a361254cc2fd698f671a448280aae2fd9896` |
| ADSC `defineNamedVariableList_deleteNamedVariableList.pcap` | `21444f9674c4913f04b8f3abffe785b8a7df7c26cd56b31bee842addfa9627ad` |
| ADSC `fileDirectory.pcap` | `b839f45c42510fcf212dcc9b94e9f51e3a04d88ad61eb358a8ba88dea079f394` |
| ADSC `fileOpenReadClose.pcap` | `eecaff86cb829ef8c2c7ad0606565af3f472be512c2a4a57f37d7f36a97c2d4a` |
| ADSC `fileRename.pcap` | `374a17eceaa0f74ed68ab4d6a2fbb1dd32410856cfeffdfc5a41afc9ad529f34` |
| ADSC `identify.pcap` | `9fa70671c4f49ba5fdf8b7088c74582c215949c5074d0ee0856bec8b618436d7` |
| ADSC `obtainFile.pcap` | `9c89d1ac454765536c79c19f0199366afdd24a5d2ad53c50970428b4af09ad0b` |
| ADSC `status_0.pcap` | `16e5cfd4d462ba9b5e542baac7e00cf3dfacb5a079059dae9c175a79407a77ef` |
| ADSC `status_1.pcap` | `8ce8d222e5f73b8a9f5f3f79f72a0fffb1d5e1ad9ff3d2534cd82ed1db257534` |
| ADSC `status_2.pcap` | `c0acb20bbd5fcd2ab95d5a502895a32d8170feba794c9f862a77fe79285e94d0` |
| ADSC `status_3.pcap` | `07c73743e41e34f61b7ed155700a72f292fa26965f45b3906f0b83a69d2123d3` |
| go-mms-trace `dscsystems_ied-server_ied-controller-libiec61850.pcap` | `53116afeab85abbd64c66bc7655d16847104f2a15e78f60f0eb76b3e4183eb4a` |
| go-mms-trace `dscsystems_mms-server_mms-client-libiec61850.pcap` | `fbce5e2c5bd2d7cd86711410935d17c675cf5846c756667345a479e688b620e7` |
| go-mms-trace `iec61850bean_ied-server_ied-client-libiec61850.pcap` | `dcbc99fdd64353c541f16b5d003f06d451cdb6f16d659435c301c95c6bc378b9` |
| go-mms-trace `iec61850bean_ied-server_ied-reporter-libiec61850.pcap` | `e38fd1c9e1eb12272ed48d4629451b64c4781ce7aa89768831a83cbed3d9aba6` |
| go-mms-trace `libiec61850_ied-server_ied-client-cbsigma.pcap` | `6eb3d478da9293ddd7b063d68561f9098b7664c738ca7e92b95bfc2542284585` |
| go-mms-trace `libiec61850_ied-server_ied-client-dscsystems.pcap` | `0d81a01df98210d4485aed8171687e4c0899b437f485217c4f60ec0d61ade3fc` |
| go-mms-trace `libiec61850_ied-server_ied-client-iec61850bean.pcap` | `e1aa9694ee0ffd7b7a7875c4ef9d6e1ad04b41a86f5948f528c5c175663a78d5` |
| go-mms-trace `libiec61850_ied-server_ied-reporter-iec61850-rust.pcap` | `3de7cdaeb22c327691f1e1884d7ca65495c60d9813751390f59c55e07f11ea7e` |
| go-mms-trace `libiec61850_mms-server_mms-client-iec61850-rust.pcap` | `d598a7e907a1f1aa9dff36c0c5e8d8c42875687212719f6ecd0c900fb0064a3e` |
| iec61850-explorer `01-hmi-browse-and-poll.pcapng` | `d04322524cc965dd9b340cbdf671611350eaf6f1c95ffe883a86579875865025` |
| iec61850-explorer `02-reports.pcapng` | `c40d8d34e51c7fc0fa5a0d585816beb2abc172a5ff44bdc81a5ea2aaad47ec7e` |
| iec61850-explorer `03-control-sbo.pcapng` | `fd7f51a32753baa17722cb8f815a994ce9f0e26544d17af5b8f3ba71042409df` |
| iec61850-explorer `04-settings-files-logs.pcapng` | `b631feeb47edcc54ad997bc3e8ded1d9f393584beb7153a3ce8746e38c28ad9a` |
| iec61850-explorer `07-station-fault.pcapng` | `2f925da1acdbc15dc2bffd361d44e09cc034861a23d771f7295f74d9837cedf7` |
| iec61850-explorer `08-problems.pcapng` | `17972dca70c6cb1efee50d63c6021df103df58237198d950f028dccfb45a7884` |
| qnx-iec61850 `mms-demo.pcap` | `c634c4d145b9f3e026ea97956e105c7dc5d2b0769bf148ff3067fa396dd11fe0` |
| qnx-iec61850 `mms-demo.pcap` | `d9021def87ede60663cf3e3aaa02283295e56bcd1e310181d34e692bd153b0a9` |
| icsnpp-mms `garbage-ber.pcap` | `8ca40d25ebf68ffee87fe70244d9cec0395b0b192605a91e5b2baf9a07c2643b` |
| icsnpp-mms `varlist-write.pcap` | `bb69383e2155c230c01c7cba7bbeb8ff10a1fe7b3b415f5ef92a419ccdbf52a0` |
| ConduitScope `libiec61850_loopback_capture.pcap` | `c9254177f2683545fe6a2c349e783f1b23638da747fea3d63aed0ebe90aec644` |
| ConduitScope `sample_mms.pcap` | `b62403958fad8fdd51a1db2c1a369ef1299155f8b8a95e9e5f037fffb51c9c13` |

For the other 12 ADSC files and for `mms_coverage.pcapng.gz`, no hash is recorded here.

## 5. MMS captures with no clear license

These files are local references. A local script can download them by URL and hash. The project does not commit them.

| Source | License | Files | Content |
|---|---|---|---|
| [ITI/ICS-Security-Tools, `pcaps/IEC61850`][iti] | CC BY 4.0 for the repository. The files come from pcapr.net | 24 | small files for one service each, a session with an Identify answer, and a mixed MMS and GOOSE file |
| [suricata-ics-parsers, `tests`][leargas] | GPL-2.0. Whether later versions apply is not stated | 6 | small inputs: authentication, data sets, a segmented file, control |
| [ctp-samples-protocols][ctp] | none stated | 1 | 118 MMS frames, mostly name lists |
| [EmreEkin/ICS-Pcaps, `IEC61850`][emre] | none stated | 12 | large browse and read sessions, up to 1.4 MB. Vendor names come from the file names only |
| [libiec61850 issues][lib-20] 20, [45][lib-45], [57][lib-57], and [75][lib-75] | none stated | 7 | select and operate, a report, 276,000 packets with segmented COTP, and file services |
| [go-iec61850 issue 28][go-28] | none stated | 1 | 20 packets: association, one read, conclude, with an ABB device |
| [fledge-south-iec61850 issues][fledge-37] [35][fledge-35], [36][fledge-36], and 37 | none stated | 3 | report control blocks and 21 reports, on TCP port 49152 |
| [Wireshark issue 4404][ws-4404] | none stated | 1 | initiate, 39 read pairs, and 1 write, from 2010 |
| [rom/otinv][otinv] | none stated | 1 | one small write |
| [haolipeng/ics-pcaps][haolipeng] | none stated | 38 | 14 read files, one for each data type, 7 write files, file transfer, segmented download, and two sessions of about 750 MMS frames each |
| [TajangSec/2026ZJICS][zjics] | none stated | 1 | contest file with 1,518 MMS frames. It is unconfirmed whether it holds attack traffic |

The last two sources are by authors in China. The project uses their files only and takes no facts from their text (decision L11).

Some ITI files put MMS directly into COTP. They are useful as unusual input, but they do not show a full stack. Three more EmreEkin files (`iedscout`, `pres`, and `pres1`) start in the middle of a session and do not decode as MMS.

Two GitLab projects hold copies of 22 of these files, with the same hashes. They add no MMS content.

### Files from ITI

| File | Size | SHA-256 |
|---|---|---|
| [`iec61850_get_name_list.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/iec61850_get_name_list.pcap) | 1,905 | `df6656f18413f93b4c1b6033b31feeb66d4bbb41d355a07083b5eee78be07ace` |
| [`iec61850_get_variable_access_attributes.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/iec61850_get_variable_access_attributes.pcap) | 1,902 | `a3e3b66b01a7d09748df1fa6f697e53a5d1236a798314e37e212cddca4aa6d78` |
| [`iec61850_read.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/iec61850_read.pcap) | 1,915 | `81ac83a1ec8a40914a8dab5e39d29b0862fb092e692b9a2a897bc51af11912bb` |
| [`iec61850_release.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/iec61850_release.pcap) | 1,568 | `9a5c1a07789aa97edaff43780bdd5117e7eb9942a97c6549946652180aa8d2e5` |
| [`iec61850_write.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/iec61850_write.pcap) | 1,913 | `8c67c46f0e0dbb15b5a63ed615f829fe9e742b9a4bf0294cfd1b5809af16b8d5` |
| [`mms-cancelRequest.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-cancelRequest.pcap) | 1,546 | `db11493d82456b9ccec8e569ab79aa4e003b9ce31a9564b0250a86cd87740346` |
| [`mms-confirmedRequestPDU.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-confirmedRequestPDU.pcap) | 1,548 | `517fce4606fc5a7c3b4b7842d1f5b29e0d75ee80e0906f7de75c729dca5cd73c` |
| [`mms-deleteProgramInvocation.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-deleteProgramInvocation.pcap) | 1,576 | `0722ac4889dab45f7fdfd513b814cd428ec05691d90a189b978431bb9c56ec12` |
| [`mms-getAlarmSummary.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-getAlarmSummary.pcap) | 1,557 | `0ef3a3cf81a87543c38f8ee01ac5dc3e08b726d474d6fb89e9516636467e0d75` |
| [`mms-getDomainAttributes.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-getDomainAttributes.pcap) | 1,568 | `dd925808ce6d26cbc5f44a94c25e198f74e570fbddda51a35b4a231c81d22ecb` |
| [`mms-initiateDownloadSequence.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-initiateDownloadSequence.pcap) | 1,905 | `9d9a836a8e308dfedd6b565e7ee98c98fdc3061e88fc4d7536a22299a7a0e0e0` |
| [`mms-initiateUploadSequence.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-initiateUploadSequence.pcap) | 1,572 | `a46b73b7f253177c017d5c11c8bdc88e41ffd27790dba08fbb49f6d6690eac12` |
| [`mms-killRequest.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-killRequest.pcap) | 1,577 | `2671be6c899370cc53499ebae4c3fa5ea8fe8c09b22fe2484d8bf617beead3d9` |
| [`mms-readRequest.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-readRequest.pcap) | 1,277 | `6b445ad695c740f42dd2045eca7c74f0c7f470983b86eed3de020f95ebf1c488` |
| [`mms-relinquishControl.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-relinquishControl.pcap) | 1,881 | `5911395dacb6daba848c76f702c072d85ddf01e74461e91289376b18556c2805` |
| [`mms-resetRequest.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-resetRequest.pcap) | 1,577 | `64480a5164df38bf5001202ec231f029ba8e1199e3a6f96b96f594a0a729ec3a` |
| [`mms-resumeRequest.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-resumeRequest.pcap) | 1,577 | `f53e3bd63ec54ba537d7de474fbaf15992208c85e4c7c22d4625b47bb7d505cf` |
| [`mms-startRequest.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-startRequest.pcap) | 1,906 | `b5a55177b2344dbe5c95263bd31b78797776c62b334642140f91bd8a79097e63` |
| [`mms-stopRequest.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-stopRequest.pcap) | 1,906 | `8ce1b9ecee08ac1af99579eafefb8398cad8c49c1cd74b5a88de7fa35df9099a` |
| [`mms-takeControl.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-takeControl.pcap) | 1,881 | `54a4255c7674b7d22b246ebdb915291778f2834584f7720e1b3f6f4fbc178c68` |
| [`mms-terminateUploadSequence.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/MMS%20-%20Specific%20Commands/mms-terminateUploadSequence.pcap) | 1,884 | `dd8679082a95f40a8dee0d1f802c0bff817934ecbddc245fbc0a8d45c3c32a10` |
| [`Sample_File_MMS_and_GOOSE.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/Sample_File_MMS_and_GOOSE.pcap) | 43,379 | `50e405f9dbca335dcf457424a8e8ad04caa6fc85b81671e7ddb5ba8a99567c30` |
| [`piccolo.pcap`](https://github.com/ITI/ICS-Security-Tools/raw/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/piccolo.pcap) | 838 | `5e6d24a3729c1ca69aabd4c3da3d5d9d158e06b0b10c2e6d9399e64622293a0a` |

The other ITI file is `iec`, with 26 packets and no file extension. No hash is recorded here.

### Files from EmreEkin and ControlThings

| File | Size | SHA-256 |
|---|---|---|
| [`GOOSE and MMS.pcapng`](https://github.com/ControlThings-io/ctp-samples-protocols/raw/19a7767530df906f312267594b31868a7640f640/IEC61850/GOOSE/GE%20-%20Multilin%20UR%20-%20Digital%20Protection%20Relay/GOOSE%20and%20MMS.pcapng) | 1,139,812 | `89136f557cd0e91bd8e40d1c4865de0b9f888c474949ee37fbd86ec572e59d6a` |
| [`ABB1.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/Substation/ABB1.pcap) | 1,319,528 | `0b9fba23560c33ab88aeec16b55613b1472aa2a2abace421a4c7e698f3834f5e` |
| [`ABB2.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/Substation/ABB2.pcap) | 1,329,584 | `db4edc4e62ba3ea35c4dde381804096f63f27c777dd78ecd0d46c19ec6aa4897` |
| [`ABB3.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/Substation/ABB3.pcap) | 1,334,381 | `4e62f44bbfca34e8747687561213b7e78bf987ae52c9480de310eacf83ad4712` |
| [`circuit.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/Substation/circuit.pcap) | 1,287,952 | `6243f44df091462c1541336d7dc06bcef183526827fb2bbfdc721bdebfe60890` |
| [`simens.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/Substation/simens.pcap) | 154,324 | `7751603c033a455c36162fb360f70fbb2bd264a18df54a519e3240a50c3ca339` |
| [`simens_merge.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/Substation/simens_merge.pcap) | 151,656 | `276d390fdfc3c560bce95c557a256d3ba58f7852300e61ac4dca7c2a1b4aabb8` |
| [`wamp.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/Substation/wamp.pcap) | 145,658 | `68025856db04d11a545cb29a72f012838f999b11bf48e4734d1fe16d6df88b26` |
| [`mms1.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/mms1.pcap) | 220,739 | `9dd328d2233508f2b70fd0ce8cd0ad596432f26eeb366b0ac62914c5369130a9` |
| [`mms2.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/mms2.pcap) | 1,406,725 | `de48cd68ed387559bcaaf91b04265b6b74a459dc9c2c68098f25a506846eb9b4` |
| [`mmsy.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/mmsy.pcap) | 340,364 | `c0fc5674998dfdfdc32e3f05ba784bdae710f2f3c940ec0e2ebd738d9cd8f897` |
| [`mmsy1.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/mmsy1.pcap) | 349,760 | `1b8983ec32bddfb4a4d13834d0fb52e3de694570bfae739f3380bda7d4a5d718` |
| [`setvalue.pcap`](https://github.com/EmreEkin/ICS-Pcaps/raw/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850/setvalue.pcap) | 1,916 | `347a40bff7fe2b1867488b410929fae9a0fffefaa4cec937471b3b4d1ef8387a` |

### Files from issue trackers

| Issue and file | SHA-256 |
|---|---|
| fledge-south-iec61850 35, `MissingDataSetPath.pcap` | `7364b8086d3e3a909fe344a25ddf54364b647d998ad52fe2c7d595c204b664d2` |
| fledge-south-iec61850 36, `Incorrectrcb_ref_handling.pcap` | `63266458d638af9423e0bd9323d77dc103124f90aa38159890b782eba172b77f` |
| fledge-south-iec61850 37, `WorkingReportControl.pcap` | `7499c60f9b0bb0714f52571dc7a658f6a4fcf2978b6d38ad7d8e72d612f1daa8` |
| go-iec61850 28, `iec61850ctl-0.8.0_get-object.pcapng` | `989a4ef40e542c45a6e6603e6734e55be3a2ef0b2c729e336f499df6739db614` |
| libiec61850 20, `Select.pcapng` | `80d1b0b9f55c725afdf87130d54941dd874a8f8e799942b60d873a3bba7e8af8` |
| libiec61850 20, `SelectWithValue.pcapng` | `73de599395a3ef9af49e33bdd2cc807a5da66b8e57653f0110d5f06223a2ae61` |
| libiec61850 20, `Operate.pcapng` | `463dbd862bb5968f5d0ff9fce72ddaa9563702ffd8f62768db8c33254dd0d7a2` |
| libiec61850 20, `SelectWithValueOnSimulator.pcapng` | `f066465e53f321246daef559700db556af06599b30c047b6e307a7dced798442` |
| libiec61850 57, `wireshark.pcapng` | `90bfbd5598ad3b7950b8bd143f57f6a6abf92560a29949d2db172df551132d2c` |
| libiec61850 75, `Wireshark.pcapng` | `840c298de7be7296dc5561dc9c82f46a53703d105df346e42c80289e0a7a1d6a` |
| Wireshark 4404, [`MMS-61850.pcap`](https://gitlab.com/-/project/7898047/uploads/6e9952ed07d61fe22eb27909de42825a/MMS-61850.pcap) | `1ee33e045080cc5eabac24bd36b9b0417e819bae9969e3d3ca5dadcce9effac0` |

The file of Wireshark issue 4404 has 25,865 bytes. The file of libiec61850 issue 57 has 78.8 MB. No hash is recorded for the file of issue 45.

### Files from haolipeng/ics-pcaps

| File | Size | SHA-256 |
|---|---|---|
| [`cancel_response.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/cancel_response.pcap) | 1,738 | `d8ba454f427b6a65c11df53582f768fee6acf67bfd33642ba93f56742b3c8be9` |
| [`client-server-mms-clean.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/client-server-mms-clean.pcap) | 1,108,180 | `4819e5f35aee3a702a333bb95c91a880c7f0866118f9c1f2f399f53d45b25ac6` |
| [`client-server-mms.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/client-server-mms.pcap) | 1,081,534 | `d73e4eb51aaa9ccf3db12d217e6cc0925a6d636e3bb009a4a48caf22300dbcd1` |
| [`conclude_error.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/conclude_error.pcap) | 1,445 | `842167e151f924c938e6fae8d58d3f4e438b31a0c7b6587417ce8a6f9fdcbf71` |
| [`get_name_list_full_response.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/get_name_list_full_response.pcap) | 1,815 | `988c0545b64997ea05200264ecdfe642778912a203ed2e051a6a4721f4132742` |
| [`iec61850_full_session.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/iec61850_full_session.pcap) | 21,374 | `2c8603f7dad21ec761317b178cf205786826b70ee219f676cb242d05fd0c5d53` |
| [`iec61850_get_named_variableList_attributes.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/iec61850_get_named_variableList_attributes.pcap) | 21,374 | `3e6fafee3fff88511eb3b750ba4d271af895bd15c1eef75e8b5d53d42e4fbb97` |
| [`iec61850_read_variable_list_name.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/iec61850_read_variable_list_name.pcap) | 1,761 | `b2a123d2f953e44fa240aeaf714a91f00dddfaed8bce0bc29e800fc24aa0d9a4` |
| [`initiate_error.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/initiate_error.pcap) | 1,134 | `97869da00edec950a45aa43e98b4e06c0da8380f0f3b7e2159f1868a76a5823e` |
| [`mms-readRequest.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms-readRequest.pcap) | 1,794 | `446d322be5ace29b50a4663037a9fb016460bd362db6815209987f2389a3d119` |
| [`mms_top_level_remaining.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_top_level_remaining.pcap) | 411 | `c7a63cb80025ad1cd3927de349458a69131fae716c5ce69e4b1b7e1e68c3888e` |
| [`read_response_with_data.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/read_response_with_data.pcap) | 1,548 | `c2907fcd536e545bf8e464e8687181146a2a48ca160ac22cfcb6aa9da8f0785b` |
| [`unconfirmed_information_report.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/unconfirmed_information_report.pcap) | 1,640 | `6c87a5aae83dbfec9d0d4152206de2674ee039f024d05bdac27dc60eeba79330` |
| [`mms_file_transfer/iec61850_mms_file_download.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_file_transfer/iec61850_mms_file_download.pcap) | 2,976 | `4e46bcd9bce33b6a836439c1dc67ec14a3820561f2e6ff99602586d74a7cebc3` |
| [`mms_file_transfer/iec61850_mms_file_upload.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_file_transfer/iec61850_mms_file_upload.pcap) | 1,894 | `1d9a6910adaf36c7c078d8ed51853bbb636cc38ec28db0f677d090477bd6e956` |
| [`mms_firmware_write/iec61850_mms_firmware_segmented.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_firmware_write/iec61850_mms_firmware_segmented.pcap) | 2,580 | `ba9c0be434c8b91bbd9cc1994390047f936a8a49242da7b5e1106329470cce88` |
| [`mms_firmware_write/iec61850_mms_firmware_segmented_multi.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_firmware_write/iec61850_mms_firmware_segmented_multi.pcap) | 2,944 | `bbb475ce8a143ea74d3b0ab702c45e8f9f119353328a469162fb2e9c069d5bd3` |
| [`mms_read_data_choice/iec61850_mms_read_data_array.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_array.pcap) | 1,820 | `d040c91e48e8db84b55fa921fdd9ac633aaa9c7a1f62ca79a9dcce8efa92b583` |
| [`mms_read_data_choice/iec61850_mms_read_data_bcd.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_bcd.pcap) | 1,814 | `dc33a0e6940f29d34e8162e73aef5c9f189f0754fec3fa045af4b83a1958cf83` |
| [`mms_read_data_choice/iec61850_mms_read_data_binary_time.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_binary_time.pcap) | 1,825 | `a49dda500441b0752a5b609a6eb08d96b665808001fa8ca97d0f034f197035bf` |
| [`mms_read_data_choice/iec61850_mms_read_data_bit_string.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_bit_string.pcap) | 1,820 | `88eee07af73d789e96c3a45e6712dd4c5bdf4fcb9e63a69af8d74225f5437c02` |
| [`mms_read_data_choice/iec61850_mms_read_data_boolean.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_boolean.pcap) | 1,817 | `f4d8297014ac1873d29b2a245ae3a3fe8d533bc5ab71647c616e6ec27f2b9544` |
| [`mms_read_data_choice/iec61850_mms_read_data_boolean_array.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_boolean_array.pcap) | 1,823 | `1e10ecb7d5e640cf915f70304dcd8ee1888771d43dedc2f578c22c15fe023079` |
| [`mms_read_data_choice/iec61850_mms_read_data_floating_point.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_floating_point.pcap) | 1,819 | `ca6f57eda48627ec1c85d4b861cb089fd13aa104991ad2379c32c994d8ff37f8` |
| [`mms_read_data_choice/iec61850_mms_read_data_integer.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_integer.pcap) | 1,817 | `c9d092a32a21722ce0087cbdedf34f07db201fa4441ed03280fb63a6e1b4c9c6` |
| [`mms_read_data_choice/iec61850_mms_read_data_mms_string.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_mms_string.pcap) | 1,821 | `b0614e433011db056ae81b3e9b24e963f279a49dd5dd4a1a34f914e7dd26dab0` |
| [`mms_read_data_choice/iec61850_mms_read_data_octet_string.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_octet_string.pcap) | 1,818 | `35df8d4df8841e0684e3e0aeace8645e866945f5134afb3b49fe37eaa01bb4c8` |
| [`mms_read_data_choice/iec61850_mms_read_data_structure.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_structure.pcap) | 1,827 | `71b9c4be2b5037cd9e7bb0302c8bdd638779bcaa0739067b17c2fb110cc6d1aa` |
| [`mms_read_data_choice/iec61850_mms_read_data_unsigned.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_unsigned.pcap) | 1,818 | `23b2c08a8aef3f8b781aed9878f6ded282f0f320bd259190c2cfbaa779c4e1eb` |
| [`mms_read_data_choice/iec61850_mms_read_data_utc_time.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_utc_time.pcap) | 1,824 | `62023a72f4ac1ae1bc2ad92cb9e755a58816bc219ea1dd7b4666eabe4858c717` |
| [`mms_read_data_choice/iec61850_mms_read_data_visible_string.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_read_data_choice/iec61850_mms_read_data_visible_string.pcap) | 1,818 | `cb0852bf98036c254fa7742ec0882210020497083c958c357195c8c54321b981` |
| [`mms_write/write_01_vmd_integer_invoke_only_response.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_write/write_01_vmd_integer_invoke_only_response.pcap) | 1,726 | `a43b8c69e412809c845fc2776b4f66aabadc08f52bb1c8a0c34441e5b391945f` |
| [`mms_write/write_02_domain_boolean_success_response.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_write/write_02_domain_boolean_success_response.pcap) | 1,745 | `afb901e3bd27c94e900ddaf43f3cd18f0dd0a1b5f5fa96ac671d308719165708` |
| [`mms_write/write_03_multi_variable_struct_partial_failure.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_write/write_03_multi_variable_struct_partial_failure.pcap) | 1,776 | `39740b2d8796f4d1bd003f7ac89ba547ccd44424190d2c158f8c7ea41f3ab2e8` |
| [`mms_write/write_04_variable_list_name_unsigned_success.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_write/write_04_variable_list_name_unsigned_success.pcap) | 1,733 | `112b7e7498b81de840b324501ecf5f2f0acc5a8a5c29cc267fa0e0154ac33a0d` |
| [`mms_write/write_05_alternate_component_index.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_write/write_05_alternate_component_index.pcap) | 1,760 | `8273fbb0ed94f8c608b134a0bd29f0a48515d256c2dc697ecdd15f38b381b85f` |
| [`mms_write/write_06_alternate_range_all_elements.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_write/write_06_alternate_range_all_elements.pcap) | 1,771 | `06348bd5165dabef446a2b800d00479b88941c1e202d2430c633851d5f9b1f95` |
| [`mms_write/write_07_unknown_alternate_malformed_failure_response.pcap`](https://github.com/haolipeng/ics-pcaps/raw/20fdca5de8796829069a979dbfa6b82bdac6b26a/mms_write/write_07_unknown_alternate_malformed_failure_response.pcap) | 1,752 | `8db650e046d7ce7ff19b514c770df0cfc033d73dfdd3a5023f36e84530bd000e` |

## 6. Captures for the layers below MMS

| Capture | Size | SHA-256 | Content |
|---|---|---|---|
| [`x400-ping-success.pcap`][x400-ok] | 1,376 | `fe36e53dc34d57069cce70299b833ae65a13de776940b713554bace01fe4c331` | 12 packets: TPKT, COTP, session, presentation, ACSE, and RTSE, with a release |
| [`x400-ping-refuse.pcap`][x400-no] | 1,121 | `47cb4ea1b738d31d0b61d34797f531749952e19954a641e0bc7e2e7ed2996605` | 10 packets: the same stack with a refused bind |
| [`p772-transfer-success.pcap`][p772] | 3,848 | `ac09e19fd07dea40ef1a09c1741d7ba1f126cd829c8f8141906f1d47dd3cc60f` | 29 packets: a busy answer, a retry, and a transfer |
| [`COTP_Example.pcapng.gz`][cotp-ex] | 1,608 unpacked | `0e5569a842e1b00ef5ba3c3ef43b692b0fdc3ea6b6b6146b40374561a73f6b58` | 11 packets: TPKT and COTP connection and data on port 102 |
| [`COTP-Test.cap`][cotp-test] | not recorded | `30ff9047c7a96f2ada06dd56151d0d99fc5069134b6da06eb7d7aeb554d0d5d3` | 1,492 COTP frames directly on Ethernet, with acknowledgments. No TCP |

- The five files are on the Wireshark wiki, under the license statement of section 2.
- The three X.400 files hold host names and a domain. Read them locally, and decide on that content before a commit.
- The [Wireshark test folder][ws-test] also has synthetic coverage files for session, presentation, ACSE, and TPKT. Their generators and licenses are not recorded here.
- [PcapPlusPlus][pcpp] has `tpkt_cotp.pcap`, a single packet. Its payload is probably S7comm-plus.
- The abort and release files of the icsnpp-iccp set also exercise these layers. The flaws in section 3 apply.

## 7. Real captures that are not public

| Group | Capture | Publication |
|---|---|---|
| UC Santa Cruz: [measurement study, 2020][ucsc-paper], and [dissertation, 2023][ucsc-diss] | Traffic at a bulk power system operator, with ICCP between control systems of different companies. Five captures in the first year and three in the second | Not published. The texts name no route to the data |
| Ajou University: [anomaly detection paper, 2024][ajou] | About 60 GB from one week of an operating control system in Korea: 15 lower systems and 1 upper system | The data statement says that the data is in the article |
| Texas A&M University and PNNL: [multi-stage threat paper, 2025][tamu] | Laboratory testbed with the MZ Automation library at both ends. About 28 MMS packets: reads, reports, select, and operate. The scenario holds attack traffic | On request from the corresponding author. The [public data set][tamu-data] lists no ICCP file |
| Digital Bond: [paper on the ICCP stack][s4], about 2007 | Traffic of LiveData, SISCO, and Tamarack software | Figures and server logs only. The paper is about attacks |
| US Department of Energy project: [report of 2014][osti] | A monitor at a utility and two laboratory hosts | The report names no published capture |

The [academic literature note](10-literature-academic.md) gives the protocol facts from the dissertation.

Three documents show pictures of ICCP traffic but give no file:

- The [Oracle Live Energy Connect guide][oracle] shows one decoded report on PDF page 33.
- A [SISCO presentation of 2003][sisco-2003] shows a TLS handshake and encrypted records of secure ICCP.
- The Digital Bond paper shows a decode of the COTP connection only.

## 8. Sources with no other ICCP capture

The counts include duplicates, so do not add them.

| Source | What it holds | Result |
|---|---|---|
| [Wireshark sample captures page][ws-samples] | 1,084 files, 1,052 of them classified | the fixture only |
| Other pages of the Wireshark wiki | 144 or 146 capture files, as two counts disagree | none |
| External links of the sample captures page | 79 URLs | none directly |
| [Netresec list of captures][netresec] | about 90 sources, followed one level | none directly. It leads to the ITI copy |
| 35 lists of capture sources, mostly on GitHub | about 6,830 files in 37 sources | copies of known captures only |
| [awesome-pcaptools][pcaptools], the tools that it lists | 1,499 files in 24 GitHub repositories and 1 Bitbucket repository | none, and no MMS |
| GitHub repositories with captures | 690 file trees, 220 with files to classify, 19,927 results | the ITI copy and the ConduitScope file |
| Six capture sources by authors in China | 130 files | none, and 39 new MMS files |
| [oida][oida] fixtures | 863 files | the two copies of the fixture |
| Releases of 167 ICCP, IEC 61850, and MMS repositories | few captures | the generated set only |
| Issues, pull requests, and discussions on GitHub | queries for ICCP, TASE.2, MMS, and IEC 61850 | no ICCP capture attached |
| Issue descriptions of the Wireshark project | 80 issues that match MMS, 0 for ICCP or TASE.2 | the fixture only |
| DigitalBond S4x15 | 8 files | none, and no MMS |
| 4SICS 2015 | 3 files | none. Port 102 holds S7comm |
| `kargs.net/captures` | 211 files | none |
| [Zenodo 8375657][zen-837] | 16 spreadsheets of features, no captures. It holds attack data | none |
| Zenodo, DataCite, Kaggle, Hugging Face, OSF, `data.gov`, OSTI, and arXiv | queries for ICCP, TASE.2, and IEC 60870-6 | none |
| Mailing lists of Ethereal and Wireshark | subjects from 2002 to 2024, with some months not read | the 2005 post only |
| Archived pages of pcapr.net and packetlife.net | index pages only | no file |

A GitLab listing of 634 project records has 1,349 capture paths and 181 archive paths. Only the names were compared, and 58 names suggest MMS or ICCP. The other files are not classified, so this row is weaker than the table.

A capture whose name and description do not mention ICCP is easy to miss. The copies of the fixture under IEC 61850 names show this.

## 9. Open leads

1. [Ampyx Cyber analysis challenge][ampyx]. The page offers an ICCP capture between two control centers, after a web form. Accounts of the page disagree: one says that it describes a simulated network, and others find no statement of origin. No license is stated.
2. [DEF CON 23 ICS Village archive][defcon]. The RAR file has 14,850,614 bytes, SHA-256 `523c6e9f65f6cbfbfd291b9755ec190fe558bb7bafdc91f2066669d707c7f549`. Its content is not classified.
3. Wireshark bug attachments. The [tshark.dev index][tshark-dev] has 43 attachments with MMS, COTP, TPKT, or ACSE that were not retrieved. The most relevant numbers are 455, 4155, 8785, 539, and 8913.
4. Wireshark issue comments. Files that people attached to comments are not listed. The files of issue 19606 were not retrieved.
5. Three captures of aviation OSI traffic, in Wireshark issues 5622 and 8293. They were not retrieved.
6. Two file names from archived pcapr.net pages: `iec61850_get_data_set_values.pcap` and `mms-uploadSegment.pcap`. No public copy was found.
7. The archives `Traffic Captures.zip` and `Datasets.zip` of a [GitLab project on substation intrusion detection][gl-subst]. The names suggest MMS. The project also holds attack traffic.
8. Data sets behind a form or a login: CIC-IEC61850-2026, [iTrust EPIC][epic], and [CIARRES][ciarres]. Their descriptions name MMS or IEC 61850, not ICCP. CIARRES holds attack data.
9. The data of the Texas A&M testbed. The paper offers it on request.
10. The [EPRI report on ICCP interoperability tests][epri-interop] of 1995. It was not retrieved.
11. The [SISCO MMS edition of Ethereal][sisco-tech]. Its installer was not examined for sample traces.
12. The [mirror of 51 public data sets][sack] in the releases of SackOfHacks/ICS-PCAP-Challenges. Two parts are classified, with no MMS. The other parts are not.
13. Large data sets: [Sherlock][sherlock], G-ICS, and Data4Cyber. They are not classified. The Sherlock page names IEC 60870-5-104 and no ICCP.
14. Codeberg and Stack Overflow were not searched. GitHub has no search for the files in gists.

The largest gap has no lead. No usable public capture shows real products in data set definition, report acknowledgment, device control, information messages, or secure ICCP.

## 10. Sources skipped by origin

- A capture set from a Russian university contest stays skipped (decision P11).
- A tool repository whose owner states a location in Russia stays skipped. It holds no capture file.
- A data set page on a `.cn` host and two links to hosts in China were not opened.
- Sixteen GitHub accounts show signs of an origin in China. For some, the origin is unclear. The captures of two of them are classified.
- Decision L11 permits the files of the other fourteen accounts as bytes. They are not classified.

## 11. Use in the project

| Class | Sets | Use |
|---|---|---|
| Fixture in `testdata/` | the 2005 capture | committed, with a source record. Tests run offline (decision B13) |
| Candidate for `testdata/` | the licensed sets of sections 3 and 4 | commit a file only with its license notice, source, and hash |
| Download by a local script | section 5, and the X.400 files of section 6 | local reference by URL and hash. No file enters the repository |
| Restricted | the capture with probable utility data | local reference for structure only (decision Z1). No download by a test |
| Not used | merged files, scripted files with incomplete layers, sources skipped by origin, and attack traffic | none |

Tests that use a real or synthetic capture assert on structure: PDU types, field counts, and layouts.

## 12. Sources

Real ICCP capture and its copies:

- [Wireshark wiki, sample captures][ws-samples]
- [Wireshark wiki, license][ws-license]
- [Ethereal developer list, 2005-09-12][ethereal-post]
- [Attachment of that post][ethereal-bin]
- [Wireshark issue 1229][ws-1229]
- [Attachment of issue 1229][ws-1229-file]
- [Wireshark issue 711][ws-711]
- [ITI/ICS-Security-Tools, IEC 61850 folder][iti]
- [README of that folder][iti-readme]
- [ControlThings-io/ctp-samples-protocols][ctp]
- [xeno6696/ct-samples][ct-samples]
- [gopacket/gopacket][gopacket]
- [LeargasSecurity/suricata-ics-parsers][leargas]
- [otfabric/go-mms-trace][trace]
- [f0rw4rd/oida][oida]
- [yzy9951/pcap][yzy]
- [Terms of pcapr.net, 2009][pcapr-tos]
- [myq1991/netkitty][netkitty]
- [OpenEnergyStack/iso9506-mms][iso9506]

Synthetic and laboratory ICCP captures:

- [idaholab/icsnpp-iccp, traces][inl]
- [DINA-community/icsnpp-pres, traces][dina-pres]
- [icsnpp-pres, open_read_write_close.pcap][dina-open]
- [icsnpp-pres, trace.pcap][dina-trace]
- [adamsrnmsu/ferrofire, ICCP captures][ferrofire]
- [ConduitScope, sample_iccp.pcap][conduit-iccp]
- [Arkime, ot_synthetic.pcap][arkime]
- [opendatacon][odc]

MMS captures with a license:

- [Wireshark, test captures][ws-test]
- [ADSC MMS parser for Zeek, traces][adsc]
- [go-mms-trace, recordings between stacks][trace-interop]
- [iec61850-explorer, demonstration captures][explorer]
- [QUT-ZSS-2023-MMS][qut]
- [ConduitScope][conduit]
- [qnx-iec61850][qnx]
- [DINA-community/icsnpp-mms, traces][dina-mms]
- [nDPI, iso9506-1-mms.pcap][ndpi]

MMS captures with no clear license:

- [EmreEkin/ICS-Pcaps][emre]
- [libiec61850 issue 20][lib-20]
- [libiec61850 issue 45][lib-45]
- [libiec61850 issue 57][lib-57]
- [libiec61850 issue 75][lib-75]
- [go-iec61850 issue 28][go-28]
- [fledge-south-iec61850 issue 35][fledge-35]
- [fledge-south-iec61850 issue 36][fledge-36]
- [fledge-south-iec61850 issue 37][fledge-37]
- [Wireshark issue 4404][ws-4404]
- [rom/otinv][otinv]
- [haolipeng/ics-pcaps][haolipeng]
- [TajangSec/2026ZJICS][zjics]

Captures below MMS:

- [x400-ping-success.pcap][x400-ok]
- [x400-ping-refuse.pcap][x400-no]
- [p772-transfer-success.pcap][p772]
- [COTP_Example.pcapng.gz][cotp-ex]
- [COTP-Test.cap][cotp-test]
- [seladb/PcapPlusPlus][pcpp]

Papers and documents:

- [Uncharted Networks, IMC 2020][ucsc-paper]
- [UC Santa Cruz dissertation, 2023][ucsc-diss]
- [Two-phase anomaly detection, Electronics 13(8), 2024][ajou]
- [Multi-stage cyber threat, IET, 2025][tamu]
- [Public data set of that project][tamu-data]
- [ICCP Exposed, Digital Bond][s4]
- [Hardening communication security, OSTI 1170365][osti]
- [Oracle Live Energy Connect guide, G39143-01][oracle]
- [SISCO presentation on secure ICCP, 2003][sisco-2003]

Lists, archives, and open leads:

- [Netresec, public capture files][netresec]
- [caesar0301/awesome-pcaptools][pcaptools]
- [Zenodo 8375657][zen-837]
- [Ampyx Cyber analysis challenge][ampyx]
- [DEF CON 23 ICS Village captures][defcon]
- [tshark.dev capture index][tshark-dev]
- [GitLab project on substation intrusion detection][gl-subst]
- [iTrust EPIC data set][epic]
- [CIARRES data set][ciarres]
- [EPRI TR-105552, 1995][epri-interop]
- [SISCO technical downloads, archived][sisco-tech]
- [SackOfHacks/ICS-PCAP-Challenges][sack]
- [Zenodo 18467070, Sherlock][sherlock]

[ws-samples]: https://wiki.wireshark.org/SampleCaptures
[ws-license]: https://wiki.wireshark.org/License
[ethereal-post]: https://lists.wireshark.org/archives/ethereal-dev/200509/msg00182.html
[ethereal-bin]: https://lists.wireshark.org/archives/ethereal-dev/200509/bin9hjDSV2pkT.bin
[ws-1229]: https://gitlab.com/wireshark/wireshark/-/work_items/1229
[ws-1229-file]: https://gitlab.com/-/project/7898047/uploads/4dfd4399ee9d39257611dbb0ad41e7fe/OID_1.0.9506.1.1.cap
[ws-711]: https://gitlab.com/wireshark/wireshark/-/work_items/711
[iti]: https://github.com/ITI/ICS-Security-Tools/tree/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850
[iti-readme]: https://github.com/ITI/ICS-Security-Tools/blob/bcb93ee1cdf395a457cc08f639cf29aab5975f01/pcaps/IEC61850/README.md
[ctp]: https://github.com/ControlThings-io/ctp-samples-protocols/tree/19a7767530df906f312267594b31868a7640f640/IEC61850
[ct-samples]: https://github.com/xeno6696/ct-samples
[gopacket]: https://github.com/gopacket/gopacket/tree/60ac9c50fd01eeb666be955b5146fd92de7aec5d/layers/testdata
[leargas]: https://github.com/LeargasSecurity/suricata-ics-parsers/tree/53f946cfcf39dc5bb7838b29ac414786b15ef192/tests
[trace]: https://github.com/otfabric/go-mms-trace
[oida]: https://github.com/f0rw4rd/oida
[yzy]: https://github.com/yzy9951/pcap
[pcapr-tos]: https://web.archive.org/web/20090130022612/http://pcapr.net:80/tos
[netkitty]: https://github.com/myq1991/netkitty/tree/bbf1b094c256e62d0c7f525febf7edf6ed9f6b25/packages/codec/test/fixtures/packets/mms
[iso9506]: https://github.com/OpenEnergyStack/iso9506-mms/tree/e8e439ea68bde25fa25feee637c76b78d5274fe0/src/protocol
[inl]: https://github.com/idaholab/icsnpp-iccp/tree/f27644b5b33828b54ce00e335059715a122c0c57/testing/traces
[dina-pres]: https://github.com/DINA-community/icsnpp-pres/tree/main/testing/Traces
[dina-open]: https://github.com/DINA-community/icsnpp-pres/raw/b3972005dad174a5a1b8323018d3809f86a141fa/testing/Traces/open_read_write_close.pcap
[dina-trace]: https://github.com/DINA-community/icsnpp-pres/raw/b3972005dad174a5a1b8323018d3809f86a141fa/testing/Traces/trace.pcap
[ferrofire]: https://github.com/adamsrnmsu/ferrofire/tree/4395d9bc/tests/pcaps/iccp
[conduit-iccp]: https://github.com/jkobierczynski/conduitscope/blob/HEAD/tests/sample_iccp.pcap
[arkime]: https://github.com/arkime/arkime/blob/87e67504fad5e08beaa76c6ed78b2d14e3cd111e/tests/pcap/ot_synthetic.pcap
[odc]: https://github.com/neilstephens/opendatacon/tree/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/tests/ICCPPort_tests
[ws-test]: https://github.com/wireshark/wireshark/tree/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/test/captures
[adsc]: https://github.com/smartgridadsc/MMS-protocol-parser-for-Zeek-IDS/tree/3a5417fae47b/tests/Traces
[trace-interop]: https://github.com/otfabric/go-mms-trace/tree/HEAD/testdata/captures/interop
[explorer]: https://github.com/otfabric/iec61850-explorer/tree/HEAD/demo/captures
[qut]: https://github.com/CSCRC-SCREED/QUT-ZSS-2023-MMS/tree/6680a7c79c426db88115fffd7f1ff189e36a7842
[conduit]: https://github.com/jkobierczynski/conduitscope
[qnx]: https://github.com/ayaanabbasraza5/qnx-iec61850
[dina-mms]: https://github.com/DINA-community/icsnpp-mms/tree/HEAD/testing/Traces
[ndpi]: https://github.com/ntop/nDPI/raw/63e90c3372d77526d66229821f70d53496620625/tests/cfgs/default/pcap/iso9506-1-mms.pcap
[emre]: https://github.com/EmreEkin/ICS-Pcaps/tree/0ffbf023afb4e39373228b54851bb4a1f33a3ab8/IEC61850
[lib-20]: https://github.com/mz-automation/libiec61850/issues/20
[lib-45]: https://github.com/mz-automation/libiec61850/issues/45
[lib-57]: https://github.com/mz-automation/libiec61850/issues/57
[lib-75]: https://github.com/mz-automation/libiec61850/issues/75
[go-28]: https://github.com/otfabric/go-iec61850/issues/28
[fledge-35]: https://github.com/fledge-power/fledge-south-iec61850/issues/35
[fledge-36]: https://github.com/fledge-power/fledge-south-iec61850/issues/36
[fledge-37]: https://github.com/fledge-power/fledge-south-iec61850/issues/37
[ws-4404]: https://gitlab.com/wireshark/wireshark/-/work_items/4404
[otinv]: https://github.com/rom/otinv
[haolipeng]: https://github.com/haolipeng/ics-pcaps/tree/20fdca5de8796829069a979dbfa6b82bdac6b26a
[zjics]: https://github.com/TajangSec/2026ZJICS/tree/e50e6ed27e4b4c33274cea9c7f2b8fac7cb7788b
[x400-ok]: https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/x400-ping-success.pcap
[x400-no]: https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/x400-ping-refuse.pcap
[p772]: https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/p772-transfer-success.pcap
[cotp-ex]: https://wiki.wireshark.org/uploads/fce52472307ec7a4538651186f0b05ca/COTP_Example.pcapng.gz
[cotp-test]: https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/COTP-Test.cap
[pcpp]: https://github.com/seladb/PcapPlusPlus
[ucsc-paper]: https://users.soe.ucsc.edu/~alacarde/papers/IMC.pdf
[ucsc-diss]: https://escholarship.org/uc/item/6310x4tg
[ajou]: https://www.mdpi.com/2079-9292/13/8/1520
[tamu]: https://doi.org/10.1049/cps2.12107
[tamu-data]: https://doi.org/10.21227/21zx-9a54
[s4]: https://s4xevents.com/wp-content/uploads/2020/04/3franz.pdf
[osti]: https://www.osti.gov/servlets/purl/1170365
[oracle]: https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-cm-guide/G39143.pdf
[sisco-2003]: https://web.archive.org/web/20060516085705id_/http://www.sisconet.com/downloads/EMS_Users_2003_ICCP_Security.pdf
[netresec]: https://www.netresec.com/?page=PcapFiles
[pcaptools]: https://github.com/caesar0301/awesome-pcaptools
[zen-837]: https://zenodo.org/records/8375657
[ampyx]: https://ampyxcyber.com/ics-pcap-analysis-challenge
[defcon]: https://media.defcon.org/DEF%20CON%2023/DEF%20CON%2023%20villages/DEF%20CON%2023%20-%20ICS%20Village%20-%20packet%20captures.rar
[tshark-dev]: https://tshark.dev/search/pcaptable/
[gl-subst]: https://gitlab.com/ahmad.en/machine-learning-based-feature-selection-for-intrusion-detection-systems-in-digital-substations
[epic]: https://www.sutd.edu.sg/itrust/itrust-labs/datasets/dataset-characteristics/epic/
[ciarres]: https://www.kaggle.com/datasets/javiersandeuc3m/ciarres-smart-grid-attacks
[epri-interop]: https://www.osti.gov/biblio/103144
[sisco-tech]: https://web.archive.org/web/20071216062906id_/http://www.sisconet.com/techinfo.htm
[sack]: https://github.com/SackOfHacks/ICS-PCAP-Challenges
[sherlock]: https://zenodo.org/records/18467070
