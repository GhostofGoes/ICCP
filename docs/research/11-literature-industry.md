# ICCP / TASE.2: industry documents

Status of the facts: as of 2026-12-22.

This note paraphrases its sources. It adds to the [application layer note](01-tase2-application-layer.md) (note 01) and the [stack and security note](02-osi-mms-stack-and-security.md) (note 02). A label such as D3 points to the [annotated list](#annotated-list-of-documents). "PDF p." is the page number of the PDF file.

## Summary

- A Brazilian SCADA conformance statement reproduces the TASE.2 profile tables, from the TASE.2 and MMS tables down to ACSE, presentation, and session (D1).
- Oracle Live Energy Connect publishes component order for most data types, information message fields, control behavior, and error names (D2).
- Ipesoft D2000 and Elipse publish full driver manuals with parameters, defaults, and interoperability behavior (D3, D4).
- ERCOT, Eskom, Transpower, ISO New England, PJM, and MISO give association rules, naming rules, mismatch behavior, and data rates (D6 to D11).
- AEMO, ENTSO-E, and POWERGRID of India give delivery time and availability targets (D12 to D14).
- No document gave the ASN.1 of the transfer set, the critical acknowledgement layout, or the protection event types.

## How far to trust the documents

| Level | Meaning |
|---|---|
| Profile proforma | A vendor copy of the tables of the standard, with the marks of the vendor. The edition is not stated |
| Operator document | A rule of one grid operator. It shows deployment practice, not protocol law |
| Vendor document | A manual or guide for one product. It shows what that product does |
| Implementation claim | A statement of one product about itself or about a peer, with no independent check |

No new text of an IEC or ISO standard was read.

## Answers to open questions

### Note 01, question 1: component order of the Extended types

Answered in part, by vendor documents.

- Data_RealExtended and Data_DiscreteExtended are {Value, TimeStamp, Flags, COV} (D2, ICCP Reference, and Configuration Manager guide PDF p. 71 to 73).
- Data_StateExtended is {TimeStamp, Flags of type Data_State, COV} (D2).
- The TimeTagExtended types use TimeStampExtended in place of Data_TimeStamp, have no COV field, and date from 2000-08 (D2).
- The order inside the TimeTagExtended types is not listed. D2 implies the order of the QTimeTag types.

### Note 01, question 2: Data_StateQ, Data_State, and Data_StateExtended

Answered in part, by vendor documents.

- Data_StateQ is Data_State itself: one bit string of 8, not a structure (D2).
- Data_StateQTimeTag is {TimeStamp, Data_State} (D2).
- One client cannot tell State from StateQ by reading the MMS type, and treats both as StateQ (D3).
- No document states that its form follows the 2014 edition.

### Note 01, question 3: polarity of NormalValue and TimeStampQuality

Answered for NormalValue. Not answered for TimeStampQuality.

- A set NormalValue bit means abnormal. The Transpower table gives flags `0x00` as good, telemetered, normal, and `0x02` as abnormal (D9, 2011 draft, A7.7).
- The same table agrees with these masks from note 01: Held `0x10`, Suspect `0x20`, Bad `0x30`, Calculated `0x04`, Manual `0x08`, Estimated `0x0C`.

### Note 01, question 5: DS Transfer Set on 1996-08

Answered in part.

- One client has a switch for the optional transfer set fields of 2000-08, on by default (D4, client tab). The page does not name the fields.
- SISCO lists millisecond time stamps and All Changes Reported as the 2000-08 features of its source library (D18).

### Note 01, question 8: block data

Answered in part.

- A receiver configures the member types for each report kind. SAGE defaults are Data_RealQ, Data_StateQTimeTagExtended for report by exception, Data_StateQ for integrity, and Data_DiscreteQ (D5, table 1).
- EPRI states that variable length types are padded to their full length in block data (TR-113652, 2.3.3.1). Note 01 cites this report for other block data facts.
- No new evidence on the length field.

### Note 01, question 9: information buffer

Answered in part, by vendor documents.

- InfoReference, LocalReference, and MessageId are signed 32-bit integers. Size is the length of the data in octets (D2, server guide PDF p. 14 and 15).
- A Block 4 transfer set has no point list. It gives the peer permission to send messages (D2, server guide PDF p. 14).
- The conditions of an Information Message Transfer Set are local. A start operation cannot set them (EPRI TR-113652, 2.2.7.4).
- One product uses a default buffer of 1024 octets (D2). An Oracle sample makes buffers of 16, 64, 256, 1024, and 4096 octets.
- The message has VCC scope or domain scope (D2).
- The MMS names and the spelling `Info_Buf_` or `Info_Buff_` stay open. The Oracle sample names are configuration node names, not proven wire names.

### Note 01, question 10: control variables and tags

Answered in part.

- A tag has a kind (0 none, 1 open and close inhibit, 2 close only inhibit). It also has an armed state (0 idle, 1 armed) and a free comment (D2).
- The check-back ID is a number that both sides agree on. Its range is 1 to 32767, and it must be unique on each system that uses it (D9).
- Some gateways build longer MMS names from the device name. Transpower and Eskom limit a select-before-operate control name to 24 characters because of names such as `<name>_success` (D9, D8).
- When the operate completes, with success or failure, the select is cleared (D2).
- Command structures with time stamps: no new evidence.

### Note 01, question 12: identifier and name rules

Answered in part, by operator and vendor claims.

- A domain name is an MMS identifier of up to 32 characters from `a-z A-Z 0-9 $ _` (D8, 3.3.6, and D3). D8 and D3 also require a letter at the start. Note 01 (5.1) forbids only a leading digit.
- Transpower uses only upper case, digits, and the `_` character. Its gateway changes lower case to upper case (D9, A8).
- ERCOT limits object names to 32 characters (D6, 1.5).
- The text of 702 Table A.4.2 was not found.

### Note 01, question 13: profile tables after Table A.2 of 702

Answered in large part, by the SAGE conformance statement (D1). The status "m" is from the profile columns. The edition is not stated.

| Area | Content |
|---|---|
| Scope | A Block 1 server must support VCC scope or ICC scope (Tables A.4 and A.5) |
| MMS PDUs | Initiate, conclude, and reject are in the profile. Cancel is outside the profile, but SAGE accepts a cancel request (A.17) |
| Parameter CBB | `str1`, `str2`, `vnam`, `vlis` are mandatory. `valt` is optional. `vadr`, `vsca`, `tpy`, `real`, `cei` are outside scope (A.19) |
| Server services | GetNameList and Identify are mandatory for a server. Status is outside scope (A.20). The conformance statement in [note 12](12-literature-community.md) marks Status as excluded. A difference of edition is possible but unconfirmed |
| Variable access | Read, Write, InformationReport, GetVariableAccessAttributes, and the three named variable list services are mandatory on both sides (A.23) |
| Block 6 and 7 | Program invocation services apply only with Block 6. Event enrollment and EventNotification apply only with Block 7 (A.22, A.26) |
| ACSE | Version 1, normal mode. The client initiates and the server responds, for association and release (A.32 to A.40) |
| AE title | Send form 2. Accept form 1 and form 2 (A.47) |
| AARQ and AARE | SAGE sends application context, AP title, AE qualifier, and user information. It marks no invocation identifiers (A.42, A.43) |
| Presentation | Normal mode, kernel and context management functional units (A.49) |
| Session | Version 2, duplex. No extended concatenation, transport reuse, expedited data, typed data, synchronization, or activities (A.50) |

The statement also notes that neither TASE.2 party has a duty to end an association (A.41 note). Note 01 (3.3) says that both sides can conclude or abort.

### Note 01, question 14: mismatch of bilateral table, version, or features

Answered, by operator documents and vendor claims.

- A bilateral table ID mismatch stops the association (D6, 4.2.3, and D8, 3.4.3).
- A change of the ID needs a restart of the associations (D6, 4.2.3).
- When points change, ERCOT and Eskom keep the ID stable. A request for a removed point then gets an object access error (D6, 4.2.3.2, and D8, 3.4.4).
- Eskom states that a version mismatch aborts the connection (D8, 3.4.1). Transpower states that 1996-08 and 2000-08 do not interoperate on one link (D9).
- One SISCO AX-S4 ICCP client closed the connection unless the server declared `D8` in Supported_Features, which is blocks 1, 2, 4, and 5 (D3).

### Note 01, question 15: OperatorRequest, EventCodeRequested, and StartTime

Answered in part.

- A server must process OperatorRequest, OtherExternalEvent, EventCodeRequested, and AllChangesReported, even with no application behind them (D1, Table A.7 note).
- One client forces a full report of a data set by use of the OperatorRequest condition (D4, client tags, `DataSetName:GI`).
- One server can ignore a client start time with an invalid time interval and start at once (D4, server tab).

### Note 01, question 16: scope of data sets and transfer sets

Answered in part.

- The Transpower gateway (GE e-terracomm) needs data sets with ICC scope. It does not support data sets with VCC scope (D9).
- Data items can have VCC scope while data sets have ICC scope (D9).
- One product has a workaround for a Siemens fault in the domain name of transfer sets (D2, Configuration Manager guide PDF p. 88). The fault is not described.
- One vendor used domain scope with Siemens Sinaut Spectrum and VCC scope with OSI Monarch (D3).

### Note 02, question 3: who requires Secure ICCP

Answered in part.

- AEMO required secure TASE.2, with legacy plain links only until 2020-01-01 (D12, 2017, 5.2).
- The AEMO 3.0 draft keeps secure ICCP for network service providers. It lets other parties use another secure protocol (D12, draft, 5.2).
- Transpower requires MACE and TLS (D9). Statnett requires encrypted ICCP for its aFRR service (D19).
- POWERGRID requires links that can mix secure and plain partners (D14).
- Eskom does not use Secure ICCP and protects its links by network design (D8, 3.2.5).

### Note 02, question 6: TPDU size

Answered in part. D3 offers 128 to 8192 octets and uses 1024 by default. No document shows that a peer accepts more than 8192.

### Note 02, question 7: OSI and MMS behavior beyond the minimum

Answered. See the table for question 13 above. Three products also send MMS Identify as a keepalive (D2, D3, D4).

### Note 02, question 8: a peer for interoperability tests

Answered in part. Triangle MicroWorks Iron is a commercial test tool for Blocks 1, 2, and 5, client and server, 1996-08 and 2000-08 (D17). No free peer was found in industry material.

### Questions with no new evidence

Note 01: questions 4, 6, 7, and 11. Note 02: questions 1, 2, 4, and 5.

## Conflicts with the earlier notes and between documents

| # | Conflict | Which is closer to the standard |
|---|---|---|
| C1 | D3 reads the state values as Off = 2 and On = 1 by default. Note 01 (3.9) has 1 = off and 2 = on | Note 01. A reversed bit order in D3 can explain this (unconfirmed) |
| C2 | D4 gives tag value 1 as close only and 2 as open and close. Note 01 (3.10) and D2 give the reverse | Note 01. A reversed bit order can explain this (unconfirmed). The D4 server page is also inconsistent on the bit positions |
| C3 | The Transpower 2011 draft counts time stamps from 1979-01-01. Note 01 (4.2) uses 1970 | Note 01. The 2026 Transpower guideline uses Unix epoch time |
| C4 | D5 lists SAGE Blocks 1, 2, 3, and 5. D1 marks Blocks 1 to 5 and part of 7 | D1 is three years newer |
| C5 | Note 01 and note 02 cite ISO New England OP-18A as a 2016 draft of revision 7. The current text is revision 11.1 of 2025 (D10) | Revision 11.1. The PDU size, data set limit, and AP title rule are the same |
| C6 | Note 01 cites MISO BPM-031 r23 as a draft. The file has "DRAFT" in its name and shows an effective date of 2026-12-04 (D11) | Unconfirmed |

## Further protocol facts

### Interoperability behavior to tolerate

| Behavior | Source |
|---|---|
| A peer leaves TCP open after abort, release, or MMS conclude. One server can then close it | D4, server tab |
| Report names arrive as `variableListName` or as `listOfVariable`. Some clients need each name in an integrity report | D4, server tab |
| A client that fails to create a data set reads each point alone to find the bad one | D4, revision 2.0.24 |
| A client removes inaccessible points and tries the data set again | D2, `REDUCE_LIST_FLAG` |
| A server sends null time stamps. A client can discard them and read again | D4, client tab |
| Time stamps far from the current time are replaced and marked as uncertain | D4, client tab |
| A server option sends integers with the fewest octets | D4, general tab and revision 2.0.24 |
| A server required acknowledgements for events that no longer existed after a reconnect. The vendor fixed this | D4, revision 2.0.24 |
| Stop Transfer returns the transfer set name to the server pool | EPRI TR-113652, 2.2.7.4 |

### Associations and redundancy

- With single use, the client initiates. With dual use, the partners agree on the initiator (D6, 4.1.1, and D8, 3.3.1). This explains the two statements of TR-113652 in note 01 (3.3).
- ERCOT, PJM, and Transpower start the dual use association themselves (D6, D7, D9).
- A client tries a list of server addresses in order, until one answers (D6, 4.1.1). PJM requires support for four addresses (D7). Eskom assigns five (D8).
- ERCOT keeps two live associations to each participant, with the same point names in two domains (D6, 3).
- PJM requires identical data on two links to two PJM systems (D7, 3.5).

### Parameters and defaults

| Parameter | Value | Source |
|---|---|---|
| Maximum MMS PDU | 32000 (ERCOT, Eskom, D3, D4), 16000 (SAGE), 8k or more (ISO New England) | D3 to D6, D8, D10 |
| Response timeout | 60 s | D2, D3 |
| Reconnect delay | 10 s, initiator only | D3 |
| Requests pending | 5, range 1 to 32 | D3 |
| Nesting level | 5, range 1 to 10 | D3 |
| Interval, TLE, buffer time, integrity | 10 s, 60 s, 2 s, 30 s | D3 |
| Transfer set of ERCOT control signals | start 0, buffer 1 s, object change, no RBE, no interval, no integrity | D6, Table 18 |
| AP title default | `1.3.9999.1` (D3), `1.1.999.1.1` (D4) | D3, D4 |
| AE qualifier | 1 (D3), 12 (D4). ISO New England states a signed 32-bit integer | D3, D4, D10 |

### Limits

| Limit | Value | Source |
|---|---|---|
| Items in one data set | 600 by agreement (ISO New England), 800 recommended (Eskom, Transpower) | D10, D8, D9 |
| DS transfer sets | 100 per server by default (Elipse), 128 per VCC (Oracle) | D4, D2 |
| Data sets per remote station | 1 (D2000) | D3 |
| Client associations per link configuration | 4 (SAGE) | D5 |
| Concurrent connections, vendor claims | 250 (Triangle MicroWorks), 1000 associations (SISCO) | D17, D18 |

### Data rates and performance targets

| Source | Figure |
|---|---|
| PJM (D7) | Area control data each 2 s, other cyclic data each 10 s, integrity scan of status each 30 min |
| MISO (D11) | Exchange each 2 s or faster. Status by exception, some with a 10 min integrity scan |
| ERCOT (D6) | Regulation each 4 s, dispatch each 5 min. Transmission providers read analogs at 30 s or slower |
| POWERGRID (D14) | Analogs each 5 s, status periodic and by exception, integrity each 10 min, display within 2 s |
| AEMO (D12, draft) | End to end 2 s to 22 s by data class. Control command relay within 2 s |
| ENTSO-E (D13) | Delay up to 2 s, link availability 99.9 %, not suited to rates faster than 2 s |
| Sandia (D15) | Test network latency 0.59 ms plain and 6.10 ms through an external IPsec tunnel. Mean ICCP packet of 165 octets |

The Sandia figure measures the tunnel, not Secure ICCP itself.

## Annotated list of documents

All entries are free and need no login.

### D1. TASE.2/ICCP-MMS conformance statement of SAGE

- Cepel SAGE, hosted by the Brazilian grid operator ONS, October 2012, Portuguese title and English tables.
- URL: <https://www.ons.org.br/AnexosMPO/A3_Protocolo%20ICCP_TASE_2.pdf>
- Covers: PICS tables A.1 to A.50 for TASE.2, MMS, ACSE, presentation, and session.
- Facts: see question 13. Also marks ProtectionEquipmentEvent as optional.
- Answers: note 01 questions 13 and 15, note 02 question 7.
- Trust: profile proforma. The text layer garbles some cells of Table A.7, so this note does not use those cells.
- Conflicts: C4.

### D2. Oracle Utilities Live Energy Connect documentation

- Oracle. ICCP Reference (web), Configuration Manager User Guide G39143-01 and Server Configuration Guide G39144-01 (both 2025-07-25), NMS ICCP adapter guide.
- URLs: <https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-cm-guide/Configuration-Manager/CMUG-Iccp-Reference.htm>, <https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-cm-guide/G39143.pdf>, <https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-opc-iccp/G39144.pdf>, <https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-opc-iccp/Server-Guide/OPCUA-OPC-UA-Control.htm>, <https://docs.oracle.com/en/industries/energy-water/network-management-system/2601/nms-adapters-guide/NMS_ADAPTERS_26010/08_ICCP_Adapter.09.3.html>
- Note 02 cites some of these pages for other facts.
- Facts:
  - Data type layouts (questions 1 and 2), and quality bit names.
  - IndicationPointConfig is {PointType 0..2, QualityClass 0..1, NormalSource 0..3, TimeStampClass 0..1, COVClass 0..1}, each an 8-bit integer.
  - A command is a 16-bit integer. A setpoint is an integer or a float.
  - Without Block 7, the operate reply shows only that the server received the request. Block 7 event notification reports success or failure.
  - A control error is an MMS data access error. The server guide lists codes 0 to 11 with names (PDF p. 65 to 69).
  - A periodic Identify request checks the association. No reply within the timeout (default 60 s) aborts it.
  - The NMS adapter uses state 0 between, 1 open, 2 closed, 3 invalid, and needs transfer sets in multiples of 16.
- Answers: note 01 questions 1, 2, 9, 10, 16, and note 02 question 7.
- Trust: vendor document.
- Conflicts: `Data_Real` with format width 24 (note 02 records this).

### D3. IEC 60870-6 ICCP/TASE.2, D2000 documentation

- Ipesoft, V26, page version 16 of 2026-12-08.
- URL: <https://d2.doc.ipesoft.com/wiki/spaces/D2DOCV26EN/pages/98273642/IEC+60870-6+ICCP+TASE.2>
- The page renders by script. The public content address <https://d2.doc.ipesoft.com/wiki/rest/api/content/98273642?expand=body.view,version> gives the text.
- Covers: a client and server driver for Blocks 1 and 2.
- Facts:
  - Supported_Features is configured as hex. The default `00C0` means blocks 1 and 2.
  - Selectors default to TSEL `00 01`, SSEL `00 01`, PSEL `00 00 00 01`.
  - When the line is idle, a heartbeat sends Identify. It is off by default.
  - Critical is off and RBE is on by default. Transfer set name, time stamp, and conditions detected are added to each data set.
  - Domain names have up to 32 characters.
  - See also the parameter table, question 14, and question 16.
- Answers: note 01 questions 2, 12, 14, 16, and note 02 questions 6 and 7.
- Trust: vendor document. The statements about other products are implementation claims.
- Conflicts: C1.

### D4. IEC ICCP Client/Server driver manual

- Elipse Software, driver 2.0.36, last update 08/10/2026 as printed.
- URL: <https://docs.elipse.com.br/documents/en-us/driver/iccp/latest/iccp_intro.html> and the pages `iccp_config_tab_iccp_general`, `iccp_config_tab_iccp_client`, `iccp_config_tab_iccp_server`, `iccp_bilateral_table_format`, `iccp_bilateral_table_note`, `iccp_tag_reference_client_side`, `iccp_tag_reference_server_side`, and `iccp_driver_revision_history`.
- Covers: 2000-08, Blocks 1, 2, 3, and 5.
- Facts:
  - The bilateral table file has data sets, data values, devices, and messages. The data set fields are delay, interval, TLE, buffer time, integrity, conditions, block data, critical, RBE, and report all.
  - The conditions byte uses bit 7 for interval, 6 integrity, 5 object change, 4 operator request, 3 external event. Bit 7 is the most significant bit. This agrees with note 01.
  - Device types are command, discrete setpoint, and real setpoint, with SBO, tag, and check-back ID configuration.
  - A select timeout returns an armed device to idle.
  - Each data set must fit in one PDU of 32000 octets.
  - See also the interoperability table.
- Answers: note 01 questions 5 and 15, and note 02 question 7.
- Trust: vendor document.
- Conflicts: C2.

### D5. TASE.2/ICCP in Chesf: implementation in SAGE

- Chesf and ONS authors, XX SNPTEE seminar, 2009, Portuguese.
- URL: <https://www.cgti.org.br/publicacoes/wp-content/uploads/2016/03/PROTOCOLO-DE-COMUNICA%C3%87%C3%83O-TASE-2-ICCP-%E2%80%93-UMA-INEVIT%C3%81VEL-EVOLU%C3%87%C3%83O-NA-COMUNICA%C3%87%C3%83O-ENTRE-CENTROS-DE-CONTROLE-DE-GRANDE-PORTE-A-EXPERI%C3%8ANCIA-NA-CHESF.pdf>
- Covers: a migration from IEC 60870-5-101 to TASE.2.
- Facts: SAGE uses 2000-08, MMS version 1, CBB `str1 str2 vnam vadr vlis`, a PDU size of 16000, and offers EventNotification and Cancel. It uses one TCP connection for each association. Block 3 saved bandwidth.
- Answers: note 01 question 8.
- Trust: implementation claim.
- Conflicts: C4.

### D6. ERCOT Nodal ICCP Communication Handbook, version 3.09

- ERCOT, 2018-10-15.
- URL: <https://www.ercot.com/files/docs/2019/02/08/07.__ERCOT_Nodal_ICCP_Communications_Handbook_v3_09_10_15_2018.doc>
- Covers: associations, addresses, bilateral tables, naming, quality, transfer sets, redundancy, and the association information form.
- Facts:
  - Blocks 1 and 2 only. Supported_Features bit 0 is Block 1 and bit 1 is Block 2.
  - Version 1996-08 or 2000-08. The handbook treats it as fixed in the product, not as a configuration item.
  - Selectors are 2 or 4 octets.
  - AP title is ISO prefix 2, 16, 1, then one arc for each character of the site and node, then 73.
  - Domain names are `server_client_type_node`. Table IDs are `ERCT_company_nnnn`, one for both directions.
  - Quality use: off-scan points get HELD, and stale points get SUSPECT. Points with a failed conversion or no value yet get NOT_VALID.
  - A client can compare Get Data Value Names with its database to find new points.
  - Status data is read by exception, with an interval timeout of 30 minutes or longer.
- Answers: note 01 questions 12 and 14.
- Trust: operator document. ERCOT can have a newer revision.

### D7. PJM Manual 01, Control Center and Data Exchange Requirements, revision 51

- PJM, effective 2026-05-20.
- URL: <https://www.pjm.com/-/media/DotCom/documents/manuals/m01.pdf>
- Covers: member testing, protocols, data rates, backup links.
- Facts: Blocks 1 and 2 are the minimum. Members test dual use associations, value and quality changes, and server failover. Members send a point definition file every six months.
- Answers: none directly.
- Trust: operator document.

### D8. Eskom Inter-Control Centre Communications Protocol Standard 240-82331576

- Eskom, South Africa, revision 2, September 2015. The file is marked "Controlled Disclosure" and is posted on a government tender site.
- URL: <https://www.etenders.gov.za/home/Download/?blobName=01498915-d380-42e3-89d2-e879dcd9a5f2.pdf&downloadedFileName=%5B7%5D240-82331576_ICCP_Standard.pdf>
- Covers: an Alstom e-terra and Network Manager configuration.
- Facts:
  - The AP title, AE qualifier, and selectors of two peers must differ in at least one part.
  - The selector length is up to 16 octets.
  - A bilateral table ID has up to 32 characters. Some products need the same ID in both directions.
  - Data set names have up to 32 characters. A 32000-octet PDU holds about 800 items with 20-character names and domain scope.
  - Version defaults to 1996-08.
- Answers: note 01 questions 10, 12, 14, and note 02 question 3.
- Trust: operator document.

### D9. Transpower ICCP documents

- Transpower New Zealand. Draft standard TP.DC 29.02 volume 3 appendix I (November 2011) and guideline GL-SD-1045 V4 (2026).
- URLs: <https://static.transpower.co.nz/public/plain-page/attachments/ICCP_standard_tp.dc2902_1_Vol3_draft_5_appendix_I.pdf?VersionId=_gpiB2ZftzFk4m3uBxxpaNVAx7LXclkh> and <https://static.transpower.co.nz/public/bulk-upload/documents/GL-SD-1045%20Market%20Dispatch%20Integration%20-%20ICCP%20and%20Web%20Services%20Guideline.pdf?VersionId=1TseCSWjUG_8vZgQy2GzNSIPUNK5IsWB>
- Note 02 cites both for addresses, data set size, and security. The facts below are new.
- Facts:
  - All commands use select before operate. All setpoints use direct operate.
  - Analogs are engineering values in float 32, with no scaling.
  - The application sends a sequence number as a data item and reads an acknowledgement item back.
  - A heartbeat value runs in each direction.
  - The 2011 information form lists TP4 timers and a retry count of 6, on a TCP/IP link.
- Answers: note 01 questions 3, 10, 12, 14, 16, and note 02 question 3.
- Trust: operator document. The 2011 file is a draft.
- Conflicts: C3.

### D10. OP-18 Appendix A, ICCP CNP Node Requirement, revision 11.1

- ISO New England, 2025-08-20, public.
- URL: <https://www.iso-ne.com/static-assets/documents/rules_proceds/operating/isone/op18/op18a_rto_final.pdf>
- Covers: network, testing, data tables, status conventions, information form, AP title rule.
- Facts:
  - Commissioning tests partial data set creation, periodic rates, and exception sets with their integrity time (PDF p. 4 and 5).
  - A site must not relay the data of a second site to a third site.
  - The AP title is nine arcs: 2, 16, 3826, four for the site, one for the server, and 73 (PDF p. 20).
- Answers: none directly.
- Trust: operator document.
- Conflicts: C5.

### D11. BPM-031 r23, ICCP Data Requirements

- MISO, effective date 2026-12-04 as printed.
- URL: <https://cdn.misoenergy.org/20261005%20MUG%20Item%2007%20Supplemental%20BPM-031-r23_ICCP_Data_Requirements_DRAFT785973.pdf>
- Note 01 cites it for Blocks 1 and 2.
- Facts: object names follow `MISO_<area>_<measure>_<unit>`, with `_` characters as padding. Some dates and times travel as float 32 values such as `73300.00`.
- Trust: operator document.
- Conflicts: C6.

### D12. AEMO Power System Data Communication Standard

- AEMO, Australia. Version 2 (2017-12-01) and draft version 3.0 (September 2022).
- URLs: <https://www.aemo.com.au/-/media/files/electricity/nem/network_connections/transmission-and-distribution/aemo-standard-for-power-system-data-communications-2017.pdf?la=en&hash=98FB6CD6AD6252C334715BAEC566621F> and <https://www.aemo.com.au/-/media/files/stakeholder_consultation/consultations/nem-consultations/2022/review-of-power-system-data-communication-standard/second-stage-consultation-documents/standard---draft-clean.pdf?rev=88aa708ef95a445c98c24751c605be32&sc_lang=en>
- Facts: protocol choice (question 3) and end to end times. Also deadbands of 0.2 % to 0.5 % of range, and no repeat of unchanged values for up to 5 minutes (draft, 2.3).
- Answers: note 02 question 3.
- Trust: operator document. The version now in force is unconfirmed.

### D13. Operation Handbook, Policy 6, Communication Infrastructure

- ENTSO-E, second release.
- URL: <https://eepublicdownloads.entsoe.eu/clean-documents/pre2015/publications/entsoe/Operation_Handbook/Policy_6_final.pdf>
- Facts: TSOs use TASE.2 with at least Blocks 1 and 2. Blocks 4 and 8 are optional. The network carries no switching commands (B-S2, B-G2). See the targets table.
- Trust: operator document. The handbook is old and can be superseded.

### D14. SCADA/EMS technical specification, ULDC Phase III, Eastern Region

- POWERGRID Corporation of India, Volume II, file dated 2023.
- URL: <https://apps.powergrid.in/pgciltenders/Files/becd9a5d-98cf-4733-a394-07018aa40a18/Volume-II_PART_1_TS.pdf>
- Facts: the supplier gives Blocks 1, 2, 4, and 5 and a PICS table. Associations restart by themselves after a link, data set, or software failure. An information form and the AP title rule are in Appendix C (PDF p. 191 to 201).
- Answers: note 02 question 3.
- Trust: operator tender document.

### D15. Secure ICCP Integration Considerations and Recommendations, SAND2007-3345

- Sandia National Laboratories, June 2007.
- URL: <https://www.energy.gov/sites/default/files/oeprod/DocumentsandMedia/19-Secure_ICCP_Integration.pdf>
- Notes 01 and 02 cite it for security. The performance figures (3.7) are new.
- Trust: laboratory report.

### D17. Triangle MicroWorks product pages

- Triangle MicroWorks, Iron release 5.1 (August 2025), .NET library 5.2 (March 2026).
- URLs: <https://www.trianglemicroworks.com/products/testing-and-configuration-tools/iron-pages/iec-60870-6-services>, <https://www.trianglemicroworks.com/products/source-code-libraries/iec-60870-6/what's-new>, <https://www.trianglemicroworks.com/products/scada-data-gateway/iccp-tase-2>
- Facts: when a dual use peer does not support the service, the .NET library no longer disables its own data set creation (5.2).
- Answers: note 02 question 8.
- Trust: vendor document.

### D18. ICCP PLUS product sheet

- SISCO, 2026.
- URL: <https://www.sisconet.com/products/iccp-plus/sisco-iccp-plus-product-sheet.pdf>
- Facts: Blocks 1 to 5, both editions, TLS with rekeying up to AES-256, application authentication with 2048-bit certificates, optional fallback to a plain link.
- Trust: vendor document.

### D19. Smaller items

| Document | Fact | URL |
|---|---|---|
| Statnett, aFRR technical specification (operator) | A dedicated encrypted ICCP connection with 99 % weekly availability | <https://www.statnett.no/contentassets/7baf5f39abcc4e6288e9c505741620de/technical-product-and-interface-specification-for-delivery-of-afrr-to-statnett.pdf> |
| CAISO, RC0120 (operator) | Data quality follows the ICCP User Guide, IEC TR 60870-6-505 | <https://www.caiso.com/documents/rc0120.pdf> |
| Fingrid, information exchange appendix, 2012 (operator) | Customers can use TASE.1, TASE.2, or IEC 60870-5-104 | <https://www.fingrid.fi/globalassets/dokumentit/en/customers/power-transmission/appendix_2.pdf> |
| K. Schwarz, TASE.2 globally adopted, 1999 (consultant article) | A UCPTE profile chose TASE.2 over TCP/IP. Little protocol detail | <https://content.nettedautomation.com/n/download/tase2_1999_09_24.pdf> |
| Ecuador, journal article on ICCP links, about 2006 | A sample bilateral table with rates, rights, and value formats. Link delay under 1 s | <https://bibdigital.epn.edu.ec/bitstream/15000/9877/1/2006AJIEE-6.pdf> |

Note 01 lists the NettedAutomation file as not extractable. Its text can be extracted.

## Not retrieved

| Source | URL | Reason |
|---|---|---|
| COPA-DATA zenon Process Gateway manuals | <https://download.copadata.com/fileadmin/user_upload/Downloads/Dokumentation/750SP0/ENGLISH/Manual/Process_Gateway.pdf> | HTTP 502, also for 7.11, 8.00, and the 10 release notes |
| zenon 11 release notes | <https://library.e.abb.com/public/6074391ed7bd4c77b94400d3f9232c50/Release_notes_zenon_11_0_1.pdf> | HTTP 403 |
| zenon ICCP online help | <https://docs.copadata.com/?articleId=56052&lang=en&ver=1500&product=supervisor> | no text without a script |
| SISCO user guide, 2007 address | <http://www.sisconet.com/downloads/usrguid5.doc> | HTTP 404 |
| LiveData ICCP paper | <http://www.livedata.com/images/stories/pnm_iccp.pdf> | HTTP 404 |
| Mackiewicz, AX-S4 ICCP with PI, 2003 | <https://cdn.osisoft.com/corp/en/media/presentations/td/T_D_2003_West/20c.pdf> | HTTP 526 |
| TASE.2 security interoperability report, 2003 | <https://cdn.osisoft.com/corp/en/media/presentations/td/T_D_2003_West/20b.pdf> | HTTP 526 |
| Archived copies of the four dead files above | <https://web.archive.org> | the Internet Archive was not reachable |
| MISO reliability data specification | <https://cdn.misoenergy.org/RTO-SPEC-006%20Reliability%20Data%20Specification.pdf> | HTTP 403 |
| COES Peru real-time exchange standard, 2007 | <https://faolex.fao.org/docs/pdf/per117825.pdf> | HTTP 403 |
| Grid-India SCADA/EMS invitation, 2026 | <https://webcdn.grid-india.in/files/grdw/2026/10/EOI_Invitation%20Document%20Indigenous_SCADA_EMS_978.pdf> | connection closed |
| EPRI TR-105552, ICCP interoperability test 5.1, 1995 | <https://www.osti.gov/biblio/103144> | only the record, no full text |
| SISCO AX-S4 ICCP user guide and release notes | <https://pdfcoffee.com/usergdaxs4iccp142095pdf-pdf-free.html> | unofficial upload, not opened |
| Triangle MicroWorks SDG implementers guide | <https://pdfcoffee.com/sdg-implementers-guide-3-pdf-free.html> | unofficial upload, not opened |
| Siemens Spectrum Power 7 ICCP training slides | <https://pdfcoffee.com/spc-iccp-pdf-free.html> | marked restricted, unofficial upload, not opened |
| ICCP User Guide, draft of 1996 | <https://idoc.pub/documents/iccp-guide-pon2edej3mn0> | unofficial upload, not opened |
| PI ICCP interface manual | <https://www.scribd.com/document/333968962/PI-ICCP-1-8-10-0-doc> | unofficial upload, not opened |
| EIDSN association information form | <https://eidsn.org/wp-content/uploads/AIEF_ICCP_TEMPLATE_ver3.4_DEWG_011515.pdf> | listed as Critical Energy Infrastructure Information, not used |

No source from a `.ru`, `.cn`, or `.ir` domain appeared, and none was used.

## Sources

The documents D1 to D15 and D17 to D19 above are the sources of this note, with their URLs. One further source is a report that note 01 already lists.

| Title | Publisher, year | URL | Kind |
|---|---|---|---|
| Guidelines for ICCP Implementation, TR-113652 (sections 2.2.7.4 and 2.3.3) | EPRI, 1999 | <https://restservice.epri.com/publicdownload/TR-113652/0/Product> | secondary |
