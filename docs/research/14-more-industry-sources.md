# ICCP / TASE.2: more industry sources

Status of the facts: as of 2026-12-22.

This note paraphrases its sources. It adds to the [application layer note](01-tase2-application-layer.md) (note 01), the [stack and security note](02-osi-mms-stack-and-security.md) (note 02), and the [industry documents note](11-literature-industry.md) (note 11). A label such as E1 points to the [source entries](#source-entries). "PDF p." is the page number of the PDF file.

## Summary

- The archive of a SISCO web site holds the 1996 working group texts of parts 503, 802, and 702 (E1 to E3).
- These texts give the transfer set structure, the acknowledgement layout, the block data header, and the protection event types.
- They also give the bit values for NormalValue and TimeStampQuality, and the names of the control variables.
- The EPRI ICCP User Guide, final draft of 1996, is in the same archive (E4).
- A full vendor conformance statement (E5) and a vendor conformance white paper (E6) are also archived.
- Grid operators in Mexico, Chile, Peru, Spain, and Switzerland publish link parameters in detail (E9, E10, E11, E16, E18).

## Before you use E1 to E3

E1 to E3 are texts of the Utility Communications Specification Working Group. Their covers name them as IEC 870-6 parts, "ICCP Version 6.1". They precede the published first editions of 1997 and 1998.

No file carries a proprietary or restricted-distribution mark. A vendor published them on its own web site, and the copies date from 2003.

This repository works without copies of the IEC standards. The project uses these pre-publication texts as a source of facts ([decision A21](../decisions.md)). A fact that cites E1, E2, or E3 comes from a 1996 draft, and the published text can differ. This note paraphrases the texts and copies no text and no ASN.1.

They describe the 1996-08 version. They do not describe `AllChangesReported`, the millisecond time tag types of 2000-08, or the 2014 editions.

## How far to trust the sources

| Level | Meaning |
|---|---|
| Working group text | A draft of the standard. Strong evidence for 1996-08, but the published text can differ |
| Guide | Informative advice. It can differ from the specification |
| Operator document | A rule of one grid operator. It shows deployment practice, not protocol law |
| Vendor document | A statement of one product about itself |

## Answers to open questions

### Note 01, question 1: component order of the Extended types

Answered for the Extended types (E2). The order agrees with note 11.

| Type | Components in order |
|---|---|
| Data_RealExtended, Data_DiscreteExtended | Value, TimeStamp, Flags, COV |
| Data_StateExtended | TimeStamp, Flags (a Data_State), COV |
| Data_RealQTimeTag, Data_DiscreteQTimeTag | Value, TimeStamp, Flags |
| Data_StateQTimeTag | TimeStamp, Flags (a Data_State) |

The QTimeTagExtended types are not in the 1996 text.

### Note 01, question 2: Data_StateQ and Data_State

Answered for 1996-08 (E2). Data_StateQ is the Data_State type itself, one bit string of 8. It is not a structure of two bit strings. See conflict K1. [Note 12](12-literature-community.md) gives the 2014 form from a reading by an implementer.

### Note 01, question 3: polarity of NormalValue and TimeStampQuality

Answered (E2, mapping of the indication object).

| Attribute | Bit index | 0 | 1 |
|---|---|---|---|
| NormalValue | 6 | normal | abnormal |
| TimeStampQuality | 7 | valid | invalid |

The same clause gives Validity and CurrentSource codes that agree with note 01.

### Note 01, question 4: ASN.1 of the clause 8 types

Answered for 1996-08 (E1, clause 8).

| Type | Content |
|---|---|
| GMTBasedS | 32-bit integer, seconds since 1970 |
| TimeStampExtended | GMTBasedS, then milliseconds as a 16-bit integer |
| TimeIntervalS, L16 | 16-bit integers, in seconds and milliseconds |
| TimeIntervalL32 | 32-bit integer, milliseconds |
| TASE2Version | major and minor, each a 16-bit integer |
| SupportedFeatures | bit string of 12, bit 0 is Block 1, which is always set |
| DSConditions | bit string of 5: interval, integrity, object change, operator request, other external event |
| Object name | scope (8-bit unsigned: 0 VCC, 1 domain), domain name, item name |

For the VCC scope, the sender still puts an identifier of 1 to 32 characters in the domain name. The server ignores it (see K2). A name with an illegal character gets the access result `object-attribute-inconsistent`.

### Note 01, question 5: DS Transfer Set on 1996-08

Answered (E1, clause 8). The structure has 12 components in this order:

1. DataSetName
2. StartTime
3. Interval
4. TLE
5. BufferTime
6. IntegrityCheck
7. DSConditionsRequested
8. BlockData
9. Critical
10. RBE
11. Status
12. EventCodeRequested (16-bit integer)

This agrees with the assumption in note 01 that the fourth boolean is Status.

### Note 01, question 6: critical report acknowledgement

Answered for 1996-08 (E1, transfer report mapping).

- The client answers with its own InformationReport.
- An acknowledgement holds `Transfer_Report_ACK` with the transfer set name. It also holds `Transfer_Set_Time_Stamp` with the value from the report.
- The domain of the acknowledgement variable is the domain of the transfer set name.
- A client that gets a wrong data set name discards the data and sends `Transfer_Report_NACK`.
- After a NACK or a missing acknowledgement, a server with Block 7 triggers the event condition `Data_failure`.
- A server without Block 7 decides its own action.
- The text defines no timeout value and no resend.

### Note 01, question 8: block data

The header is answered (E1). The value encodings stay open.

- The octet string starts with one rule octet. No length field follows. This agrees with the captures that note 01 cites (see K4).
- Rule 0 appends every member of the data set in order.
- Rule 1 puts a 1-octet position before each value. Rule 2 puts a 2-octet position.
- Positions start at 0. All items are octet aligned.
- With RBE, the server chooses rule 1 or rule 2. The text recommends the shorter result.
- The report lists the special variables of the data set, and then the block.
- Variable length types are padded to their full length (E4).

### Note 01, question 9: information buffer

Answered for 1996-08 (E1, E2).

- A message uses two variables: a header and a buffer. Their scope is VCC or domain.
- The header is InfoReference, LocalReference, MessageId, and Size, all 32-bit integers.
- The buffer is the smallest predefined type that holds the body. E2 describes it as an array of XX octets.
- `Size` gives the number of valid octets.
- The type `IMTransferSet` is one boolean. The variable `IM_Transfer_Set` has association (AA-specific) scope.
- A report sends the header first, and then the buffer.
- The two texts spell the names differently (see K5).

### Note 01, question 10: control variables and tags

Answered in large part (E1, E2).

| Item | Content |
|---|---|
| Select | Read of `<device>_SBO`, which holds a 16-bit check-back ID |
| Operate | Write of `<device>` |
| Tag | Read or write of `<device>_TAG`: flags (bit string), then reason (visible string of 255) |
| Tag flags | bits 0 and 1 are `tag_hi` and `tag_lo`, bit 2 is the state (0 idle, 1 armed) |
| Tag values | 0 none, 1 open and close inhibit, 2 close only inhibit |
| Command, discrete setpoint | 16-bit integer |
| Command values | 0 trip, open, off, or lower. 1 close, on, or raise |
| Select state type `SBO` | timeout (GMTBasedS), then selected (boolean) |
| `ControlConfig` type | control type, setpoint type, device class, tag class, as 8-bit integers |
| Event condition names | `<device>_time`, `<device>_reset`, `<device>_success`, `<device>_fail` |

The server errors are MMS data access errors:

| Case | Error |
|---|---|
| Unknown device, or no tag on the device | `object-non-existent` |
| No access right | `object-access-denied` |
| Select of a device that is not available | `hardware-fault` |
| Select of an armed, busy, or inhibited device | `temporarily-unavailable` |
| Operate without select, after a select by another center, or on a tagged device | `temporarily-unavailable` |
| Device did not complete the command | `hardware-fault` |
| Set tag on an armed or busy device | `temporarily-unavailable` |

A positive write response shows that the device got the command. The success or failure event shows the outcome. On a VCC device, only the client that set a tag can change it.

The variable names for the `SBO` and `ControlConfig` types, and command structures with time stamps, stay open.

### Note 01, question 11: protection events and Device Outage

The types are answered for 1996-08 (E2).

| Type | Components |
|---|---|
| SingleProtectionEvent | SingleFlags, OperatingTime (16-bit, milliseconds), EventTime (TimeStampExtended) |
| PackedProtectionEvent | EventFlags, PackedFlags, OperatingTime, EventTime |

- SingleFlags bits 0 to 4 are elapsed time validity, blocked, substituted, topical, and event validity. Bits 6 and 7 are the state.
- The state is 1 off, 2 on, and 0 or 3 invalid.
- EventFlags bits 0 to 5 are general, phase 1, phase 2, phase 3, earth, and reverse.
- A set validity bit means invalid, blocked, substituted, or not topical.
- Device Outage has three structures: new or revised schedule, cancel, and actual outage.
- The 1996 object model table lists Device Outage as optional. E4 lists it with the Block 8 objects.

The block that covers Device Outage in 2014 stays open.

### Note 01, question 12: identifier rules

Answered for 1996-08 (E1, clause 8). An identifier has 1 to 32 characters from `A-Z a-z 0-9 $ _`, and does not start with a digit. The 1996 profile (E3) adds no identifier table. Note 12 gives the rules of Table A.4.2 of the 2014 profile, from a reading by an implementer.

### Note 01, question 13: profile tables

Agrees with note 11 (E3). The 1996 profile annex holds the same groups of tables that note 11 reports from the SAGE statement. Two further items:

- The ACSE table marks the authentication functional unit as mandatory. Note 12 records ACSE authentication as optional in the opendatacon conformance statement. A difference of edition is possible but unconfirmed.
- Presentation must support default context negotiation, a default context name, and the `Simply Encoded Data` option.

### Note 01, question 14: mismatch behavior

Answered for 1996-08 (E1, association mapping). The operator rules in note 11 agree.

- After the associate, the client reads `Bilateral_Table_ID`, `TASE2_Version`, and `Supported_Features`.
- On a table ID or version mismatch, the client sends Conclude. It does not associate again until someone resolves the conflict.
- The client does not use an operation that `Supported_Features` omits.
- A server without a bilateral agreement for the caller refuses the Initiate.
- The designated initiator refuses an inbound request from its peer, with an Initiate error of class `initiate` and code `other`.

### Note 01, question 15: OperatorRequest, EventCodeRequested, StartTime

Answered for 1996-08 (E1).

- A StartTime of 0 or in the past starts monitoring at once. A future StartTime delays it.
- An operator at the server can ask for a report. This is the OperatorRequest condition.
- EventCodeRequested has a meaning only with the OtherExternalEvent condition.
- One definition says that IntegrityTimeOut applies only with RBE.
- A TLE of 0 is ignored. After one report exceeds the TLE, the server sends the next report anyway.

### Note 01, question 16: scope of transfer sets and special variables

Answered for 1996-08 (E1).

- Transfer sets, `Next_DSTransfer_Set`, and all special report variables have domain scope. The domain is the domain of the client.
- A client creates data sets with domain scope only. Data sets with VCC scope are predefined and cannot be deleted.

### Note 02, question 3: who requires Secure ICCP

- Red Eléctrica of Spain requires Secure ICCP with certificates, on port 3782, and also an IPsec tunnel between routers (E16).
- The AEMO standard in force (version 3.0) requires secure ICCP for network service providers (E22).
- Statnett's aFRR guide of 2025 says only that the link can use encryption in the future (E20, see K9).

### Note 02, question 6: TPDU size

CENACE of Mexico permits 128, 256, 512, 1024, and 2048 octets, with 1024 as the default (E9). No new source shows a larger value.

### Note 02, question 7: OSI and MMS behavior

See note 01, question 13, above.

### Questions with no new evidence

Note 01: question 7. Note 02: questions 1, 2, 4, 5, and 8.

## Further protocol facts

### Behavior from the 1996 texts

| Topic | Behavior | Source |
|---|---|---|
| Transfer set pool | An empty pool gives `temporarily-unavailable` | E1 |
| Transfer set pool | A name stays allocated until disable, association end, or a failed start | E1 |
| Start transfer | Enabling an enabled set fails, and the set does not change | E1 |
| Start transfer | Without RBE, a data set that exceeds the PDU size gives `object-attribute-inconsistent` | E1 |
| RBE report | It lists the changed variables. It can send the whole data set for a shorter result | E1 |
| Stop transfer | The client accepts at least one more report | E1 |
| Conclude, abort | The server disables transfer sets, returns their names, and deselects devices | E1 |
| Delete data set | The server refuses while an active transfer set uses the data set | E1 |
| Initiator | With two roles, a prior agreement names the initiator | E1 |

### Data set definitions

E4 says that the client creates all data sets at each association. A server that keeps definitions needs a prior agreement, and the client then checks them.

### Keepalive and message size

E4 says that TP0 over TCP has no keepalive, so the application sends periodic test messages. It states 8000 octets as the longest MMS PDU in 1996. Longer information messages need segments that the applications define.

### Parameters that operators publish

| Parameter | Values | Source |
|---|---|---|
| Version | 1996-08 (Mexico). 2000-08 (Chile, Peru, Colombia) | E9 to E11, E13 |
| Blocks | 1 and 2 (Spain, Peru). 1, 2, 5 (Chile, Switzerland). 1, 2, 4, 5 (Colombia). 1 to 5 and 8 (Mexico) | E9 to E11, E13, E16, E18 |
| AP title | `2 16 3826`, three ASCII codes, `95 49 73` (Mexico). `1 3 9999 2` (Chile) | E9, E10 |
| AE qualifier | 1, range 0 to 2147483647 (Mexico). 100 (Chile) | E9, E10 |
| PSEL, SSEL, TSEL | `00 01` (Mexico). `00 09` (Chile) | E9, E10 |
| MMS PDU | 32000 (Switzerland), 32k (Chile), 65535 by default (Mexico) | E9, E10, E18 |
| Heartbeat | 10 s (Switzerland sample) | E18 |
| Requests pending, nesting level | 5 and 5 (Switzerland sample) | E18 |
| Integrity check | 600 s (Chile status), 900 s (Switzerland), 1 h (Mexico status) | E9, E10, E18 |
| Buffer time | 1 s for status, 5 s for analogs (Switzerland sample) | E18 |
| Analog period | 2 s (Chile). 2 s to 12 s by voltage and data kind (Mexico) | E9, E10 |
| Status type | Data_StateQTimeTag (Mexico). Data_StateQTimeTagExtended (Chile) | E9, E10 |
| Association initiator | The system operator (Chile, Peru, Spain) | E10, E11, E16 |

### Operating behavior that peers expect

- Spain tests that a wrong data type or a wrong scope on some points does not drop the link. The other points continue to arrive (E16, PDF p. 29).
- Spain's server tries up to four remote addresses in a cycle (E16, PDF p. 11 to 14).
- Peru requires an automatic reconnect within 10 s that alternates between the main and backup networks, with no retry limit (E11).
- On a live link, Peru marks data as uncertain after 3 minutes without an update from a company (E11, 4.4.2).
- A large point expansion can exceed internal database limits in an ICCP server, and the ICCP processes then stop (E23).
- Two server clusters with different point indexes can deliver opposite device states (E23).

## Conflicts

| # | Conflict | Which is closer to the standard |
|---|---|---|
| K1 | E2: Data_StateQ is one bit string. Note 01 (3.9), from Amendment 1: a structure of value and flags | Amendment 1 is later standard text. E2 explains the 1996-08 captures in note 01 |
| K2 | E1: an object name has three components, also for the VCC scope. Note 01 (3.4) has an empty VCC domain, and one implementation sends two components | E1 for 1996-08. Accept an empty or a filled domain name (unconfirmed for real peers) |
| K3 | E1 types Interval and IntegrityCheck as TimeIntervalS (16-bit) in clause 8. Its mapping clause says TimeInterval32 | Unconfirmed. Accept 32-bit values |
| K4 | E1 has no length field in block data. E4 and EPRI TR-113652 show one | E1, which is the specification and agrees with the captures |
| K5 | E1: `Info_Mess_Header`, type InfoMessHeader, and `Info_Buff_XXX`. E2: types InfoBufHeader and `InfoBuf_XX`. Note 01 has an octet string, E2 an array of octets | The variable names in E1 agree with note 01. The buffer type stays unconfirmed |
| K6 | E11 codes states `00` as error and `11` as in transit | E2 and note 01: `00` is between and `11` is invalid. E11 is a local convention |
| K7 | E2 gives Data_Real a format width of 24. Note 01, from Amendment 1, gives 32 | Amendment 1. E2 explains the width of 24 that note 02 records |
| K8 | In E2, the value lists for the setpoint type and the tag class in `ControlConfig` do not fit their ranges | Unconfirmed |
| K9 | E20 treats encryption as a future option. Note 11 (D19) cites a Statnett specification that requires an encrypted link | Unconfirmed. E20 is dated 2025-11-28 |
| K10 | E13 names ICCP "TASE.1". E18 names TASE.2 "IEC 60870-6-104" | Both are errors in the documents |

Note 01 (3.3) records two statements in TR-113652 about the initiator. E1 resolves them: only a client initiates, and two-role peers agree on which side does it.

## Source entries

All sources are free and need no login.

### E1. TASE.2 Services and Protocol, ICCP version 6.1 (part 503)

- Utility Communications Specification Working Group, August 1996, English.
- Original (gone): `http://www.sisconet.com/downloads/iccp503.doc`
- Archive: <https://web.archive.org/web/20030409042843id_/http://www.sisconet.com:80/downloads/iccp503.doc>
- Gives: the service model (clauses 5 and 6), the MMS mapping (clause 7), and the named types and variables (clause 8).
- Answers: note 01 questions 4, 5, 6, 8, 9, 10, 12, 14, 15, and 16.
- Trust: working group text. Some text converters drop lines from the file, for example `BlockData`.
- Conflicts: K2, K3, K4, K5.

### E2. TASE.2 Object Models, ICCP version 6.1 (part 802)

- Same group, August 1996, English.
- Original (gone): `http://www.sisconet.com/downloads/iccp802.doc`
- Archive: <https://web.archive.org/web/20030409172515id_/http://www.sisconet.com:80/downloads/iccp802.doc>
- Gives: MMS types (clause 6), the attribute mapping (clause 7), usage tables for states and commands, and object conformance by block.
- Answers: note 01 questions 1, 2, 3, 9, 10, and 11.
- Trust: working group text.
- Conflicts: K1, K5, K6, K7, K8.

### E3. TASE.2 Profiles, ICCP version 6.1 (part 702)

- Same group, version 1996-11, prepared February 1997, English.
- Original (gone): `http://www.sisconet.com/downloads/iccp702.doc`
- Archive: <https://web.archive.org/web/20030409073518id_/http://www.sisconet.com:80/downloads/iccp702.doc>
- Gives: the profile stack and the requirement lists for TASE.2, MMS, ACSE, presentation, and session (annex A).
- Answers: note 01 question 13 and note 02 question 7.
- Trust: working group text.

### E4. ICCP User Guide, final draft

- KEMA-ECC for EPRI (T. Saxton, D. Ambrose, F. Kendall), 1996-10-08, English.
- Original (gone): `http://www.sisconet.com/downloads/usrguid5.doc`
- Archive: <https://web.archive.org/web/20030410141538id_/http://www.sisconet.com:80/downloads/usrguid5.doc>
- Note 11 lists the original address as not retrieved.
- Gives: the intent of each block, local implementation issues, data set and information message practice, and interoperability test levels.
- Answers: note 01 questions 8 and 11.
- Trust: guide, and a draft.
- Conflicts: K4.

### E5. TASE.2 conformance statement of Tamarack Consulting

- Tamarack Consulting, ICCP revision 6.15, last revised 2001-02-01, English. Hosted by NettedAutomation.
- Original (gone): `http://www.nettedautomation.com/download/iccppics_2002-02-05.pdf`
- Archive: <https://web.archive.org/web/20031104125900id_/http://www.nettedautomation.com:80/download/iccppics_2002-02-05.pdf>
- Gives: a complete TASE.2 statement for a server-only product with Blocks 1, 2, and 5.
- It leaves TLE, critical, block data, and information messages blank. It claims protection events and Get and Set Tag.
- Answers: none directly. It is a model for an implementation statement.
- Trust: vendor document.

### E6. The LiveData ICCP Server, white paper CWP-ICCP-014

- LiveData, 2012-04-02 (an earlier issue is dated 2005-02-18), English.
- Archive: <https://web.archive.org/web/20160317204857id_/http://www.livedata.com/Portals/201659/docs/livedata_paper_iccp.pdf>
- Gives: the MMS services for each block (PDF p. 13), and the required CBBs `str1`, `str2`, `vnam`, and `vlis`, with `valt` optional (PDF p. 14).
- The services are Initiate, Conclude, Abort, Reject, Identify, GetNameList, Read, Write, InformationReport, and GetVariableAccessAttributes. The three named variable list services complete the set.
- The check marks of its conformance tables do not render, so this note takes no support claim from them.
- Answers: note 02 question 7.
- Trust: vendor document.

### E7. ICCP implementation for distributed control systems

- PNM, Invensys, and LiveData authors, about 2005, English.
- Archive: <https://web.archive.org/web/20090419053328id_/http://www.livedata.com:80/images/stories/pnm_iccp.pdf>
- Note 11 lists the original as not retrieved.
- Gives: a power plant deployment with a written association agreement, point lists in spreadsheets, redundant servers, and fiber with a microwave backup.
- Answers: none.
- Trust: vendor paper. Little protocol detail.

### E8. SISCO product sheets

- SISCO, English: AX-S4 ICCP (archived 2003), Security Extensions for ICCP (September 2005), and ICCP Lite PLUS+ (April 2006).
- Archive: <https://web.archive.org/web/20030725182444id_/http://sisconet.com:80/downloads/MktLit_axs4iccp.pdf>, <https://web.archive.org/web/20120308011316id_/http://www.sisconet.com/downloads/MktLit_AXS4ICCP_Security_Extensions.pdf>, <https://web.archive.org/web/20060516090835id_/http://www.sisconet.com/downloads/MktLit_iccplitePLUS_406.pdf>
- Gives: secure and plain associations can run at the same time. The add-on renegotiates session keys on long associations.
- ICCP Lite PLUS+ finds data values on a peer, builds data sets and transfer sets, and repairs data set mismatches.
- Trust: vendor document.

### E9. Manual de Requerimientos de TIC, annex 10

- Mexico, Diario Oficial de la Federación, 2017-12-04, Spanish. CENACE is the system operator.
- URL: <https://diariooficial.gob.mx/nota_detalle.php?codigo=5506567&fecha=04%2F12%2F2017>
- Gives (annex 10, ICCP sections 6 to 10 and appendices A to E):
  - A minimum bilateral table: point name, shared reference, direction, access, version, role, period, and format.
  - An association form with version, table ID (32 characters, default `ver_0`), domains, AP titles, AE qualifier, selectors, TPDU size, and buffer interval.
  - The buffer interval ranges from 0 to 600 s, with default 0. Selectors range from `00` to `FF`.
  - AP titles that encode a three-letter application reference name as ASCII codes.
  - Domain pairs of the form `abc_xyz` and `xyz_abc`.
  - Source time stamps on all status data, UTC clocks, and double-point status.
- Answers: note 02 question 6.
- Trust: regulation. The text in force today is unconfirmed.

### E10. Requisitos para pruebas SITR, revision 5

- Coordinador Eléctrico Nacional of Chile, February 2026, Spanish.
- URL: <https://www.coordinador.cl/wp-content/uploads/2026/02/Caracteristicas-Tecnicas-para-la-conexion-de-coordinados-con-el-SITR_Rev5.pdf>
- Gives (PDF p. 8 to 22): bandwidth by point count, a sample association profile, and the data types.
- Status data goes by exception as Data_StateQTimeTagExtended. Analogs go each 2 s as Data_RealQ.
- The sample has VCC scope, a shortest interval of 5 s, and setpoint devices with tags and without select.
- Trust: operator document.

### E11. Norma técnica for real-time exchange, RD 243-2012-EM/DGE, and its coding rule

- Ministry of Energy and Mines of Peru and COES, 2012-11-20, Spanish.
- URL: <https://cdn.www.gob.pe/uploads/document/file/898479/RD-_243-2012-EM-DGE.pdf>
- Coding rule: <https://www.coes.org.pe/Portal/browser/download?url=Post%20Operaci%C3%B3n/Reportes%20de%20Inter%C3%A9s/Adecuaci%C3%B3n%20a%20la%20NTIITR/Formularios%20Gesti%C3%B3n%20RIS/CodificacionICCP.pdf>
- Gives: Blocks 1 and 2, port 102, a server information form (annex B), and functional and availability tests (annex C).
- Availability targets rise from 75 % to 96 %, and to 98 % for high priority signals.
- Measurements arrive within 7 s and status within 5 s. Time stamps have millisecond resolution. The deadband is within 1 %.
- A point name has five fixed fields: company (4), station (8), voltage (3), equipment (8), and unit. `_` pads the first four.
- Answers: note 01 question 12 (practice only).
- Trust: regulation.
- Conflicts: K6.

### E12. CAMMESA signal list and load connection annex

- CAMMESA of Argentina, signal list dated 2026-05-22, and Subanexo II for large new loads, 2026, Spanish.
- URLs: <https://microfe.cammesa.com/static-content/CammesaWeb/download-manager-files/Sotr/Listado%20de%20Se%C3%B1ales%20para%20SOTR.pdf> and <https://microfe.cammesa.com/static-content/CammesaWeb/download-manager-files/Res400-25/IF-2026-93217708-APN-DNRYDSE-MEC%20-%20Subanexo%20II.pdf>
- Gives: CAMMESA names each variable in its own domain. The generator configures the data set and transfer set, preferably by exception.
- Large loads connect with ICCP, which carries measurements, states, alarms, and operator texts.
- Trust: operator document.

### E13. STR reporting procedure, version 5

- XM of Colombia, November 2021, Spanish.
- URL: <https://www.xm.com.co/sites/default/files/documents/Instructivo_Calidad_STR_CREG015.pdf>
- Gives: Blocks 1, 2, 4, and 5, version 2000-08, and one data channel from each party (PDF p. 25 and 26).
- Trust: operator document.
- Conflicts: K10.

### E14. Guatemala NCO-02 and telemetry integration procedure

- AMM, the market operator of Guatemala, NCO-02 as updated 12-2025, Spanish.
- URLs: <https://www.amm.org.gt/portal/?wpfb_dl=25NCO-02+actualizado+12-2025.pdf> and <https://www.amm.org.gt/portal/?wpfb_dl=45Integracion_de_telemetria.pdf>
- Gives: the participant files an ICCP profile, server data, and link data. The operator then sets up a bilateral table.
- Point-to-point tests between centers check each point against the agreed names (NCO-02, PDF p. 36 to 39).
- Trust: operator document.

### E15. Procedure PT-06, telecontrol links

- ICE and CENCE of Costa Rica, resolution RE-0143-JD-2021, Spanish.
- URL: <https://apps.grupoice.com/CenceWeb/documentos/1/1027/15/PT-06%20Implementaci%C3%B3n%20de%20enlaces%20de%20telecontrol.pdf>
- Gives: TASE.2 is one permitted protocol. The operator defines the parameters of each link. The Internet is not a permitted medium.
- Trust: operator document.

### E16. Specification of links for real-time exchange with the system operator

- Red Eléctrica of Spain, version 3, 2022-06-01, Spanish.
- URL: <https://www.ree.es/sites/default/files/2023-11/20211501_Especificaciones_Tecnicas_Enlaces_Comunicaciones_OS.pdf>
- Gives:
  - TASE.2 over TCP/IP with Blocks 1 and 2, and Secure ICCP on port 3782 (port 102 for plain ICCP).
  - Two servers that run at the same time, with automatic failover.
  - An address test sequence for two servers and two networks (PDF p. 13).
  - A protocol certification checklist, including error cases and the change to secure ICCP with operator certificates (PDF p. 29).
- Answers: note 02 question 3.
- Trust: operator document.

### E17. RO-SC.BR.02, communication protocols, revision 4

- ONS of Brazil, 2022-08-04, Portuguese.
- URL: <https://www.ons.org.br//MPO/Documento%20Normativo/4.%20Rotinas%20Operacionais%20-%20SM%205.13/4.4.%20SSC%20e%20Telecom/4.4.1.%20Supervis%C3%A3o%20e%20Controle/RO-SC.BR.02_Rev.04.pdf>
- Gives: ICCP is the standard protocol between centers. IEC 60870-5-104 and DNP3 are alternatives after consultation.
- Its ICCP annex is the SAGE statement that note 11 lists as D1.
- Trust: operator document. A newer revision is possible.

### E18. Swissgrid prequalification conditions, IT annex

- Swissgrid, version of 2026-10-01, Italian.
- URL: <https://www.swissgrid.ch/dam/jcr:c8edb7ab-26a7-4ea1-9813-0914beca86fa/Anhang-01-Praequalifikationsbedingungen-IT.pdf>
- Gives a sample association configuration (PDF p. 78 and 79):
  - Application reference names, selectors, bilateral table ID, domain names, and Blocks 1, 2, and 5.
  - Both ends are client and server, and one end initiates.
  - Initiate delay 30 s, initiate and conclude timeouts 30 s, heartbeat 10 s.
  - MMS size 32000, 5 pending requests, 5 pending indications, nesting level 5.
  - Status and analog data sets by exception, with buffer times 1 s and 5 s, and integrity 900 s.
- Trust: operator document with sample values. Only the Italian version was read.
- Conflicts: K10.

### E19. Sonstige Marktregeln Strom, data exchange for grid operation, version 1.0

- E-Control of Austria, 2026-01-27, German.
- URL: <https://www.e-control.at/documents/1785851/1811582/SoMa_Datenaustausch_Netzbetrieb_v1.0+(1).pdf/f83c6d75-387f-4aa3-700a-156934fc1dad?t=1769587632984>
- Gives: TASE.2 is permitted between grid operators by agreement. Little protocol detail.
- Trust: regulation.

### E20. aFRR energy activation market, implementation guide for Norwegian providers

- Statnett, version 1.0, 2025-11-28, English.
- URL: <https://www.statnett.no/globalassets/for-aktorer-i-kraftsystemet/marked/reservemarkeder/afrr/statnett-implementation-guide-afrr-eam.pdf>
- Gives: a dedicated ICCP connection, names of the form `<unit>_<signal>`, spontaneous indications and set points, and cyclic measurements (PDF p. 30 to 32).
- Trust: operator document.
- Conflicts: K9.

### E21. Prequalification of units and aggregated portfolios

- Energinet of Denmark, 2024, English.
- URL: <https://www.energinet.dk/media/smlnjb3a/24042024-prequalification-of-units-and-aggregated-portfolios.pdf>
- Gives: a TASE.2 signal list for aFRR, with signals each 4 s (appendix 13.1).
- Trust: operator document.

### E22. Power System Data Communication Standard, version 3.0

- AEMO, effective 2023-04-03, English.
- URL: <https://www.aemo.com.au/-/media/Files/Electricity/NEM/Network_Connections/Transmission-and-Distribution/AEMO-Standard-for-Power-System-Data-Communications.pdf>
- Note 11 (D12) has the 2017 version and a draft of this version.
- Gives: secure ICCP for network service providers (5.2). End to end times are 2 s to 22 s by data class (table 2).
- Also: deadbands of 0.2 % to 0.5 %, a response to polls once each second, and control command delay of 2 s at most.
- Answers: note 02 question 3.
- Trust: operator standard.

### E23. NERC lessons learned about ICCP

- NERC, 2016 to 2020, English.
- URLs: <https://www.nerc.com/globalassets/programs/event-analysis/lessons-learned/20190503_loss_of_iccp_from_regional_neighbors.pdf>, <https://www.nerc.com/globalassets/programs/event-analysis/lessons-learned/ll20160604_iccp_communication_failure_due_to_firewall_patch_update.pdf>, <https://www.nerc.com/globalassets/programs/event-analysis/lessons-learned/ll20161103_loss_of_iccp_due_to_database_sizing_issue.pdf>, <https://www.nerc.com/globalassets/programs/event-analysis/lessons-learned/ll20161201_loss_of_iccp_local_control_center_notifications.pdf>, <https://www.nerc.com/globalassets/programs/event-analysis/lessons-learned/ll20201102_loss_of_se_due_to_contradicting_information_from_dual_iccp_clusters.pdf>
- Gives: operating failures from network paths, firewall changes, server table size limits, and unequal redundant databases.
- One lesson advises that peers cannot request data that the host does not originate.
- Trust: regulator reports. No protocol detail.

### E24. IPCOMM TASE.2 sheet

- IPCOMM, undated, English.
- URL: <https://www.ipcomm.de/protocol/TASE2/en/sheet.html>
- Gives: the layer stack, with RFC 1006 and RFC 1070 transports, and client and server roles. It gives no blocks, types, or parameters.
- Trust: vendor document.

### E25. IT-OT convergence for distribution operators

- H. Garlonta, EMERG journal, volume VI, 2020, English.
- URL: <https://emerg.ro/wp-content/uploads/2020/04/8.-Garlonta.pdf>
- Gives: a test link that uses Data_StateQTimeTag for double and single points and Data_RealQ for measurements (PDF p. 8).
- Trust: one journal article with little detail.

### E26. Smaller items

| Document | Fact | URL |
|---|---|---|
| CFE specification G0000-83, Mexico, 2005, Spanish | A plant communication server with Blocks 1, 2, 3, 4, and 8 | <https://lapem.cfe.gob.mx/normas/pdfs/t/G0000-83.pdf> |
| TNMP real-time monitoring specification, version 4, 2025, English | Point lists 100 days before connection, and name changes 10 days before a model load | <https://tnmp.com/sites/default/files/inline-images/TNMP%20Real-time%20Monitoring%20Data%20Specification%20V4%20091225.pdf> |
| IESO Participant Technical Reference Manual, issue 41.0, 2025, English | A participant supplies its own ICCP server and coordinates the link | <https://www.ieso.ca/-/media/files/ieso/document-library/market-rules-and-manuals-library/market-manuals/technical-reference/ptrm-ptrmmanual.pdf> |
| SPP ICCP modeling and test guide, English | SPP and each participant exchange object names and test the models | <https://www.spp.org/documents/19303/spp%20iccp%20modeling%20and%20validation%20test%20approach%20and%20participant%20guide.pdf> |
| CIM model class for a TASE.2 bilateral table, Zepben, English | A data model with table ID, table version, TASE.2 version, and information messages | <https://zepben.github.io/evolve/docs/cim/cim100/TC57CIM/IEC61970/Base/ICCPConfiguration/TASE2BilateralTable/> |

## Not retrieved

| Source | URL | Reason |
|---|---|---|
| SPP ICCP Handbook 1.31 and 1.33 | <https://www.spp.org/spp-documents-filings?id=20987> | the files are password encrypted |
| Ovation ICCP Interface User Guide | <https://powergenics.com/wp-content/uploads/2018/12/Ovation-ICCP-Interface-User-Guide-U3_1055.pdf> | marked "Westinghouse Process Control, Inc. Proprietary Class 2C", not used |
| NERC ICCP information form, design requirements, and implementation standards | `http://www.nerc.com/~filez/iccp_aief.pdf`, `iccp_design_requirements.pdf`, `iccp_implement_standards.pdf` | the Internet Archive holds only error pages for these addresses |
| Elia aFRR communication requirements | <https://www.elia.be/-/media/project/elia/elia-site/electricity-market-and-system/system-services/how-to-become-provider-documents-technical/20200331_afrr_-communication_requirement-v1_en.pdf> | HTTP 403 |
| CENACE Ecuador SDTR specification | <https://www.cenace.gob.ec/wp-content/uploads/downloads/2024/05/Especificaciones_tecnicas_sdtr_firmado0943101001716921728.pdf> | the certificate chain check fails |
| Andean Community resolution 2402 | <https://www.bocier.bo/wp-content/uploads/2024/05/CAN-Resolucion2402-AdopcionReglamentos-May2024-2.pdf> | HTTP 403 |
| Mackiewicz, AX-S4 ICCP with PI, 2003 | <https://cdn.osisoft.com/corp/en/media/presentations/td/T_D_2003_West/20c.pdf> | no archived copy |
| SISCO support request forms | `http://www.sisconet.com/downloads/suppform_axs4iccp.pdf` | the archive returns HTTP 404 |
| CENACE ICCP requirements, third-party copy | <https://1library.co/article/descripci%C3%B3n-y-requerimientos-generales-del-protocolo-iccp.q05dp43g> | unofficial upload, not opened (see E9) |
| AEMO, PLN, and Grid-India documents on Scribd | <https://www.scribd.com/document/355517257/SPLN-S4-001-2008-PENGUJIAN-SISTEM-SCADA-pdf> | unofficial uploads, not opened |

No source from a `.cn`, `.ru`, or `.ir` domain was used.

## Sources

| Entry | Title | Publisher, year | Kind |
|---|---|---|---|
| E1 to E3 | ICCP version 6.1, parts 503, 802, and 702 | UCS Working Group, 1996 and 1997 | primary (draft) |
| E4 | ICCP User Guide, final draft | EPRI, 1996 | secondary |
| E5 to E8 | Conformance statement, white paper, paper, and product sheets | Tamarack, LiveData, SISCO, 2001 to 2012 | primary (vendor) |
| E9 to E22 | Operator and regulator documents | see each entry | primary |
| E23 | Lessons learned | NERC, 2016 to 2020 | primary |
| E24 to E26 | Smaller items | see each entry | primary and secondary |

The links are in each entry.
