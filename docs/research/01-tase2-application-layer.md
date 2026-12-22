# ICCP / TASE.2 (IEC 60870-6) application layer: research note

Status of the facts: as of 2026-12-22.

This note paraphrases its sources. It does not replace the standards. The IEC standards were available only as public previews, so most wire details come from implementations and vendor documents.

## How to read the evidence tags

| Tag | Meaning |
|---|---|
| STD | Text of the standard: an IEC preview, or an excerpt of it that EPRI reproduces |
| DOC | Vendor, operator, EPRI, or laboratory document |
| IMPL | Claim of an open-source implementation, including its reading of the standard |
| WIRE | An implementation reports that it saw this in a packet capture of a real peer |
| UNCONFIRMED | No source settles the fact |

WIRE facts come mainly from one project ([opendatacon ICCPPort][odc-quirks]). It reports one third-party peer, mostly in the 1996-08 edition. Treat them as strong hints, not as proof of general behavior.

## 1. Structure of the standard

### 1.1 Parts

| Part | Subject | Edition and date | Evidence |
|---|---|---|---|
| 60870-6-503 | TASE.2 services and protocol | Ed. 1 1997, Ed. 2 2002-04, and Ed. 3 2014-07 | [2002 preview][503-2002] (STD), [2014 preview][503-2014] (STD), [webstore][ws503] |
| 60870-6-802 | TASE.2 object models | Ed. 1 1997, Ed. 2 2002-04, Amendment 1 2005, and Ed. 3 2014-07 | [2002 preview][802-2002], [Amd 1 preview][802-amd1], [2014 preview][802-2014] (STD) |
| 60870-6-702 | Application profile (layers 5 to 7, conformance tables) | Ed. 1 1998, and Ed. 2 2014-07 | [2014 preview][702-2014] (STD), [webstore][ws702] |
| TR 60870-6-505 | TASE.2 User Guide (informative) | Ed. 1 2002-08, Amendment 1 2005-09, and consolidated 1.1 2006-12 | [preview][505], [webstore][ws505] |
| 60870-6-601 | Transport profile, permanent access to a packet switched network | Ed. 1 1994-12 | [webstore][ws601] |
| TS 60870-6-602 | TASE transport profiles | Ed. 1 2001-04 (Technical Specification) | [preview][602] (STD) |
| 60870-6-1, -2 | Organization of the series, use of base standards | UNCONFIRMED (not looked up in a primary source) | |
| 60870-6-501, -502, -504, -701 | TASE.1 (a different protocol, not MMS based) | Out of scope here | [505][505] explains TASE.1 and TASE.2 |

Related external standards: MMS is ISO 9506-1 and -2 ([503:2014][503-2014]). Secure profiles come from IEC/TS 62351-4 ([702:2014][702-2014]).

### 1.2 What changed between editions

- 503 Ed. 3 (2014) made the Account, Program, Event Enrollment, and Event Condition objects and their services informative. It also put conformance blocks 6, 7, 8, and 9 out of scope ([503:2014 foreword][503-2014], STD).
- 702 Ed. 2 (2014) states the same changes. It says that the removed blocks were seldom used and that other means usually provide their functions ([702:2014 foreword][702-2014], STD).
- 802 Ed. 3 (2014) cancels Ed. 2 and Amendment 1. It puts blocks 6 to 9 and the services of those objects out of scope ([802:2014 foreword][802-2014], STD).
- Conflict inside 802:2014. Foreword item a) says that the four objects changed from informative to normative. Items b) to d) of the same foreword, and 503 and 702, say the opposite direction for services and mappings. The [webstore abstract][ws802] repeats the wording of item a). Item a) looks like an error (UNCONFIRMED).
- The normative object models of 802:2014 are IndicationPoint, ControlPoint, Protection Equipment Event, Device Outage, and InformationBuffer. Transfer accounts, power plant objects, and general data reports moved to informative annexes ([802:2014 contents][802-2014], STD).
- 702:2014 requires TCP/IP lower layers with RFC 2126, and IPv4 support is mandatory ([702:2014, 6.5][702-2014], STD).

### 1.3 Status in 2026

- The IEC webstore lists 503, 802, and 702 (2014) with stability date 2026, and shows no amendment, newer edition, or withdrawal ([503][ws503], [802][ws802], [702][ws702]). The same stability date applies to [505][ws505] and [601][ws601].
- UNCONFIRMED: whether TC 57 has a 2027 maintenance project or a new stability date. The webstore pages do not say.

### 1.4 TASE.2 version numbers on the wire

- A server publishes the named variable `TASE2_Version`, a structure of two integers, major and minor ([opendatacon][odc-h], WIRE, and [FreeTase2 client][ft2-client], IMPL).
- Deployed values are 1996-08 (major 1996, minor 8) and 2000-08 (major 2000, minor 8) ([SISCO AX-S4 ICCP sheet][sisco], DOC, [libtase2 guide][lt2-guide], DOC, and [opendatacon][odc-quirks], WIRE).
- 1996-08 is also called "ICCP Version 6.1" ([EPRI TR-113652, 1.4][epri1999], DOC).
- Conflict. The introductions of 503:2002 and 503:2014 both say that the version number of the standard is 2001-08 ([2002][503-2002], [2014][503-2014], STD). Implementations use 2000-08 for that generation and cite clause 8 of 503:2014 for it ([cB-Sigma][cbs-tase2], IMPL). Accept any value that a peer sends.
- The clause heading is `TASE.2_Version` ([503:2002 contents][503-2002], STD). The deployed wire name is `TASE2_Version`, because a dot is not an identifier character. cB-Sigma reads `TASE2_Version` first and then the dotted name ([source][cbs-names], IMPL).
- Edition differences that show on the wire:
  - 2000-08 adds `AllChangesReported` to the DS Transfer Set ([opendatacon quirk 12][odc-quirks], WIRE).
  - 2000-08 adds millisecond time stamp types ([libtase2 guide][lt2-guide], DOC, and [SISCO][sisco], DOC).

## 2. Conformance blocks

### 2.1 Contents

Block names and status are from [702:2014 Table A.2][702-2014] (STD). Contents are from [EPRI TR-113652, Table D-1 and 2.3][epri1999] (DOC, about 1996-08).

| Block | Name (702:2014) | 2014 status | Contents |
|---|---|---|---|
| 1 | Basic Services | mandatory | Association (initiate, conclude, abort). Data Value (get, set, get names, get type). Data Set (create, delete, get values, set values, get names, get element names). DS Transfer Set (start, stop, get next) with periodic reporting. IndicationPoint. Protection events are an optional object |
| 2 | Extended Conditions | optional | Integrity timeout and object change (report by exception) conditions |
| 3 | Blocked Transfers | optional | Report values packed in one octet string |
| 4 | Information Message | optional | Information Message Transfer Set and InformationBuffer: text or small binary files |
| 5 | SBO Device Control | optional | Device object (select, operate, set tag, get tag, and the actions timeout, local reset, success, failure) and ControlPoint |
| 6 | Programs | outside scope | Start, stop, resume, reset, kill, get program attributes (MMS program invocation) |
| 7 | Events | outside scope | Event Enrollment and Event Condition (MMS event management) |
| 8 | Accounts | outside scope | Transfer Account Transfer Set, account query, transfer accounts, device outage, power plant objects |
| 9 | Time Series | outside scope | Values of one point sampled over time, Time Series Transfer Set |

"Outside scope" means that a profile test ignores the feature, but a receiver must still decode its parameters ([702:2014, A.2.3][702-2014], STD).

### 2.2 What deployments use

- Block 1 is the minimum for any ICCP product, and users buy only the blocks that they need ([EPRI TR-113652][epri1999], DOC).
- MISO uses Blocks 1 and 2 for its ICCP data ([MISO BPM-031 r23 draft, 2026][miso], DOC).
- ISO New England asks each site to list its blocks, with "1,2" as the example. It wants status by exception and analogs periodically ([OP-18 Appendix A, rev. 7 draft][isone], DOC).
- SISCO AX-S4 ICCP supports Blocks 1 to 5 in both roles ([sheet, 2026][sisco], DOC).
- libtase2 supports Blocks 1, 2, 4, and 5, not 3 ([guide, v2.4][lt2-guide], DOC).
- Block 3 is in use: one project saw a real server send blocked reports ([opendatacon quirks 66 to 69][odc-quirks], WIRE).
- A 2001 EPRI report lists planned ISO/RTO uses of Blocks 4, 5, 7, and 8, for example schedules and outage reports ([EPRI 1001977][epri2001], DOC). UNCONFIRMED: how much Block 8 is in service today.

## 3. Object model

### 3.1 Scopes

- A server is a Virtual Control Center (VCC), which MMS calls a Virtual Manufacturing Device (VMD). An object has VCC scope (MMS vmd-specific) or ICC scope (MMS domain-specific). A domain represents what one bilateral agreement exposes ([503:2014 contents, clause 6.3][503-2014], STD, and [opendatacon][odc-h], IMPL).
- Data values and data sets can have either scope. Some clients use only domain data sets ([opendatacon PICS A.5][odc-pics], IMPL).
- `Supported_Features` and `TASE2_Version` have VCC scope. `Bilateral_Table_ID` and the transfer set variables have ICC scope ([opendatacon quirk 21][odc-quirks], WIRE).

### 3.2 Bilateral Tables

- A bilateral agreement states which elements a partner can access and how. A bilateral table is its computer form, and the form is a local matter ([503:2002, 3.3 and 3.4][503-2002], STD).
- A server keeps one table for each client and checks each request against it. Access levels are execute, read/write, read only, or none ([EPRI TR-113652, 2.2.5][epri1999], DOC).
- libtase2 ties a table to an ID, one domain, and the client AP title and AE qualifier. A point that is missing from the table gives `object-access-denied` ([guide][lt2-guide], DOC).
- The client reads `Bilateral_Table_ID` in the server domain. The IDs must match, or the association ends ([EPRI TR-113652, 7][epri1999], DOC, and [opendatacon][odc-readme], IMPL).
- The ID is a visible string of at most 32 characters (type `Visible-String-32`) ([opendatacon quirk 55][odc-quirks], IMPL citing 503).
- Each direction has its own table and ID, for example "1.1" ([ISO-NE OP-18][isone], DOC).
- The protocol has no operation that returns a table or announces a change. A client can list what it can see with Get Data Value Names ([EPRI TR-113652, 3 and 5.3.1.2][epri1999], DOC).

### 3.3 Associations

- The operations are Associate, Conclude, and Abort. Associations are long-lived. Clients and servers can both conclude or abort ([503:2002, 5.1.1][503-2002], STD).
- The protocol allows one association for each quality-of-service level between the same two sites ([503:2002, 5.1.1][503-2002], STD, and [EPRI TR-113652, 2.2.4][epri1999], DOC).
- Dual use. One association can carry both directions: each end is client and server at the same time. It is optional. If the peer does not support dual use, a site that offers it must fall back to single use ([EPRI TR-113652, 5.1][epri1999], DOC).
- The partners agree on the association type (single or dual direction) and on which end initiates ([ISO-NE OP-18, attachment 1][isone], DOC).
- Conflict. TR-113652 says in 5.1 that the client always initiates. In 2.2.4 it says that either side can initiate ([EPRI TR-113652][epri1999]). Implement the initiator role (TCP, ACSE) independently of the client and server roles ([opendatacon quirk 34][odc-quirks], IMPL).
- With dual use, invoke IDs are separate for each direction ([opendatacon quirk 15][odc-quirks], WIRE for dual use). libtase2 also supports dual-role endpoints ([guide][lt2-guide], DOC).

### 3.4 Special named variables and types

The 503:2002 table of contents lists these objects ([clauses 8.1 and 8.2][503-2002], STD):

- Types: Visible-String-32, ObjectName, TimeStamp, TimeStampExtended, time intervals, TransferSet types, Conditions, SupportedFeatures, TASE.2Version.
- Variables:
  - `Supported_Features`, `Bilateral_Table_ID`, `TASE.2_Version`, `Next_DSTransfer_Set`, `Next_TSTransfer_Set`
  - `Transfer_Set_Name`, `TA_Transfer_Set`, `IM_Transfer_Set`, `DSConditions_Detected`, `TSConditions_Detected`
  - `TAConditions_Detected`, `Event_Code_Detected`, `Transfer_Set_Time_Stamp`, `Transfer_Report_ACK`, `Transfer_Report_NACK`

| Variable | Type on the wire | Meaning | Evidence |
|---|---|---|---|
| `TASE2_Version` | structure {integer, integer} | major and minor version | [opendatacon][odc-h] WIRE |
| `Supported_Features` | bit string, 12 bits sent by peers | bit n-1 = block n, and bit 0 is the most significant bit of the first octet. Accept any length on receipt | [quirk 11][odc-quirks] WIRE (length), [cB-Sigma][cbs-features] IMPL (bit order) |
| `Bilateral_Table_ID` | visible string, max 32 | agreed table | [quirk 55][odc-quirks] |
| `Next_DSTransfer_Set` | object name structure | a free DS Transfer Set of the server pool | [FreeTase2][ft2-next] IMPL, [opendatacon PICS A.7][odc-pics] WIRE |
| `Transfer_Set_Name` | object name structure | set that made the report | [opendatacon PICS A.11][odc-pics] WIRE |
| `DSConditions_Detected` | bit string (5) | conditions that caused the report | [opendatacon PICS A.11][odc-pics] WIRE |
| `Transfer_Set_Time_Stamp` | integer, seconds since 1970 UTC | time of report generation | [libtase2 client API][lt2-client] DOC |
| `Event_Code_Detected` | 16-bit integer | code of an external event | [opendatacon quirk 68][odc-quirks] |
| `Transfer_Report_ACK` / `_NACK` | see 3.7 | acknowledgement of a critical report | [cB-Sigma][cbs-ack] IMPL |

Object name structure = {scope: unsigned (0 = VCC, 1 = domain), domain: visible string (empty for VCC), name: visible string} ([opendatacon][odc-h], WIRE for domain scope, and [cB-Sigma][cbs-obj], IMPL). One other implementation encodes only {domain, name} ([telcon-tase2 notes][telcon], IMPL, not checked against a peer).

`Supported_Features` in libtase2 defaults to Blocks 1, 2, 4, and 5 ([server API][lt2-server], DOC).

### 3.5 DS Transfer Set

A DS Transfer Set is one flat MMS structure. The client reads a free set name, then writes the whole structure. Sources: [cB-Sigma][cbs-ts] (IMPL, cites 503:2014 8.2.7.1), [opendatacon quirk 12 and header][odc-h] (WIRE), [libtase2 client API][lt2-client] (DOC, attribute meanings).

| # | Field | Type | Meaning |
|---|---|---|---|
| 1 | DataSetName | object name structure | data set to report |
| 2 | StartTime | integer, seconds since 1970 | 0 = start now |
| 3 | Interval | integer, seconds | period of cyclic reports |
| 4 | TLE | integer, seconds | time limit for execution: a report that the server cannot send in this time is discarded ([quirk 58][odc-quirks], IMPL citing 503 7.2.5.5.3). 0 = none |
| 5 | BufferTime | integer, seconds | delay after the first change, to collect changes. 0 = one report for each change |
| 6 | IntegrityCheck | integer, seconds | period of complete reports |
| 7 | DSConditionsRequested | bit string (5) | see below |
| 8 | BlockData | boolean | Block 3 format |
| 9 | Critical | boolean | the client must acknowledge each report |
| 10 | RBE | boolean | report by exception: send only changed members |
| 11 | AllChangesReported | boolean, 2000-08 only | true: report each change in the buffer time, false: only the last value |
| 12 | Status | boolean | true = enabled, and write false to stop |
| 13 | EventCodeRequested | 16-bit integer | external event code of interest |

- A 1996-08 peer uses 12 fields (no AllChangesReported). A 2000-08 peer refused the 12-field form with `type-inconsistent` ([quirk 12][odc-quirks], WIRE). The assignment of the fourth boolean in the 12-field form to Status is inferred.
- One 2000-08 peer refused AllChangesReported true with BufferTime 0 ([quirk 50][odc-quirks], WIRE). The reported rule also needs RBE and ObjectChange.
- The order of fields 1 to 10 has support from captures. UNCONFIRMED from standard text: the exact ASN.1 type names and integer widths.
- The stop operation (Status false) was not seen from a real peer ([quirk 25][odc-quirks]).

DSConditions bits (requested and detected). Index 0 is the first (most significant) bit on the wire.

| Index | Condition | libtase2 API constant |
|---|---|---|
| 0 | IntervalTimeOut | 1 |
| 1 | IntegrityTimeOut | 2 |
| 2 | ObjectChange | 4 |
| 3 | OperatorRequest | 8 |
| 4 | OtherExternalEvent | 16 |

Sources: [EPRI TR-113652, 2.2.7.3 and 2.3.2][epri1999] (names, DOC), [libtase2 DS conditions][lt2-ds] (values, DOC), [opendatacon PICS 7][odc-pics] (bit numbers, WIRE).

Reporting semantics ([libtase2 guide][lt2-guide], DOC):

| Condition | BufferTime | RBE | AllChangesReported | Report content |
|---|---|---|---|---|
| IntervalTimeOut | any | false | any | all members, current value |
| IntervalTimeOut | any | true | false | changed members, last value |
| IntervalTimeOut | any | true | true | changed members, all changes |
| ObjectChange | 0 | any | any | one report for each change |
| ObjectChange | >0 | false | any | all members at the end of the buffer time |
| ObjectChange | >0 | true | false | changed members, last value |
| ObjectChange | >0 | true | true | changed members, all changes |

- An integrity report is always complete ([EPRI TR-113652, 2.3.2][epri1999], DOC, and [opendatacon PICS 7][odc-pics], IMPL).
- The standard does not say how several values of one point appear with AllChangesReported (UNCONFIRMED, see [quirk 53][odc-quirks], which sends consecutive reports).

### 3.6 Data sets

- A data set is an MMS named variable list. It can mix data points with the special variables `Transfer_Set_Name`, `Transfer_Set_Time_Stamp`, `DSConditions_Detected`, and `Event_Code_Detected` ([libtase2 guide][lt2-guide], DOC).
- When the client creates the data set, it chooses which of these the report carries ([EPRI TR-113652, 2.2.7.3][epri1999], DOC).
- The design assumption is that the client creates its data sets on each association. A server can instead keep them, and then the client must check them ([EPRI TR-113652, 5.3.1.1][epri1999], DOC). Real peers keep them, so one client deletes before it defines ([quirks 16 and 33][odc-quirks], WIRE).

### 3.7 Transfer reports

- A report is an unconfirmed MMS InformationReport. It names its members by data set name (`variableListName`) or as a list of variables. Parse both forms ([quirk 13][odc-quirks], WIRE).
- The values follow the order of the members. The special variables are ordinary members, so their order comes from the data set definition. Find them by name ([quirk 14][odc-quirks], WIRE, and [telcon notes][telcon], IMPL). One client requires `Transfer_Set_Name` first in its own data sets ([PICS A.11][odc-pics]).
- An RBE report can list only the changed members inline (WIRE for parsing, [quirk 13][odc-quirks]).
- Critical reports. The client answers with its own InformationReport. It lists `Transfer_Report_ACK` (value: the transfer set object name) and `Transfer_Set_Time_Stamp` (value: the report time stamp), in the domain of the set. A NACK has only `Transfer_Report_NACK` ([cB-Sigma][cbs-ack], IMPL citing 503 7.2.5.5.2, and [quirk 56][odc-quirks]). A real peer sent the form with only `Transfer_Report_ACK` for a report that had no time stamp (WIRE). Accept both.
- A client discards a report with a wrong data set or transfer set name and sends a NACK ([quirk 59][odc-quirks], IMPL citing 503).
- The standard defines no acknowledgement timeout and no resend (IMPL reading, [opendatacon README][odc-readme]).

### 3.8 Block data (Block 3)

- The report has the special variables, then one variable whose value is an octet string. A real peer names it `Block_Data` with VCC scope ([quirks 66 and 67][odc-quirks], WIRE).
- The first octet is the rule ([EPRI TR-113652, 2.3.3][epri1999], DOC, and [quirk 69][odc-quirks], WIRE for rules 0 and 1):
  - 0 = every member in order (no report by exception)
  - 1 = pairs of 1-octet position and value
  - 2 = pairs of 2-octet position and value
- Conflict. EPRI describes a total length field after the rule number. The captures show no length field: values follow the rule octet at once ([quirk 69][odc-quirks], example octets). Follow the captures and test against a peer.
- Position is 0-based in the full data set, special variables included ([quirk 69][odc-quirks], WIRE).
- The width of each value is fixed, and the byte order is big-endian. Observed ([quirk 68][odc-quirks], WIRE): `Transfer_Set_Name` 65 octets (1 scope, 32 domain, 32 item, zero padded), time stamp 4, `DSConditions_Detected` 1, `Event_Code_Detected` 2, RealQ 5 (float, flags), StateQ 1. Other point types are UNCONFIRMED.
- The receiver needs prior knowledge of member types ([EPRI TR-113652, 2.3.3.1][epri1999], DOC).

### 3.9 Data value types (802)

Base types ([802 Amendment 1, B.3.2][802-amd1], STD). The stated widths are maximums: BER can send fewer octets.

| Type | MMS type |
|---|---|
| Data_Real | floating-point, format width 32, exponent width 8 |
| Data_State | bit string of 8 (state plus quality, table below) |
| Data_Discrete | integer, width 32 |
| Data_StateSupplemental | bit string of 8: state (2), tag (2), expected state (2), reserved (2) |
| Data_Flags | bit string of 8: as Data_State, but the first two bits are unused |
| Data_TimeStamp | GMTBasedS (seconds) |
| Data_TimeStampExtended | TimeStampExtended |
| COV_Counter | unsigned, width 16 |

Quality and state bits. Bit names and indexes are from [Amendment 1][802-amd1] (STD). Wire masks use the BER rule that index 0 is the most significant bit ([opendatacon][odc-h], WIRE).

| Index | Name | Wire mask | libtase2 API constant |
|---|---|---|---|
| 0 | State_hi (Data_State only) | 0x80 | 1 |
| 1 | State_lo (Data_State only) | 0x40 | 2 |
| 2 | Validity_hi | 0x20 | 4 |
| 3 | Validity_lo | 0x10 | 8 |
| 4 | CurrentSource_hi | 0x08 | 16 |
| 5 | CurrentSource_lo | 0x04 | 32 |
| 6 | NormalValue | 0x02 | 64 |
| 7 | TimeStampQuality | 0x01 | 128 |

The [libtase2 constants][lt2-point] use weight 1 << index. They are bit-reversed against the wire octet. Do not copy them as wire masks. One Rust implementation appears to do that ([telcon notes][telcon] describe the constants as the octet value).

| Field | 2-bit values (hi bit first) | Evidence |
|---|---|---|
| State | 0 between, 1 off/open/tripped, 2 on/closed, 3 invalid | [ISO-NE status convention][isone] DOC, [libtase2][lt2-point], [opendatacon][odc-h] |
| Validity | 0 VALID, 1 HELD, 2 SUSPECT, 3 NOTVALID | [libtase2][lt2-point] DOC |
| CurrentSource | 0 TELEMETERED, 1 CALCULATED, 2 ENTERED, 3 ESTIMATED | [libtase2][lt2-point] DOC |
| NormalValue | 1 bit: 0 normal, 1 abnormal | [opendatacon][odc-h], [cB-Sigma][cbs-flags] IMPL |
| TimeStampQuality | 1 bit: 0 valid, 1 invalid | [opendatacon][odc-h] IMPL |

Conflicts. A third-party Wireshark plugin puts validity at mask 0xC0, normal value at 0x20, and reads a set bit as "normal" ([source][chaugan], IMPL). That layout disagrees with Amendment 1. The polarity of NormalValue is UNCONFIRMED from standard text: the preview names the two values but not the bit value.

Meaning of the validity and source codes ([Amendment 1, B.2.3][802-amd1], STD): HELD = a previous value is kept, SUSPECT = questionable, ENTERED = typed by hand, and ESTIMATED = from a state estimator or similar.

Structures. Component order matters.

| Type | Components | Evidence |
|---|---|---|
| Data_RealQ, Data_DiscreteQ, Data_StateSupplementalQ | Value, Flags | [Amd 1][802-amd1] STD |
| Data_StateQ | Value (Data_State), Flags | [Amd 1][802-amd1] STD. See conflict below |
| Data_RealQTimeTag, Data_DiscreteQTimeTag, Data_StateSupplementalQTimeTag | Value, TimeStamp, Flags | [Amd 1][802-amd1] STD |
| Data_StateQTimeTag | TimeStamp, Data_State (state and flags) | [Amd 1][802-amd1] STD |
| Data_RealExtended, Data_DiscreteExtended, Data_StateSupplementalExtended | Value, TimeStamp, Flags, COV | [cB-Sigma][cbs-types] IMPL. Order UNCONFIRMED |
| Data_StateExtended | TimeStamp, Data_State, COV | [cB-Sigma][cbs-types] IMPL. Order UNCONFIRMED |
| ...QTimeTagExtended (2000-08) | Value, TimeStampExtended, Flags. State form: TimeStampExtended, Data_State | [cB-Sigma][cbs-types] IMPL. Order UNCONFIRMED |
| TimeStampExtended | GMTBasedS seconds, milliseconds (16-bit) | [cB-Sigma][cbs-tase2] IMPL |

- "Q" adds quality, "TimeTag" adds seconds, "Extended" adds the change-of-value counter, and "QTimeTagExtended" carries milliseconds and is 2000-08 only ([libtase2 guide][lt2-guide], DOC).
- Conflict on StateQ. Amendment 1 gives a structure of two bit strings. A real 1996-08 peer sends one bit string with state and flags in one octet ([opendatacon][odc-h], WIRE). EPRI says that state and quality use one octet ([TR-113652, 2.3.1.1][epri1999], DOC). cB-Sigma says that peers before 2014 send the bare bit string ([source][cbs-decode], IMPL). Accept both forms.
- Conflict on Data_State. Amendment 1 makes it 8 bits. opendatacon treats the type without Q as a 2-bit string ([PICS 6][odc-pics], not seen on the wire).
- Conflict on order. Some implementations put the time stamp first or last ([opendatacon][odc-pics], [telcon][telcon]). The standard preview puts it between value and flags. Follow the standard.
- A reader cannot tell several types apart from the data alone, for example {integer, flags}. Configure the type, or read it with GetVariableAccessAttributes ([quirk 19][odc-quirks]).

### 3.10 Indication points and control points

- IndicationPoint is a read-only input. Its attributes are name, type (REAL, STATE, DISCRETE, STATESUPPLEMENTAL), value, quality class, normal source, time stamp class, and COV class. Some attributes only select the MMS type and are never sent ([802:2014, 5.2][802-2014], STD).
- A state type holds four states. Use a discrete type for more ([EPRI TR-113652, 2.3.1.1][epri1999], DOC).
- StateSupplemental carries state, tag, and expected state. A mismatch of state and expected state shows that the source sees a problem ([802:2014, 5.2.2][802-2014], STD).
- ControlPoint types are command and setpoint (real or discrete). A device is direct or select-before-operate ([EPRI TR-113652, 2.3.4][epri1999], DOC).

| Item | Value | Evidence |
|---|---|---|
| Command, discrete setpoint | integer, 16 bits | [quirk 54][odc-quirks] IMPL citing 802 6.2.2 |
| Real setpoint | float 32 | [quirk 51][odc-quirks] WIRE |
| Check-back ID | integer, 16 bits, set in the bilateral table | [quirks 42 and 54][odc-quirks] |
| Command codes | 0 = trip/open/off/lower, 1 = close/on/raise. A real client also wrote 1 and 2 for double-bit devices | [cB-Sigma][cbs-types] IMPL, [device control notes][odc-dev] WIRE |
| Tag values | 0 none, 1 open and close inhibit, 2 close only inhibit (libtase2 also defines 3 invalid) | [EPRI TR-113652][epri1999], [libtase2 common][lt2-common] DOC |

### 3.11 Device control model

- The device states are IDLE and ARMED. Select arms an interlocked device. Operate needs ARMED for such a device. A timeout or a local reset returns it to IDLE. Success and failure are server actions ([EPRI TR-113652, 2.2.7.6][epri1999], DOC).
- The server checks that the device exists, that the table permits the request, and that the device is available. It returns the CheckBack name and the selection time. The client can then operate or cancel ([EPRI TR-113652, 2.3.4][epri1999], DOC).

MMS form (device name `D`):

| Operation | MMS | Evidence |
|---|---|---|
| Select | Read `D_SBO`, and the answer is the check-back ID | [quirks 39 and 51][odc-quirks] WIRE |
| Operate | Write `D` with the bare value | [quirks 39 and 51][odc-quirks] WIRE |
| Get tag / set tag | Read / Write `D_TAG` = {flags: bit string (3), reason: visible string, max 255} | [quirk 60][odc-quirks] IMPL, [cB-Sigma][cbs-tag] IMPL |
| Readable selection state | `SBO` = {timeout, selected} | [cB-Sigma][cbs-sbo] IMPL. Variable name UNCONFIRMED |
| Control configuration | {control type, setpoint type, device class, tag class} | [cB-Sigma][cbs-cfg] IMPL. Variable name UNCONFIRMED |
| Timeout, success, failure, local reset | MMS event notifications (Block 7) | [device control notes][odc-dev] IMPL |

- Errors are data access errors of the Read or Write, for example `temporarily-unavailable` (busy, not armed) and `hardware-fault` ([quirk 40][odc-quirks], IMPL citing 503 7.2.6).
- The bit order of the tag value in the tag flags is UNCONFIRMED ([quirk 60][odc-quirks]).
- libtase2 makes the select timeout configurable in milliseconds ([server API][lt2-server], DOC). libtase2 reserves the name suffixes `_SBO` and `_TAG` ([guide][lt2-guide], DOC).

### 3.12 Information messages (Block 4)

- InformationBuffer has an information reference, a local reference, a message ID, a size, and the octets. It carries text or small binary files ([EPRI TR-113652][epri1999], DOC, and [libtase2 guide][lt2-guide], DOC).
- Implementation form: variable `Info_Mess_Header` = {InfoReference, LocalReference, MessageID, Size}, then an octet string `Info_Buff_<n>`. `IM_Transfer_Set` is a boolean that enables the messages ([cB-Sigma][cbs-info], [names][cbs-names], IMPL, not checked against a peer). cB-Sigma notes that the standard also [spells it `Info_Buf_`][cbs-buf].
- A client cannot ask for one specific message. All messages are enabled together ([EPRI TR-113652, 2.2.7.4 and 5.3.3][epri1999], DOC).
- A message must fit in one MMS PDU. The application must split longer messages ([EPRI TR-113652, 5.3.3][epri1999], DOC).

### 3.13 Protection equipment events

- Two kinds exist: single events (state, duration, time) and packed events (start or trip, with the phases involved) ([EPRI TR-113652, 2.3.1.2][epri1999], DOC).

| Item | Content, in bit index order | Evidence |
|---|---|---|
| Single event flags (8) | elapsed time validity, blocked, substituted, topical, event validity, unused, state hi, state lo | [libtase2][lt2-point] DOC |
| Packed event flags | general, phase 1, phase 2, phase 3, earth, reverse | [libtase2][lt2-point] DOC |
| Packed quality flags | elapsed time validity, blocked, substituted, topical, event validity | [libtase2][lt2-point] DOC |
| SingleProtectionEvent | {flags, operating time in ms (16-bit), TimeStampExtended} | [cB-Sigma][cbs-types] IMPL |
| PackedProtectionEvent | {event flags, quality flags, operating time, TimeStampExtended} | [cB-Sigma][cbs-types] IMPL |

A set flag means the non-nominal case (invalid, blocked, substituted, not topical) ([cB-Sigma][cbs-types], IMPL).

### 3.14 Other objects

- Device Outage (normative in 802:2014) has a reference ID, owning utility, time stamp, station, device name, type, number, and rating. It also has activity data for new plan, revision, cancel, or actual outage ([cB-Sigma][cbs-outage], IMPL, and [EPRI TR-113652, 2.3.7.2][epri1999], DOC). UNCONFIRMED: field types and order from the standard, and the block that now covers it.
- The Blocks 8 and 9 objects are outside the 2014 scope. They include transfer account, transmission segment, profile value, account request, availability report, real time status, forecast schedule, curve, and time series. See [802:2014 contents][802-2014] and [EPRI TR-113652][epri1999].

## 4. Mapping to MMS

### 4.1 Operations

The 503:2002 contents show that clause 7.1 maps these operations to MMS ([503:2002][503-2002], STD): association, data value, data set, transfer set, account, device, program, event enrollment, and event condition. The preview does not include that text. The table gives implementation and vendor evidence.

| TASE.2 operation | MMS service | Evidence |
|---|---|---|
| Associate | Initiate, inside ACSE associate | [opendatacon PICS A.3][odc-pics] |
| Conclude | Conclude, then session release with ACSE release | [quirk 45][odc-quirks] WIRE |
| Abort | ACSE abort | [PICS A.3][odc-pics] |
| Get Data Value | Read | [503:2014, 1.5 context][503-2014], [PICS A.4][odc-pics] |
| Set Data Value | Write | [EPRI TR-113652, 2.2.7.2][epri1999] (operation), [PICS A.4][odc-pics] |
| Get Data Value Names | GetNameList (named variable, VMD or domain) | [PICS A.4][odc-pics] |
| Get Data Value Type | GetVariableAccessAttributes | [PICS A.4][odc-pics] |
| Create / Delete Data Set | DefineNamedVariableList / DeleteNamedVariableList | [PICS A.5][odc-pics] WIRE |
| Get / Set Data Set Element Values | Read / Write of a variable list name | [PICS A.5][odc-pics] |
| Get Data Set Names | GetNameList (named variable list) | [PICS A.5][odc-pics] |
| Get Data Set Element Names | GetNamedVariableListAttributes | [PICS A.5][odc-pics] |
| Get Next DS Transfer Set | Read `Next_DSTransfer_Set` | [PICS A.7][odc-pics] WIRE |
| Start / Stop Transfer | Write of the transfer set structure | [PICS A.7][odc-pics] |
| Transfer Report, critical ACK/NACK | InformationReport | 3.7 |
| Select, Operate, Get/Set Tag | Read, Write, Read/Write | 3.11 |
| Program operations (Block 6) | MMS program invocation services | [EPRI TR-113652, 2.3.5][epri1999] |
| Events (Block 7) | MMS event management services | [EPRI TR-113652, 2.2.7.8][epri1999] |

- A 2014 client proposes these services ([cB-Sigma][cbs-caps], IMPL citing 702 Tables A.17 to A.23): GetNameList, Identify, Read, Write, GetVariableAccessAttributes, the three named variable list services, InformationReport, and Conclude.
- 702:2014 excludes MMS services that TASE.2 does not need, and tells implementations to disable them ([702:2014, A.2.5 and Table A.2 notes][702-2014], STD).
- The data structure nesting level must be greater than 1 ([702:2014, 6.3][702-2014], STD).

### 4.2 MMS data encoding

- MMS Data tags ([Wireshark mms.asn][ws-asn], line 1484): array [1], structure [2], boolean [3], bit string [4], integer [5], unsigned [6], floating point [7], octet string [9], visible string [10].
- Data access errors 0 to 11: object-invalidated, hardware-fault, temporarily-unavailable, object-access-denied, object-undefined, invalid-address, type-unsupported, type-inconsistent, object-attribute-inconsistent, object-access-unsupported, object-non-existent, object-value-invalid ([mms.asn][ws-asn], line 1466).
- A 32-bit float is 5 content octets: `08` (exponent width), then IEEE 754 big-endian. 100.0 is `87 05 08 42 C8 00 00` ([quirk 51][odc-quirks], WIRE).
- Time types: GMTBasedS is a 32-bit count of seconds since 1970 UTC ([libtase2 client API][lt2-client], [cB-Sigma][cbs-tase2]). Time intervals exist in several units and widths ([503:2002, 8.1.5][503-2002] lists the types, and units are in [cB-Sigma][cbs-tase2], IMPL).
- The Wireshark source has an MMS dissector but no TASE.2 layer. At [commit 9872f11](https://github.com/wireshark/wireshark/tree/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan), `epan/` has no TASE.2 match. A third-party plugin adds one ([chaugan][chaugan-repo]).

## 5. Names, limits, and configuration

### 5.1 Names

- MMS object names are vmd-specific, domain-specific (domain ID and item ID), or aa-specific ([mms.asn][ws-asn], line 308).
- Identifier rule: 1 to 32 characters from `A-Z a-z 0-9 $ _`, not starting with a digit ([cB-Sigma][cbs-ident], IMPL citing 503 8.2.3). libtase2 permits only letters, digits, and `_` ([guide][lt2-guide], DOC).
- Conflict. Some stacks accept longer identifiers: 64 for IEC 61850 compatibility ([telcon notes][telcon]) or 255 ([opendatacon PICS 14][odc-pics]). Send at most 32, and accept more.
- 702:2014 has its own MMS identifier table (A.4.2), which the preview does not include ([contents][702-2014]).
- Names are case-sensitive in practice: most installation problems in one EPRI project were configuration errors, and spelling and case had to match exactly ([EPRI TR-113652, 11.2.2][epri1999], DOC).
- Point naming is a local matter. Partners usually define a common network name for each point ([EPRI TR-113652, 10.1][epri1999], DOC).

### 5.2 Limits seen

| Limit | Values | Evidence |
|---|---|---|
| Maximum MMS PDU | 8000 octets (EPRI), "8k or more" (ISO-NE), 32000 (opendatacon), 65000 (cB-Sigma) | [EPRI][epri1999], [ISO-NE][isone], [PICS 14][odc-pics], [cB-Sigma][cbs-caps] |
| Data set size | 600 items by agreement (ISO-NE), 500 (libtase2 server) | [ISO-NE][isone], [libtase2][lt2-guide] |
| Bilateral table ID | 32 characters | 3.2 |

### 5.3 Parameters that two centers agree on

From [ISO-NE OP-18 attachment 1][isone] and [EPRI TR-113652, 5.2 and 9.2][epri1999] (DOC):

- Primary and backup servers, IP addresses, AP title, AE qualifier, and presentation, session, and transport selectors.
- Single or dual direction association, and the initiating end.
- Bilateral table ID for each direction, domain names, and point list.
- Conformance blocks and TASE.2 version.
- Shortest periodic interval, maximum MMS PDU size, maximum number of associations.
- Data set names, data types, data that is critical, integrity period, deadbands, and message reference numbers.
- A Network Interface Control Document records these agreements.

Example values from a laboratory setup are AP title `2 16 3826 ...`, PSEL `0000 0001`, SSEL `00 01`, and TSEL `00 01` ([PNNL-26729][pnnl], DOC). The same source gives AE qualifier 1 or 2, version 1996, and bilateral table ID 1. These are examples, not defaults. ISO-NE requires AP titles under arc `2 16 3826` with the site name encoded as one arc for each character ([OP-18 addendum A][isone]).

Unsecured ICCP uses TCP port 102. libtase2 uses 3782 for TLS ([server API][lt2-server], DOC). Secure ICCP guidance is in [SAND2007-3345][sand] and IEC 62351-4.

## 6. Interoperability problems and guidance

| Problem or guidance | Evidence |
|---|---|
| Configuration mismatches, spelling and case | [EPRI TR-113652, 11.2.2][epri1999] |
| Bilateral table format and tools differ by vendor. Point list changes are not signaled by the protocol | [EPRI TR-113652, 3 and 5.3.1.2][epri1999] |
| Data set definitions can go out of step. Create them again on each association | [EPRI TR-113652, 5.3.1][epri1999] |
| No application-level acknowledgement except critical reports. Transport class 0 over TCP has no keep-alive like TP4, so detect dead links in the application | [EPRI TR-113652, 5.3.6 and 8.2][epri1999] |
| Edition mismatch: a 2000-08 peer refuses the 1996-08 transfer set form | [quirk 12][odc-quirks] |
| StateQ and other layouts differ from the current standard text | 3.9 |
| Peers send 12 bits of Supported_Features | [quirk 11][odc-quirks] |
| Accept non-minimal integers, indefinite BER lengths, any non-zero boolean, and an omitted `moreFollows` (means true) | [quirks 8 to 10][odc-quirks] WIRE |
| A peer can write a float to a command device | [quirk 51][odc-quirks] WIRE |
| Data sets that refer to missing points are refused as a whole. Check and remove the missing members | [quirk 36][odc-quirks] IMPL |
| ISO-NE: get data only from the source site, group similar data in data sets, report status by exception and analogs periodically | [OP-18][isone] |
| IEC interoperability test summary and version compatibility | [505, clause 20][505] (contents only) |

## 7. Published vulnerabilities and robustness tests

### 7.1 ICCP products

| CVE | Product | Bug class | Source |
|---|---|---|---|
| CVE-2005-4812 | SISCO OSI stack for Windows (MMS-EASE, AX-S4 ICCP) | malformed packets, denial of service | [VU#468798][vu468798] |
| CVE-2006-0059 | LiveData ICCP Server | heap overflow in the RFC 1006 layer | [VU#190617][vu190617] |
| CVE-2006-1178 | Tamarack MMSd | malformed RFC 1006 packets, denial of service | [VU#372878][vu372878] |
| CVE-2006-6489 | SISCO OSI stack | malformed packets, process termination and restart | [NVD search][nvd] |
| CVE-2007-2490 | LiveData Server | malformed COTP packet, crash | [VU#711420][vu711420] |
| CVE-2015-6574 | SISCO SNAP Lite (MMS-EASE, AX-S4 ICCP) | CPU exhaustion from a crafted packet (CWE-399) | [ICSA-22-349-14][icsa349] |
| CVE-2022-2277 | Hitachi Energy MicroSCADA X SYS600 ICCP | application layer: data updates with time stamps far in the future cause denial of service (CWE-20) | [ICSA-23-059-02][icsa059] |
| CVE-2022-38138 | Triangle MicroWorks IEC 61850 and ICCP libraries | uninitialized pointer access (CWE-824), clients and servers | [ICSA-22-249-01][icsa249] |

A Digital Bond paper reports that random data after a COTP connection crashed some SISCO-based servers in 15 to 20 seconds. It also shows a LiveData failure with an oversized TSEL ([Franz, "ICCP Exposed"][franz], DOC). The [EPRI threat report][epri2001] notes that ICCP alone has only bilateral table access control. NVD entries that use "ICCP" for Juniper MC-LAG concern a different protocol.

### 7.2 MMS defects in libIEC61850 (same PDU family)

From [NVD][nvd-libiec]:

| CVE | Defect |
|---|---|
| CVE-2019-19931, CVE-2020-7054 | heap overflow while decoding MMS Data (the second in bit strings) |
| CVE-2019-19944, CVE-2019-19957 | out-of-bounds read in BER length and integer decoding |
| CVE-2019-19930 | signedness error leads to a large allocation |
| CVE-2024-26529 | crash in DeleteNamedVariableList handling |
| CVE-2024-45970, CVE-2024-45971 | client stack overflow from a malicious server response |
| CVE-2026-68906 | loop or out-of-bounds read from a malformed AARE |
| CVE-2026-68907 | out-of-bounds read through DefineNamedVariableList |
| CVE-2026-48741 | NULL dereference from a bad alternate access range |

### 7.3 Test ideas

1. Fuzz TPKT, COTP, session, presentation, ACSE, and MMS decoders separately, with declared lengths that are short, long, zero, and huge.
2. Send oversized selectors and unknown COTP parameters.
3. Send deep nesting, indefinite lengths, huge element counts, and bit strings with bad unused-bit counts.
4. Fuzz the client with a hostile server: Identify, GetNameList (endless `moreFollows`), Initiate response, and reports.
5. Send time stamps of 0, negative, and far future. Send negative and huge intervals, BufferTime, and TLE.
6. Send a report that does not match its data set: fewer or more values, wrong types, unknown names.
7. Send block data with a bad rule, bad position, truncated value, or extra octets.
8. Send an information message whose Size is larger than its buffer.
9. Create and delete data sets in a loop, and exhaust the transfer set pool.
10. Never acknowledge critical reports.
11. Set a CPU and memory limit for each PDU and each association.

## Not retrieved

| Source | URL | Reason |
|---|---|---|
| EPRI TR-107176, ICCP User's Guide | <https://www.epri.com/research/products/TR-107176> | no free download found, and `https://restservice.epri.com/publicdownload/TR-107176/0/Product` gave HTTP 400 |
| Full text of IEC 60870-6-503, -802, -702, -505 | IEC webstore | paid. Only previews were read |
| Public hosted drafts of the TASE.2 User Guide | | the final draft of the EPRI ICCP User Guide (1996) is in the Internet Archive ([note 14](14-more-industry-sources.md), E4) |
| SISCO AX-S4 ICCP User Guide (third-party upload) | <https://pdfcoffee.com/usergdaxs4iccp142095pdf-pdf-free.html> | HTTP 403 |
| "Configuracion ICCP" manual (third-party upload) | <https://pdfcoffee.com/configuracion-iccp-pdf-free.html> | HTTP 403 |
| HAL paper that cites ICCP Version 6.1 | <https://hal.science/hal-01124676v1/document> | access challenge |
| Ipesoft D2000 ICCP documentation | <https://doc.ipesoft.com/pages/viewpage.action?pageId=17282639> | redirects to a documentation home page |
| Mackiewicz, "Using AX-S4 ICCP with PI" | <https://cdn.osisoft.com/corp/en/media/presentations/td/T_D_2003_West/20c.pdf> | HTTP 526 |
| SISCO security note for CVE-2015-6574 | <https://sisconet.com/images/security/SecNote_CVE-2015-6574-Portcullis-20160426.pdf> | HTTP 404 |
| NettedAutomation TASE.2 document, 1999 | <https://content.nettedautomation.com/n/download/tase2_1999_09_24.pdf> | text not extractable |

## Sources

Primary = the standard, or the owner of the product, operator rule, or advisory. Secondary = a report or implementation about it.

| Title | Publisher, year | URL | Kind |
|---|---|---|---|
| IEC 60870-6-503 Ed. 3 preview | IEC (VDE), 2014 | <https://assets.vde-verlag.de/iec-normen/preview-pdf/info_iec60870-6-503%7Bed3.0%7Db.pdf> | primary |
| IEC 60870-6-503 Ed. 2 preview | IEC (SIS), 2002 | <https://www.sis.se/api/document/preview/559181/> | primary |
| IEC 60870-6-802 Ed. 3 preview | IEC/CENELEC (iTeh), 2014 | <https://cdn.standards.iteh.ai/samples/24710/dcf4a28a807b46b99acc3d79f06ba850/SIST-EN-60870-6-802-2014.pdf> | primary |
| IEC 60870-6-802 Amendment 1 preview | IEC (SIS), 2005 | <https://www.sis.se/api/document/preview/567178/> | primary |
| IEC 60870-6-802 Ed. 2 preview | IEC (Elstandard), 2002 | <https://elstandard.se/documents/preview/682101> | primary |
| IEC 60870-6-702 Ed. 2 preview | IEC (iTeh), 2014 | <https://cdn.standards.iteh.ai/samples/19460/492c66592a574c6498538114f262bee3/IEC-60870-6-702-2014.pdf> | primary |
| IEC TR 60870-6-505 preview | IEC (iTeh), 2002 | <https://cdn.standards.iteh.ai/samples/10390/dff13496b4e84b2b843d1fb6a74047de/IEC-TR-60870-6-505-2002.pdf> | primary |
| IEC TS 60870-6-602 preview | IEC (iTeh), 2001 | <https://cdn.standards.iteh.ai/samples/10109/39bd3ae06f8b4c95a8ede50a6464917d/IEC-TS-60870-6-602-2001.pdf> | primary |
| IEC webstore pages | IEC | <https://webstore.iec.ch/en/publication/3760> (also /3769, /3768, /3764, /3765) | primary |
| Guidelines for ICCP Implementation, TR-113652 | EPRI, 1999 | <https://restservice.epri.com/publicdownload/TR-113652/0/Product> | secondary |
| ICCP: Threats to Data Security and Potential Solutions, 1001977 | EPRI, 2001 | <https://scadahacker.com/library/Documents/ICS_Vulnerabilities/EPRI%20-%20ICCP%20Protocol%20-%20Threats%20to%20Data%20Security%20and%20Potential%20Solutions.pdf> | secondary |
| Secure ICCP Integration Considerations and Recommendations, SAND2007-3345 | Sandia, 2007 | <https://www.energy.gov/sites/prod/files/oeprod/DocumentsandMedia/19-Secure_ICCP_Integration.pdf> | secondary |
| Secure ICCP Final Report, PNNL-26729 | PNNL, 2017 | <https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-26729.pdf> | secondary |
| OP-18 Appendix A, ICCP node requirements, rev. 7 draft | ISO New England, 2016 | <https://www.iso-ne.com/static-assets/documents/2016/11/a6_4_op18a_clean.pdf> | primary |
| BPM-031 r23 ICCP Data Requirements, draft | MISO, 2026 | <https://cdn.misoenergy.org/20261005%20MUG%20Item%2007%20Supplemental%20BPM-031-r23_ICCP_Data_Requirements_DRAFT785973.pdf> | primary |
| libtase2 developer guide 2.4 and C API | MZ Automation | <https://support.mz-automation.de/doc/libtase2/manual/latest/tase2_developer_guide.html> | primary (vendor) |
| AX-S4 ICCP product sheet | SISCO, 2026 | <https://www.sisconet.com/products/ax-s4-iccp/sisco-ax-s4-iccp-product-sheet.pdf> | primary (vendor) |
| ICCPPort README, PICS, headers (commit 2b4ad03) | opendatacon, 2026 | <https://github.com/neilstephens/opendatacon/tree/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort> | secondary |
| tase2 package (commit f121ba3) | cB-Sigma/iec61850, 2026 | <https://github.com/cB-Sigma/iec61850/tree/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2> | secondary |
| Protocol notes (commit c84e119) | janfietz/telcon-tase2, 2026 | <https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/docs/protocol-notes.md> | secondary |
| ICCP dissector plugin (commit 332a84f) | chaugan, 2026 | <https://github.com/chaugan/wireshark-iccp-dissector/tree/332a84fa012146d4d1c51680b07ae91539820e44> | secondary |
| FreeTase2 (commit a503d90) | aklira, 2020 | <https://github.com/aklira/FreeTase2> | secondary |
| MMS ASN.1 (commit 9872f11) | Wireshark, 2026 | <https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn> | secondary |
| ICCP Exposed | M. Franz, Digital Bond, S4 | <https://s4xevents.com/wp-content/uploads/2020/04/3franz.pdf> | secondary |
| Vulnerability notes 190617, 372878, 468798, 711420 | CERT/CC | <https://www.kb.cert.org/vuls/id/190617> (and the other IDs) | primary |
| ICSA-22-249-01, ICSA-22-349-14, ICSA-23-059-02 | CISA | <https://www.cisa.gov/news-events/ics-advisories/icsa-23-059-02> (and the other IDs) | primary |
| CVE records | NVD | <https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=ICCP> | primary |

## Open questions

No public source settled these facts. The project has no copy of the standards ([decision G2](../decisions.md)), so a capture or a reference peer must settle them. Until then, decision Q1 applies.

1. Component order of the Extended and QTimeTagExtended types.
2. The 2014 form of Data_StateQ, Data_State, and Data_StateExtended, and what 2000-08 peers send.
3. Polarity of NormalValue and TimeStampQuality in the standard text.
4. ASN.1 definitions of 503 clause 8: transfer set, time interval, SupportedFeatures, and version types, with integer widths and bit string sizes.
5. DS Transfer Set form on 1996-08: the fields after RBE.
6. Acknowledgement layout for critical reports, and the server duty for a missing acknowledgement.
7. Layout of several values of one point with AllChangesReported.
8. Block data: whether a length field exists, and encodings of all types except RealQ and StateQ.
9. MMS names and types of the information buffer, `IM_Transfer_Set` scope, and `Info_Buf_` or `Info_Buff_`.
10. MMS names of the SBO and control configuration variables, tag bit order, and command structures with time stamps.
11. Exact types of protection events and Device Outage, and the block that covers Device Outage in 2014.
12. Identifier and name rules of 702 Table A.4.2.
13. 702 Annex A tables after A.2: mandatory services and parameters, ACSE, presentation, and session values.
14. Required behavior for a bilateral table ID, version, or Supported_Features mismatch.
15. Meaning of the OperatorRequest, EventCodeRequested, and StartTime fields in edge cases.
16. Scope of `Next_DSTransfer_Set` and special variables for VCC data sets.

[503-2014]: https://assets.vde-verlag.de/iec-normen/preview-pdf/info_iec60870-6-503%7Bed3.0%7Db.pdf
[503-2002]: https://www.sis.se/api/document/preview/559181/
[802-2014]: https://cdn.standards.iteh.ai/samples/24710/dcf4a28a807b46b99acc3d79f06ba850/SIST-EN-60870-6-802-2014.pdf
[802-amd1]: https://www.sis.se/api/document/preview/567178/
[802-2002]: https://elstandard.se/documents/preview/682101
[702-2014]: https://cdn.standards.iteh.ai/samples/19460/492c66592a574c6498538114f262bee3/IEC-60870-6-702-2014.pdf
[505]: https://cdn.standards.iteh.ai/samples/10390/dff13496b4e84b2b843d1fb6a74047de/IEC-TR-60870-6-505-2002.pdf
[602]: https://cdn.standards.iteh.ai/samples/10109/39bd3ae06f8b4c95a8ede50a6464917d/IEC-TS-60870-6-602-2001.pdf
[ws503]: https://webstore.iec.ch/en/publication/3760
[ws802]: https://webstore.iec.ch/en/publication/3769
[ws702]: https://webstore.iec.ch/en/publication/3768
[ws505]: https://webstore.iec.ch/en/publication/3764
[ws601]: https://webstore.iec.ch/en/publication/3765
[epri1999]: https://restservice.epri.com/publicdownload/TR-113652/0/Product
[epri2001]: https://scadahacker.com/library/Documents/ICS_Vulnerabilities/EPRI%20-%20ICCP%20Protocol%20-%20Threats%20to%20Data%20Security%20and%20Potential%20Solutions.pdf
[sand]: https://www.energy.gov/sites/prod/files/oeprod/DocumentsandMedia/19-Secure_ICCP_Integration.pdf
[pnnl]: https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-26729.pdf
[isone]: https://www.iso-ne.com/static-assets/documents/2016/11/a6_4_op18a_clean.pdf
[miso]: https://cdn.misoenergy.org/20261005%20MUG%20Item%2007%20Supplemental%20BPM-031-r23_ICCP_Data_Requirements_DRAFT785973.pdf
[lt2-guide]: https://support.mz-automation.de/doc/libtase2/manual/latest/tase2_developer_guide.html
[lt2-client]: https://support.mz-automation.de/doc/libtase2/c/latest/group__tase2__client.html
[lt2-server]: https://support.mz-automation.de/doc/libtase2/c/latest/group__tase2__server.html
[lt2-common]: https://support.mz-automation.de/doc/libtase2/c/latest/group__tase2__common.html
[lt2-point]: https://support.mz-automation.de/doc/libtase2/c/latest/group__tase2__point__value.html
[lt2-ds]: https://support.mz-automation.de/doc/libtase2/c/latest/group__ds__conditions.html
[sisco]: https://www.sisconet.com/products/ax-s4-iccp/sisco-ax-s4-iccp-product-sheet.pdf
[odc-readme]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md
[odc-quirks]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L1457
[odc-dev]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L690
[odc-pics]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/PICS.md
[odc-h]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/Tase2.h
[cbs-tase2]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/tase2.go
[cbs-obj]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L588-L635
[cbs-caps]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/tase2.go#L662-L681
[cbs-ack]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/tase2.go#L154-L171
[cbs-names]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L12-L43
[cbs-types]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L119-L146
[cbs-flags]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L200-L224
[cbs-decode]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L461-L470
[cbs-ident]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L636-L648
[cbs-ts]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L650-L681
[cbs-features]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L735-L742
[cbs-tag]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L857-L870
[cbs-sbo]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L899-L909
[cbs-cfg]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L939-L951
[cbs-info]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/values.go#L976-L1019
[cbs-outage]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/tase2.go#L467-L577
[cbs-buf]: https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/tase2/tase2.go#L437-L465
[telcon]: https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/docs/protocol-notes.md
[chaugan]: https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84fa012146d4d1c51680b07ae91539820e44/packet-iccp.c#L349
[chaugan-repo]: https://github.com/chaugan/wireshark-iccp-dissector
[ft2-client]: https://github.com/aklira/FreeTase2/blob/a503d90610020da6cb25da145a7ced16308fc0b1/tase2/client/client.py#L370-L413
[ft2-next]: https://github.com/aklira/FreeTase2/blob/a503d90610020da6cb25da145a7ced16308fc0b1/tase2/client/client.py#L310-L316
[ws-asn]: https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn
[franz]: https://s4xevents.com/wp-content/uploads/2020/04/3franz.pdf
[vu190617]: https://www.kb.cert.org/vuls/id/190617
[vu372878]: https://www.kb.cert.org/vuls/id/372878
[vu468798]: https://www.kb.cert.org/vuls/id/468798
[vu711420]: https://www.kb.cert.org/vuls/id/711420
[nvd]: https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=ICCP
[nvd-libiec]: https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=libiec61850%20MMS
[icsa249]: https://www.cisa.gov/news-events/ics-advisories/icsa-22-249-01
[icsa349]: https://www.cisa.gov/news-events/ics-advisories/icsa-22-349-14
[icsa059]: https://www.cisa.gov/news-events/ics-advisories/icsa-23-059-02
