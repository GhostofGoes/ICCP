# Community and code-host documentation on ICCP / TASE.2

Status as of 2026-12-22.

This note adds to [the application layer note](01-tase2-application-layer.md) and [the stack note](02-osi-mms-stack-and-security.md). It covers blogs, wiki pages, forums, and documentation in code repositories. It paraphrases all sources.

"AL-Q1" means open question 1 of the application layer note. "ST-Q1" means open question 1 of the stack note.

Trust words used here:

- Observed: an implementation reports what a real peer sent or accepted.
- Standard reading: an implementer says that they read the IEC text. The text was not checked here.
- Implementation: the behavior of one code base.
- Operator statement: a profile or guide from an industry body.
- Account: an article with no code and no captures behind it.

## Summary

Seven finds matter most.

1. The Idaho National Laboratory [Zeek parser][inl-types] encodes the structure of each type, from a stated reading of the 2014 editions of parts 503 and 802. It gives component orders and integer widths.
2. The opendatacon [conformance statement][odc-pics] follows the tables of part 702 Annex A. It gives the required status of services and parameters.
3. The opendatacon [README][odc-mace] describes MACE authentication as decoded from a real peer. Its signature scheme differs from the one in the stack note.
4. The [fcovatti client][fco-client] for the CEPEL SAGE server shows a second dialect of blocked reports. It also shows a two-variable report acknowledgement.
5. The German gas industry has a free [TASE.2 profile][dvgw] with type layouts, the bit values of NormalValue, parameter types, and operating practice.
6. An information message buffer is named `Info_Buff_<capacity>`, and `IM_Transfer_Set` has association scope ([parser][inl-types]).
7. The transfer set configuration of a real 2000-08 peer is published as a table ([opendatacon][odc-ts]).

## Answers to open questions

### AL-Q1. Component order of the Extended and QTimeTagExtended types

The [INL parser][inl-proc] builds these signatures (`iccp_processing.zeek` lines 2918 to 3040). Trust: standard reading.

| Type | Components in order |
|---|---|
| Data_RealQTimeTag, Data_DiscreteQTimeTag, Data_StateSupplementalQTimeTag | value, time (integer 32), flags |
| Data_StateQTimeTag | time (integer 32), state (bit string 8) |
| Data_RealExtended, Data_DiscreteExtended, Data_StateSupplementalExtended | value, time (integer 32), flags, COV (unsigned 16) |
| Data_StateExtended | time (integer 32), state, COV |
| QTimeTagExtended, value types | value, {seconds (integer 32), milliseconds (integer 16)}, flags |
| Data_StateQTimeTagExtended | {seconds, milliseconds}, state |

The `Extended` types use whole seconds. Only the `QTimeTagExtended` types carry milliseconds.

The [DVGW profile][dvgw] gives the same order for the three QTimeTag types that it uses (Part 2, 2.1.1.2 to 2.1.1.4). Trust: operator statement.

Conflicts:

- [opendatacon][odc-pics] puts milliseconds in its `Extended` types and states that this differs from 802:2014 (README, known limitations).
- The [ferrofire test notes][ff-test] report that one Rust stack (telcon-tase2) reads QTimeTag as {value, flags, time}. Two other code bases read {time, value, flags}. No capture that they used holds such a type. Both orders disagree with the parser and DVGW.

### AL-Q2. The 2014 form of Data_StateQ, Data_State, and Data_StateExtended

The INL signatures give `Data_State` as a bit string of 8 and `Data_StateQ` as a structure of two bit strings of 8. They give `Data_StateExtended` as {time, state, COV} ([parser][inl-proc]). Trust: standard reading. This agrees with the Amendment 1 text in the application layer note. Peers that send one bit string for StateQ use the older form.

### AL-Q3. Polarity of NormalValue and TimeStampQuality

The [DVGW profile][dvgw] gives the bit values (Part 2, 2.1.1.1.3):

- NormalValue: 0 is normal, 1 is abnormal.
- TimeStampQuality: 0 is valid, 1 is invalid.

Trust: operator statement. It agrees with cB-Sigma and opendatacon.

This profile also changes the meaning of NormalValue on purpose. In the German gas network, 0 marks a value that was captured periodically, and 1 marks a value that was captured spontaneously. Do not treat NormalValue 1 as an alarm in a library.

### AL-Q4. ASN.1 types of the transfer set and related objects

The [INL signatures][inl-proc] give these types. Trust: standard reading.

- Object name: structure {scope unsigned 8, domain visible string, name visible string}. Both strings have a variable length of at most 32.
- DSTransferSet: 13 members. They are the object name, five integers of width 32, a bit string of 5, five booleans, and an integer of width 16 (EventCodeRequested).
- Commands, discrete setpoints, and check-back names: integer of width 16.
- Tag_Value: structure {bit string 3, visible string of variable length at most 255}.

Conflict on integer widths. The five integers are StartTime, Interval, TLE, BufferTime, and IntegrityCheck.

| Source | StartTime | Interval, TLE, BufferTime, IntegrityCheck |
|---|---|---|
| [INL parser][inl-proc] | 32 | 32 |
| [DVGW profile][dvgw], which cites 503 clauses 5.2.9.1.1 and 8.1.6 | GMTBasedS | Integer16 (Interval, IntegrityCheck, BufferTime. TLE is not used) |
| [json-scada server][js-server] | 32 | 16 |

BER sends only the octets that a value needs. The width shows in type descriptions and range checks. Inference: a library must accept both widths.

SupportedFeatures and the version structure: no new type text was found.

### AL-Q6. Acknowledgement of critical reports

The [fcovatti client][fco-ack] sends an unconfirmed InformationReport with two domain variables, `Transfer_Report_ACK` then `Transfer_Set_Time_Stamp` (`mms_client_unconfirmed.c` lines 51 to 130). The first value is {unsigned 1, domain, transfer set name}. The second is an integer. The client was written for the SAGE server. Trust: implementation, with no capture.

The [opendatacon README][odc-quirks] reports these points (quirks 56 to 58, README lines 1521 to 1523):

- A real peer sent the one-variable form for a report without a time stamp. Observed.
- The same peer sends one acknowledgement for each critical report, within a few milliseconds. Observed.
- A missing or negative acknowledgement is meant to raise the MMS event condition `Data_failure`, where events exist. The standard sets no timeout and no resend. Standard reading.
- Its own server uses a 10 s timeout and a cap of 100 outstanding reports. These are local choices.

### AL-Q7. Several values of one point with AllChangesReported

The standard still has no layout. opendatacon reads clauses 5.3.10.2.2 and 7.2.5.5.3 as silent on this point ([quirk 53][odc-quirks]). It sends consecutive reports, and each lists a point at most once. The [json-scada server][js-server] also describes separate reports. Neither was checked against a real client.

### AL-Q8. Blocked reports

The [fcovatti report handler][fco-client] decodes Block 3 data from a SAGE server (`client.c` lines 697 to 985, sizes in `include/client.h` lines 20 to 32). Trust: implementation that was run against a real server. No capture is published.

| Item | SAGE dialect (fcovatti) | Other peer ([opendatacon][odc-quirks] quirks 66 to 69, observed) |
|---|---|---|
| Name of the octet string variable | the data set name (deduced from the code) | `Block_Data`, VMD scope |
| Special objects inside the string, rule 0 | no. Point records start after the rule octet | yes, 65 + 4 + 1 (+ 2) octets |
| Partial reports | rule 2. Rule 1 is not implemented by the client | rule 1, and rule 2 is accepted |
| Rule 2 position | 2 octets, big-endian, special objects counted (3 subtracted) | same |
| Length field | none | none |
| Analog record | 5 octets: float, flags | same (RealQ) |
| Status record | 7 octets: seconds (4), milliseconds (2), flags (1) | not seen |

The 7-octet record matches `Data_StateQTimeTagExtended`. The application layer note marks it as unconfirmed.

The SAGE client also meets placeholders for points that the server does not have. In an analog set the placeholder is `00 00 00 00 30` (zero value, not valid). Some placeholders are 7 octets long and end in `71`. The code comments call this unfinished.

Inference: a decoder can tell the two rule 0 forms apart by length, because it knows the type of each member. The variable name `Block_Data` is not reliable.

### AL-Q9. Information messages

From the [INL parser][inl-proc] (lines 3830 to 3900) and [its type file][inl-types]. Trust: standard reading.

- A message is exactly two report values: `Info_Mess_Header` and `Info_Buff_<n>`.
- The header is four integers of at most 4 octets: InfoReference, LocalReference, MessageID, Size.
- `<n>` is the capacity. The octet string is `<n>` octets long, and Size is at most `<n>`.
- Both variables have the same scope, VMD or domain.
- `IM_Transfer_Set` has association scope (aa-specific). It is a boolean.
- The 2014 edition also spells the buffer `Info_Buf_` in one place. It is also not consistent on whether this transfer set model is normative ([traceability record][inl-trace]).

The [DVGW profile][dvgw] adds deployment rules (Part 2, 2.7). Trust: operator statement.

- Each side declares a server message and a client message with the same reference number and a maximum size. A usual size is 3072 octets.
- The example reference numbers are 1001 and 1002. MessageId carries the UTC send time.
- A message must fit in one MMS message. The profile gives 16384 octets as the largest MMS message.
- No application acknowledgement exists.
- It uses these messages to move hourly archive files, because most products lack Block 9.

### AL-Q10. Device control names and tags

- A device `D` is the write-only variable `D` and the select variable `D_SBO`. The tag variable is `D_TAG` ([opendatacon][odc-dev], README lines 715 to 800). Select and operate are observed. Tags are standard reading only.
- The tag flag bits are named `tag_hi`, `tag_lo`, and `tag_state`. The text does not say whether `tag_hi` is the high bit of the tag value ([quirk 60][odc-quirks]).
- The standard gives no MMS names for the readable SBO state and control configuration variables ([quirk 43][odc-quirks]). Standard reading.
- Device actions arrive as MMS event notifications. The condition names end in `_time`, `_reset`, `_success`, and `_fail` ([INL parser][inl-proc], lines 768 to 775).
- A real client operated a multi-state command device with bare 1-octet integers 2 and 8, and set points with 32-bit floats. A multi-state device has no ON or OFF meaning. In a separate observation, a real client wrote 1 and 2 for double-bit devices. A real server answered a float to an integer device with `type-inconsistent` ([opendatacon][odc-dev], lines 711 to 713). Observed.

Command structures with time stamps: not found.

### AL-Q11. Protection events and Device Outage

Partial. In the part 702 tables, the DeviceOutage object has status optional. It appears in the accounts table and in the object model table ([conformance statement][odc-pics], A.6 and A.16). Field types of protection events and of Device Outage: not found.

### AL-Q12. Identifier rules of part 702

The [conformance statement][odc-pics] (A.4.2 to A.4.4) gives these rules. Trust: standard reading.

- An identifier is a BasicIdentifier of at most 32 characters. It does not start with a digit.
- MMS strings use ISO 646 only.
- Object names use BasicIdentifier.

The [INL record][inl-trace] adds that `TASE.2_Version` is an exception, because it holds a period.

### AL-Q13 and ST-Q7. Required services and parameters (part 702 Annex A)

Source: the [conformance statement][odc-pics], sections 8 to 13. Trust: standard reading by one implementer. In the codes, m is mandatory, o optional, i outside scope, and x excluded. Pairs are client / server.

| Item | Status |
|---|---|
| Read, Write, InformationReport, GetVariableAccessAttributes | m / m |
| DefineNamedVariableList, GetNamedVariableListAttributes, DeleteNamedVariableList | m / m |
| GetNameList, Identify | o / m |
| Status, UnsolicitedStatus, Rename, GetCapabilityList | x / x |
| Domain, program, semaphore, operator, journal, file, and access control services | x / x |
| Cancel | i / i |
| Parameter CBBs str1, str2, vnam, vlis | m / m |
| Parameter CBB valt | o / o |
| Parameter CBBs vadr, vsca, tpy, real, cei | i / i |
| Alternate access in DefineNamedVariableList | client i, server m |
| Data value scopes VCC and ICC | m1 / o |
| Data set scopes VCC and ICC | m1 / o |
| Get and set data value, get and set data set values and names | o / m1 |
| Create and delete data set | o / o |
| Transfer set model, start, stop, get next, StartTime, Interval | m1 / m1 |
| IntervalTimeOut, OperatorRequest, OtherExternalEvent, EventCodeRequested, DSConditions | o / m1 |
| ObjectChange, IntegrityTimeout, TLE, BufferTime, IntegrityCheck, Critical, RBE | o / m2 |
| BlockData | o / m3 |
| Security of IEC/TS 62351-4 | o / o |

Other points from the same source:

- The MMS nesting level must be greater than 1 (clause 6.3).
- When sent, AE titles use form 2 (OID and integer). A receiver must also take form 1 (table A.58).
- Neither side is required to end an association (note to table A.52).
- Part 702 clause 6.4 asks the presentation layer for default context negotiation, a default context name, and `simply encoded data`. This implementation has none of the three.

The parser adds two rules ([traceability record][inl-trace] and [coverage][inl-cov]). A server must not delete a data set that an active transfer set uses. A second definition of an existing data set name is a deviation.

### AL-Q14. Mismatch of bilateral table ID, version, or features

- Each direction has its own table and its own ID. The ID changes whenever the table changes. A client that reads an unexpected ID concludes the association, per clause 5.3.3.3 ([opendatacon][odc-bltid], README lines 265 to 270). Standard reading.
- The [ferrofire notes][ff-doc] apply clause 5.3.3.3 to a version mismatch too. Implementation.
- The [DVGW profile][dvgw] says that unequal table versions block the association. It recommends a version number that stays constant, so that one side can change its table first (Part 2, 2.5). Operator statement.
- The same profile says that missing rights must not end the association. The client reports the refused objects and uses the rest.

Required behavior for a Supported_Features mismatch: not found.

### AL-Q15. StartTime, OperatorRequest, and EventCodeRequested

- StartTime 0 means now. The first periodic report comes at the start of the second interval after StartTime, at the earliest. The first integrity report follows the same rule with its own interval ([DVGW][dvgw], Part 2, 2.3).
- Conflict: opendatacon sends the first integrity report at once ([quirk 26][odc-quirks], its own assumption). When the transfer set starts, the json-scada server sends a full report ([server notes][js-server]).
- If OtherExternalEvent is not requested, EventCodeRequested has no meaning ([INL parser][inl-proc], lines 4880 to 4895).
- The DVGW profile does not use OperatorRequest or OtherExternalEvent. A real 2000-08 peer requests both on every transfer set ([opendatacon][odc-ts]).

### AL-Q16. Scope of the special variables

`Next_DSTransfer_Set`, `Transfer_Set_Name`, `DSConditions_Detected`, `Event_Code_Detected`, `Transfer_Set_Time_Stamp`, and the ACK and NACK variables are domain variables. `Supported_Features` and `TASE.2_Version` have VMD scope ([INL type file][inl-types]). The DSTransferSet objects are domain variables too. The parser was corrected on this point after its standard review.

### ST-Q3 and ST-Q5. MACE and the A-profile encoding

The [opendatacon README][odc-mace] (lines 1186 to 1384) decodes MACE from a real peer. Trust: observed, one peer, vendor not named.

- The mechanism-name is `1.0.840.0.1.0.1.1`. IEC 62351-4 defines `1.0.62351.4.3.1` and asks receivers to tolerate the older value.
- The authentication value is an `external` with a certificate (leaf only, DER), a signing time, and a signature. The time is a 15-octet GeneralizedTime in UTC.
- The signature uses RSA with PKCS#1 v1.5 type 1 padding. The signed block is the SHA-1 DigestInfo header followed by the 15 time octets. No hash is computed.
- The receiver accepts 600 s of clock difference.
- The peer refused an unauthenticated request with diagnostic 9 (called AE-qualifier not recognized).
- The peer requires the responder to authenticate. If the responder does not, the peer aborts.
- A long ACCEPT keeps user data in parameter 193 with a three-octet length. A long CONNECT uses parameter 194.

This conflicts with the stack note. There, go-iec61850 signs the time with SHA-256. Inference: the two schemes do not interoperate.

## Other new facts

### Transfer set configuration of a real 2000-08 peer

Observed ([opendatacon][odc-ts], README line 428 and the table below it).

| Setting | Periodic set | Report by exception set |
|---|---|---|
| Special objects | Transfer_Set_Name | Transfer_Set_Name, Event_Code_Detected |
| Conditions | interval, operator request, external event | integrity, object change, operator request, external event |
| Interval / IntegrityCheck / BufferTime (s) | 5 / 0 / 0 | 0 / 30 / 2 |
| RBE / AllChangesReported | false / false | true / false |
| StartTime, TLE, BlockData, Critical, event code | all 0 or false | all 0 or false |

A 1996-08 peer used `Transfer_Set_Name` and `DSConditions_Detected`.

### Operating practice in the German gas network

All from the [DVGW profile][dvgw] (2012 edition). Trust: operator statement.

- It uses blocks 1, 2, 4, and 5.
- Two centers hold at most one association, even with redundant systems. They agree on the side that initiates, and that side reconnects.
- A new transfer set does not give an immediate general interrogation. The client must read the values after it connects.
- With RBE, a change of the time stamp alone causes no report. The profile cites clause 5.1.8.4.
- A connection is usually dropped after 180 s with no data. A dummy point that changes more often prevents this.
- A server offers 10 transfer sets by default.
- Parameter ranges are: Interval and IntegrityCheck 1 to 3600 s, BufferTime 1 to 600 s. A report is due within 10 s of its trigger.
- Data_Discrete is used for counters. ControlPoints are direct (no select) and have no tags. Success and failure events are not used.
- The command codes are 1 for open and 2 for close. Status 10 means open in its valve example.

### Interoperability quirks

| Quirk | Source and trust |
|---|---|
| A server product refused data sets that listed `Transfer_Set_Name` or `DSConditions_Detected`. A 2013 fix added them | [COPA-DATA knowledge base][copa], vendor statement |
| A peer can send local time where UTC is required. The client has an hour offset setting | [json-scada client][js-client], implementation |
| A server can lack `Next_DSTransfer_Set`. The client then takes the first listed transfer set | [json-scada client][js-client], implementation |
| A server can lack Identify. The client reads VMD variables `VendorName`, `ModelName`, `Revision` | [json-scada notes][js-client], implementation |
| Wrong transport selectors give a COTP disconnect with reason "address unknown" | [opendatacon][odc-trouble], README line 897, implementation |
| A real peer completed the TLS handshake and then closed TCP with no alert, because the client certificate was not registered | [opendatacon][odc-tls], README line 1093, observed |
| Release sequence of a real peer: MMS Conclude, FINISH with RLRQ reason urgent, DISCONNECT with RLRE reason not-finished, then the initiator closes TCP | [quirk 45][odc-quirks], observed |
| Both public ICCP captures send the object name scope as unsigned, with three members | [ferrofire test notes][ff-test], observed |

The release row adds evidence that the stack note did not have for FINISH from a real peer.

### Conflicts with the two earlier notes

1. Data_Real width. The DVGW profile gives `floating-point {format-width 24, exponent-width 8}` and attributes it to 802. This supports the Oracle text in the stack note. libiec61850 and the INL parser use 32 and 8. The value octets are the same. Only the type description differs.
2. Version variable name. The INL parser expects `TASE.2_Version` only, from the text of the standard. The application layer note and opendatacon use `TASE2_Version` for deployed peers.
3. MACE signature. SHA-1 header with no hash (observed) against SHA-256 (go-iec61850).
4. Block data variable name and special objects. Two real dialects exist (see AL-Q8).
5. Integer widths of transfer set parameters (see AL-Q4).
6. Command codes. The DVGW profile uses 1 and 2. The application layer note gives 0 and 1, and also records a client that wrote 1 and 2. The codes depend on the agreement. Status `10` is open in the DVGW valve example and closed in the application layer note (3.9). The reason is unconfirmed.
7. Order of QTimeTag members in telcon-tase2 and ferrofire (see AL-Q1).
8. A blog says that part 702 requires an implementation of ACSE authentication ([scadaprotocols stack page][sp-stack]). The conformance statement lists it as optional on both sides. The statement is closer to the standard, because it follows the Annex A tables.

## Annotated list of documents

| Title, author, year | Type | Covers | Answers | Trust |
|---|---|---|---|---|
| [ICSNPP-ICCP][inl], Idaho National Laboratory, 2026 (commit f27644b, BSD-3-Clause) | code and docs | type signatures, transfer set checks, information messages, device events, standard traceability, 61 private captures used in tests | AL-Q1, Q2, Q4, Q9, Q10, Q16 | standard reading, and a passive parser, not a peer |
| [ICCPPort README and PICS][odc-pics], opendatacon, 2026 (commit 2b4ad03) | code docs | 702 tables, MACE, blocked reports, device control, transfer set configuration, TLS troubleshooting | AL-Q6 to Q8, Q10 to Q15, ST-Q3, Q5, Q7 | observed (one peer) and standard reading, each row tagged. The notes used parts of it before |
| [fcovatti/iccp][fco] and [libiec_iccp_mod][fco-ack], F. Covatti, 2014 to 2018 | code | client for a SAGE server: blocked reports, ACK, data sets of up to 500 points. Also integrity 180 s, buffer 10 s analog and 1 s status, and select then write on VMD names | AL-Q6, Q8 | implementation run against a real server. Old, no captures |
| [Gas-Information Nr. 18][dvgw], DVGW, February 2012, in German | industry profile (free PDF, newer paid editions exist) | type layouts, bit values, parameters, connection rules, information messages, typical errors | AL-Q1, Q3, Q4, Q9, Q14, Q15 | operator statement. Gas sector, older editions of the standard |
| [json-scada ICCP drivers][js-client], R. Olsen, 2026 (commit 4366559, GPL-3.0) | code docs | client and server configuration, reporting tables, peer workarounds. The protocol library is not public | AL-Q4, Q7, Q15 | implementation, library not inspectable |
| [ferrofire ICCP notes][ff-doc], adamsrnmsu, 2026 (commit 4395d9b, MIT) | code docs | tests against two other Rust stacks and the two public captures | AL-Q1, Q14 | implementation. Its own layouts are from memory, and it says so |
| [zenon Process Gateway fix 31056][copa], COPA-DATA, 2013 | knowledge base | refused data set members | none | vendor statement |
| [TASE.2 guide][sp-guide], [bilateral tables][sp-blt], [stack][sp-stack], Z. El Intissar, July 2026 | blog | overview, order of server checks on a table, CIM profile `ICCPBLT01` for table exchange, symptoms of selector and title errors, DSCP priority | none directly | account. Cites IEC editions, shows no code or captures |
| [TASE.2 (German Wikipedia)][wde] | wiki | history, block list, says that installations mostly use blocks 1, 2, and 5 | none | account |
| [IEC 60870-6 (English Wikipedia)][wen] | wiki | history, block list, links to old vendor pages | none | account |
| [Integrating ICCP with Ignition][imd], Industrial Monitor Direct, 2026 | blog | gateway setup | none | do not use. Its block numbering and transport class are wrong |

The DVGW document and the COPA-DATA page are industry documents. They are listed because a search for community material found them.

## Not retrieved

| Item | URL | Reason |
|---|---|---|
| aklira/igs-iec-tase2 and aklira/igs-iso9506-mms, Apache-2.0 Rust TASE.2 and MMS stacks by the author of FreeTase2 | <https://github.com/aklira/igs-iec-tase2> | HTTP 404 from the GitHub API. The ferrofire build pins commits 66a7a581 and 075a7984. A search index still lists the repository and its docs.rs pages |
| docs.rs pages of the `igs-iec-tase2` crates | <https://docs.rs/igs-iec-tase2/latest/igs_iec_tase2/> | HTTP 404. Internet Archive was offline |
| DVGW Gas-Information Nr. 18, editions 2019-07 and 2026-07 | <https://www.dvgw.de/leistungen/publikationen/publikationsliste/gas-information-nr-18> | paid |
| "Security and ICCP/TASE.2, an interoperability report", 2003 | <https://cdn.osisoft.com/corp/en/media/presentations/td/T_D_2003_West/20b.pdf> | HTTP 526 |
| gitlab.com project search for ICCP and TASE.2 | <https://gitlab.com/api/v4/projects?search=iccp> | HTTP 429. The Wireshark issue search returned no ICCP or TASE.2 issue |
| Reddit | <https://www.reddit.com> | not searched |
| Forums (control.com, PLCtalk, mailing lists) | | not searched. Stack Exchange sites had no relevant post |
| Copy of a TASE.2 user guide (third-party upload) | <https://www.academia.edu/3785252/1_Introduction_to_User_Guide> | not opened, industry document |
| "ICCP Guide" (third-party upload) | <https://idoc.pub/documents/iccp-guide-pon2edej3mn0> | not opened, industry document |

Skipped by origin: one search hit on en-academic.com, a Wikipedia mirror of the Russian Academic.ru family.

Still not found:

- Cipher suites and renegotiation rules (ST-Q4).
- Accepted TPDU sizes above 2048 (ST-Q6).
- Application context `1.0.9506.1.1` (ST-Q2).
- Field types of protection events and Device Outage.
- A layout for command structures with time stamps.

## Sources

| Title | URL |
|---|---|
| ICSNPP-ICCP, commit f27644b | <https://github.com/idaholab/icsnpp-iccp> |
| opendatacon ICCPPort, commit 2b4ad03 | <https://github.com/neilstephens/opendatacon/tree/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort> |
| fcovatti/iccp, commit 4aa1b5d | <https://github.com/fcovatti/iccp> |
| fcovatti/libiec_iccp_mod, commit 1683f48 | <https://github.com/fcovatti/libiec_iccp_mod> |
| DVGW Gas-Information Nr. 18, February 2012 | <https://www.dvgw.de/medien/dvgw/gas/infrastruktur/gasinfo18.pdf> |
| DVGW publication page | <https://www.dvgw.de/leistungen/publikationen/publikationsliste/gas-information-nr-18> |
| json-scada, commit 4366559 | <https://github.com/riclolsen/json-scada/tree/4366559af6b119084de122505a9adea0169b0f20/src/iccp> |
| ferrofire, commit 4395d9b | <https://github.com/adamsrnmsu/ferrofire/tree/4395d9bcd6cbab4721eac0c2b3da317a73c210d6> |
| COPA-DATA knowledge base | <https://selfservice.copadata.com/portal/en/kb/articles/process-gateway-iccp-cannot-create-data-set-when-the-request-contains-optional-objects-like-transfer-set-name-19-7-2022> |
| SCADA Protocols, three pages | <https://scadaprotocols.com/iccp-protocol-tase2-guide/> , <https://scadaprotocols.com/iccp-bilateral-tables/> , <https://scadaprotocols.com/iccp-protocol-stack/> |
| German Wikipedia, TASE.2 | <https://de.wikipedia.org/wiki/TASE.2> |
| English Wikipedia, IEC 60870-6 | <https://en.wikipedia.org/wiki/IEC_60870-6> |
| Industrial Monitor Direct article | <https://industrialmonitordirect.com/blogs/knowledgebase/integrating-iccp-tase2-with-ignition-scada-gateway> |

[inl]: https://github.com/idaholab/icsnpp-iccp/tree/f27644b5b33828b54ce00e335059715a122c0c57
[inl-types]: https://github.com/idaholab/icsnpp-iccp/blob/f27644b5b33828b54ce00e335059715a122c0c57/analyzer/iccp_types.spicy
[inl-proc]: https://github.com/idaholab/icsnpp-iccp/blob/f27644b5b33828b54ce00e335059715a122c0c57/scripts/iccp_processing.zeek
[inl-trace]: https://github.com/idaholab/icsnpp-iccp/blob/f27644b5b33828b54ce00e335059715a122c0c57/docs/STANDARDS_TRACEABILITY.md
[inl-cov]: https://github.com/idaholab/icsnpp-iccp/blob/f27644b5b33828b54ce00e335059715a122c0c57/docs/COVERAGE.md
[odc-pics]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/PICS.md
[odc-quirks]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L1457
[odc-ts]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L383
[odc-bltid]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L265
[odc-trouble]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L897
[odc-tls]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L1093
[odc-dev]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L690
[odc-mace]: https://github.com/neilstephens/opendatacon/blob/2b4ad03c4ea5fd78fe613befaf5bd2910b419f66/Code/Ports/ICCPPort/README.md?plain=1#L1186
[fco]: https://github.com/fcovatti/iccp/tree/4aa1b5d6f51f5718591493192bc33a2203dff920
[fco-client]: https://github.com/fcovatti/iccp/blob/4aa1b5d6f51f5718591493192bc33a2203dff920/client/client.c#L697
[fco-ack]: https://github.com/fcovatti/libiec_iccp_mod/blob/1683f48eb2c6f578ca6467defbbfd582a37b3c7d/src/mms/iso_mms/client/mms_client_unconfirmed.c#L51
[dvgw]: https://www.dvgw.de/medien/dvgw/gas/infrastruktur/gasinfo18.pdf
[js-client]: https://github.com/riclolsen/json-scada/blob/4366559af6b119084de122505a9adea0169b0f20/src/iccp/iccp-client/README.md
[js-server]: https://github.com/riclolsen/json-scada/blob/4366559af6b119084de122505a9adea0169b0f20/src/iccp/iccp-server/README.md
[ff-doc]: https://github.com/adamsrnmsu/ferrofire/blob/4395d9bcd6cbab4721eac0c2b3da317a73c210d6/docs/field-device-iccp.md
[ff-test]: https://github.com/adamsrnmsu/ferrofire/blob/4395d9bcd6cbab4721eac0c2b3da317a73c210d6/docs/testing.md
[copa]: https://selfservice.copadata.com/portal/en/kb/articles/process-gateway-iccp-cannot-create-data-set-when-the-request-contains-optional-objects-like-transfer-set-name-19-7-2022
[sp-guide]: https://scadaprotocols.com/iccp-protocol-tase2-guide/
[sp-blt]: https://scadaprotocols.com/iccp-bilateral-tables/
[sp-stack]: https://scadaprotocols.com/iccp-protocol-stack/
[wde]: https://de.wikipedia.org/wiki/TASE.2
[wen]: https://en.wikipedia.org/wiki/IEC_60870-6
[imd]: https://industrialmonitordirect.com/blogs/knowledgebase/integrating-iccp-tase2-with-ignition-scada-gateway
