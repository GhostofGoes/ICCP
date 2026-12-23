# MMS service encodings, errors, types, and peer behavior

Status as of 2026-12-23.

This note fills the wire facts that a hand-written BER codec for MMS (ISO 9506) needs beyond [note 02](02-osi-mms-stack-and-security.md). It covers the confirmed and unconfirmed service numbers, the error, cancel, conclude, and reject PDUs, variable access, types, data, the name list and named variable list services, Initiate, and the behavior of public implementations.

Method: read public source code and public ASN.1-derived files at pinned commits. No program was run, and no capture was decoded. No ISO or IEC standard text was obtained. The tables restate facts as tag octets, names, and types.

Source keys:

| Key | Source | What it is |
|---|---|---|
| W | [Wireshark `mms.asn`](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn) | Module that derives from a SISCO copy of 1994, modified |
| WD | [Wireshark dissector code](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/packet-mms-template.c) and [`mms.cnf`](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.cnf) | Hand-written dissector rules |
| LH | [libiec61850 `src/mms`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms) | Hand-written C encoders and parsers |
| LG | [libiec61850 `asn1c` folder](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c) | Code generated from `mms-extended.asn`, a file that is not in the tree |
| M03 | [Wildboar MMS module files](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1) | A separate transcription with features of a later edition than W, for example 93 service bits, published with compiled TypeScript |
| BN | [iec61850bean module](https://github.com/beanit/iec61850bean/blob/c5acb251b70e728d49b665a783c5e6fc90369e5c/asn1/mms.asn) | Partial module for IEC 61850, which cites a 1999 MMS syntax page |
| CB | [cB-Sigma `mms`](https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/mms) | Hand-written Go codec. Its [provenance file](https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/PROVENANCE.md) says that it follows ISO 9506:2003 |
| GM | [otfabric `go-mms`](https://github.com/otfabric/go-mms/blob/aa7174453cd63b061738854883325bd36b0db145) | Hand-written Go codec and server |

Independence. LG differs from W: it has object classes 12 and 13, the floating-point type, and generalized time in `Data`. It also repeats spelling errors of W in error code names, so the two files likely share an ancestor. LG counts as a second source for W below. The GM repository holds AI agent instruction files. All sources restate the same standard, so agreement does not prove the normative text.

Status values: "Confirmed" means that two independent sources agree. "Unverified" means one source. "Conflicting" means that sources disagree.

M03 caveat. M03 declares `Identifier` and `MMSString` as a CHOICE of two string types. A tag on such a field then wraps an inner string. All deployed code that was read sends one primitive tag. The tables give the primitive form and name the conflict.

Notation: hex octets are in `monospace`. `LL` is a length. "ctx n" means context tag n. A service number above 30 uses two identifier octets: `9F nn` (primitive) or `BF nn` (constructed).

## 1. PDU wrappers and the confirmed service CHOICE

Sources: [W PDUs](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L45-L111), [M03 PDUs](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L100-L110), [LH server dispatch](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L141-L453).

| Fact | Status |
|---|---|
| Confirmed request `A0`: universal INTEGER invoke ID (`02`), optional universal SEQUENCE of modifiers (`30`), then the service | Confirmed |
| Modifier CHOICE: ctx 0 attach to event condition (`A0`), ctx 1 attach to semaphore (`A1`), both implicit | Confirmed |
| Confirmed response `A1`: universal INTEGER invoke ID, then the service | Confirmed |
| Unconfirmed `A3`: the unconfirmed service | Confirmed |
| After the service, each of these three PDUs can carry an optional detail field at ctx 79 (`9F 4F` or `BF 4F`) | Confirmed |
| Request and response use the same service number | Confirmed |

Service numbers and the first octet of each service that the project uses. Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L113-L286), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L111-L135), [LH](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L341-L445), [LG](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/ConfirmedServiceRequest.c).

| No. | Service | Request | Response | Status |
|---|---|---|---|---|
| 0 | status | `80` | `A0` | Confirmed |
| 1 | getNameList | `A1` | `A1` | Confirmed |
| 2 | identify | `82 00` | `A2` | Confirmed |
| 4 | read | `A4` | `A4` | Confirmed |
| 5 | write | `A5` | `A5` | Confirmed |
| 6 | getVariableAccessAttributes | `A6` | `A6` | Confirmed |
| 11 | defineNamedVariableList | `AB` | `8B 00` | Confirmed |
| 12 | getNamedVariableListAttributes | `AC` | `AC` | Confirmed |
| 13 | deleteNamedVariableList | `AD` | `AD` | Confirmed |

Cancel is not a service in this CHOICE. It is its own PDU (section 3).

All other numbers, so that a decoder can name a service that it does not decode. Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L113-L286), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L111-L330).

| Numbers | Names in number order | Status |
|---|---|---|
| 3, 7 to 10 | rename (3), defineNamedVariable, defineScatteredAccess, getScatteredAccessAttributes, deleteVariableAccess | Confirmed |
| 14 to 18 | defineNamedType, getNamedTypeAttributes, deleteNamedType, input, output | Confirmed |
| 19 to 25 | takeControl, relinquishControl, defineSemaphore, deleteSemaphore, reportSemaphoreStatus, reportPoolSemaphoreStatus, reportSemaphoreEntryStatus | Confirmed |
| 26 to 31 | initiateDownloadSequence, downloadSegment, terminateDownloadSequence, initiateUploadSequence, uploadSegment, terminateUploadSequence | Confirmed |
| 32 to 37 | requestDomainDownload, requestDomainUpload, loadDomainContent, storeDomainContent, deleteDomain, getDomainAttributes | Confirmed |
| 38 to 46 | createProgramInvocation, deleteProgramInvocation, start, stop, resume, reset, kill, getProgramInvocationAttributes, obtainFile | Confirmed |
| 47 to 52 | defineEventCondition, deleteEventCondition, getEventConditionAttributes, reportEventConditionStatus, alterEventConditionMonitoring, triggerEvent | Confirmed |
| 53 to 56 | defineEventAction, deleteEventAction, getEventActionAttributes, reportEventActionStatus (W names the response "reportActionStatus") | Confirmed |
| 57 to 64 | defineEventEnrollment, deleteEventEnrollment, alterEventEnrollment, reportEventEnrollmentStatus, getEventEnrollmentAttributes, acknowledgeEventNotification, getAlarmSummary, getAlarmEnrollmentSummary | Confirmed |
| 65 to 71 | readJournal, writeJournal, initializeJournal, reportJournalStatus, createJournal, deleteJournal, getCapabilityList | Confirmed |
| 72 to 77 | fileOpen, fileRead, fileClose, fileRename, fileDelete, fileDirectory | Confirmed |
| 78 | additionalService | Unverified |
| 79 | reserved | Unverified |
| 80 to 86 | getDataExchangeAttributes, exchangeData, defineAccessControlList, getAccessControlListAttributes, reportAccessControlledObjects, deleteAccessControlList, changeAccessControl | Unverified |

## 2. Unconfirmed services

Sources: [W CHOICE](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L96-L103), [W EventNotification](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L2019-L2057), [M03 EventNotification](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1877-L1902), [M03 EventTime](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/MMS-Object-Module-1.asn1#L774-L778), [CB event code](https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/mms/event.go#L125-L222).

| Fact | Status |
|---|---|
| informationReport is ctx 0 (`A0`), unsolicitedStatus is ctx 1 (`A1`), eventNotification is ctx 2 (`A2`) | Confirmed |
| The unsolicitedStatus body equals the Status response body (section 9) | Confirmed |

EventNotification body, in field order:

| Field | Octet | Type and presence | Status |
|---|---|---|---|
| eventEnrollmentName | `A0` | ctx 0, explicit ObjectName | Confirmed |
| eventConditionName, as M03 and CB give it | `A1` | ctx 1, explicit ObjectName | Conflicting |
| eventConditionName, as W gives it | `A1` | ctx 1 holds a CHOICE: `A0` ObjectName, or `81 00` undefined | Conflicting |
| severity | `82` | ctx 2, implicit unsigned integer | Confirmed |
| currentState | `83` | ctx 3, implicit integer, optional: 0 disabled, 1 idle, 2 active | Confirmed |
| transitionTime | `A4` | ctx 4, explicit EventTime | Confirmed |
| EventTime CHOICE | `80` or `81` | `80` time of day (4 or 6 octets), `81` time sequence number (unsigned) | Confirmed |
| EventTime third alternative, M03 only | `82 00` | ctx 2, NULL, undefined | Unverified |
| notificationLost | `86` | ctx 6, implicit BOOLEAN, default FALSE | Confirmed |
| alarmAcknowledgmentRule | `87` | ctx 7, implicit integer, optional: 0 none, 1 simple, 2 ack-active, 3 ack-all | Confirmed |
| actionResult | `A8` | ctx 8, implicit SEQUENCE, optional: action ObjectName, then a success or failure CHOICE | Confirmed |
| success alternative | `A0` | M03 and CB: a sequence that holds the confirmed service response. W: the response itself | Conflicting |
| failure alternative | `A1` | M03 and CB: optional modifier position (`80`), then ServiceError (`A1`). W: the ServiceError alone | Conflicting |

libiec61850 has only informationReport in its [unconfirmed CHOICE](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/UnconfirmedService.h).

## 3. Cancel, Conclude, Initiate error, and confirmed error

Sources: [W Cancel and Conclude](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L479-L495), [W Confirmed error](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L88-L93), [M03 Cancel and Conclude](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L915-L924), [M03 Confirmed error](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L672-L676), [GM tags](https://github.com/otfabric/go-mms/blob/aa7174453cd63b061738854883325bd36b0db145/internal/asn1util/tags.go#L19-L21).

| PDU | Encoding | Status |
|---|---|---|
| Cancel request | `85 LL`: implicit unsigned integer, the invoke ID to cancel | Confirmed |
| Cancel response | `86 LL`: implicit unsigned integer, the cancelled invoke ID | Confirmed |
| Cancel error | `A7 LL`: `80` original invoke ID, then `A1` ServiceError (ctx 1, not ctx 2) | Confirmed |
| Conclude request | `8B 00`, implicit NULL | Confirmed |
| Conclude response | `8C 00`, implicit NULL | Confirmed |
| Conclude error | `AD LL`: ServiceError with an implicit tag, so the content starts with `A0` errorClass | Confirmed |
| Initiate error | `AA LL`: ServiceError with an implicit tag, so the content starts with `A0` errorClass | Confirmed |
| Confirmed error | `A2 LL`: `80` invoke ID, `81` modifier position (optional, unsigned), `A2` ServiceError | Confirmed |

libiec61850 deviates in two places, and both are in hand-written code:

| Fact | Status |
|---|---|
| Its client looks for [`8D`, not `AD`, as Conclude error](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L1306-L1317) | Conflicting |
| Its server writes the Initiate error class as [`08`, not `88`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_common.c#L223-L245): the PDU is `AA 05 A0 03 08 01 00` | Conflicting |

## 4. ServiceError

Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L499-L676), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L678-L799), [LG enums](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/ServiceError.h), [LH parser](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L575-L626), [LH encoder](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_common.c#L166-L215).

Fields, in order:

| Field | Encoding | Status |
|---|---|---|
| errorClass | `A0 LL` (ctx 0, explicit), holding one class tag with an implicit integer code, for example `A0 03 87 01 02` | Confirmed |
| additionalCode | `81`, implicit integer, optional | Confirmed |
| additionalDescription | `82`, implicit VisibleString, optional | Confirmed |
| serviceSpecificInformation | `A3 LL` (ctx 3, explicit CHOICE), optional | Confirmed |

Error classes and codes:

| Tag | Class | Codes | Status |
|---|---|---|---|
| `80` | vmd-state | 0 other, 1 vmd-state-conflict, 2 vmd-operational-problem, 3 domain-transfer-problem, 4 state-machine-id-invalid | Confirmed |
| `81` | application-reference | 0 other, 1 application-unreachable, 2 connection-lost, 3 application-reference-invalid, 4 context-unsupported | Confirmed |
| `82` | definition | 0 other, 1 object-undefined, 2 invalid-address, 3 type-unsupported, 4 type-inconsistent, 5 object-exists, 6 object-attribute-inconsistent | Confirmed |
| `83` | resource | 0 other, 1 memory-unavailable, 2 processor-resource-unavailable, 3 mass-storage-unavailable, 4 capability-unavailable, 5 capability-unknown | Confirmed |
| `84` | service | 0 other, 1 primitives-out-of-sequence, 2 object-state-conflict, 4 continuation-invalid, 5 object-constraint-conflict | Confirmed |
| `84` | service, code 3 | W, LG, and BN: pdu-size. M03: reserved | Conflicting |
| `85` | service-preempt | 0 other, 1 timeout, 2 deadlock, 3 cancel | Confirmed |
| `86` | time-resolution | 0 other, 1 unsupportable-time-resolution | Confirmed |
| `87` | access | 0 other, 1 object-access-unsupported, 2 object-non-existent, 3 object-access-denied, 4 object-invalidated | Confirmed |
| `88` | initiate | 0 other, 3 max-services-outstanding-calling-insufficient, 4 max-services-outstanding-called-insufficient, 5 service-CBB-insufficient, 6 parameter-CBB-insufficient, 7 nesting-level-insufficient | Confirmed |
| `88` | initiate, codes 1 and 2 | W and LG: 1 version-incompatible, 2 max-segment-insufficient. M03: both reserved | Conflicting |
| `89` | conclude | 0 other, 1 further-communication-required | Confirmed |
| `8A` | cancel | 0 other, 1 invoke-id-unknown, 2 cancel-not-possible | Confirmed |
| `8B` | file | 0 other, 1 filename-ambiguous, 2 file-busy, 3 filename-syntax-error, 4 content-type-invalid, 5 position-invalid, 6 file-access-denied, 7 file-non-existent, 8 duplicate-filename, 9 insufficient-space-in-filestore | Confirmed |
| `8C` | others | implicit integer, no named codes | Confirmed |

Service-specific information, inside `A3`:

| Tag number | Name | Content | Status |
|---|---|---|---|
| 0 | obtainFile | integer file error | Confirmed |
| 1 to 4 | start, stop, resume, reset | integer program invocation state | Confirmed |
| 5 to 7 | deleteVariableAccess, deleteNamedVariableList, deleteNamedType | unsigned count of deleted objects | Confirmed |
| 8 | defineEventEnrollment | ObjectName | Confirmed |
| 9 | fileRename | integer file error | Confirmed |
| 10 | additionalService | nested CHOICE | Confirmed |
| 11 | changeAccessControl | unsigned integer | Confirmed |

For DeleteNamedVariableList, libiec61850 [sends `A3 LL 86 LL n`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_named_variable_list_service.c#L104-L114) with the number deleted.

## 5. Reject

The PDU is `A4 LL`: an optional `80` original invoke ID (implicit unsigned), then one reason. The reason is a CHOICE with an implicit integer. Its tag selects the category. Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L680-L772), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L926-L1004), [LG](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/RejectPDU.h), [BN](https://github.com/beanit/iec61850bean/blob/c5acb251b70e728d49b665a783c5e6fc90369e5c/asn1/mms.asn#L282-L374).

| Tag | Category | Codes | Status |
|---|---|---|---|
| `80` | original invoke ID (not a reason) | optional | Confirmed |
| `81` | confirmed-requestPDU | 0 other, 1 unrecognized-service, 2 unrecognized-modifier, 3 invalid-invokeID, 4 invalid-argument, 5 invalid-modifier, 6 max-serv-outstanding-exceeded, 8 max-recursion-exceeded, 9 value-out-of-range | Confirmed |
| `82` | confirmed-responsePDU | 0 other, 1 unrecognized-service, 2 invalid-invokeID, 3 invalid-result, 5 max-recursion-exceeded, 6 value-out-of-range | Confirmed |
| `83` | confirmed-errorPDU | 0 other, 1 unrecognized-service, 2 invalid-invokeID, 3 invalid-serviceError, 4 value-out-of-range | Confirmed |
| `84` | unconfirmedPDU | 0 other, 1 unrecognized-service, 2 invalid-argument, 3 max-recursion-exceeded, 4 value-out-of-range | Confirmed |
| `85` | pdu-error | 0 unknown-pdu-type, 1 invalid-pdu, 2 illegal-acse-mapping | Confirmed |
| `86` | cancel-requestPDU | 0 other, 1 invalid-invokeID | Confirmed |
| `87` | cancel-responsePDU | 0 other, 1 invalid-invokeID | Confirmed |
| `88` | cancel-errorPDU | 0 other, 1 invalid-invokeID, 2 invalid-serviceError, 3 value-out-of-range | Confirmed |
| `89` | conclude-requestPDU | 0 other, 1 invalid-argument | Confirmed |
| `8A` | conclude-responsePDU | 0 other, 1 invalid-result | Confirmed |
| `8B` | conclude-errorPDU | 0 other, 1 invalid-serviceError, 2 value-out-of-range | Confirmed |
| `86` to `88` | content type | W and BN: integer. LG: NULL. M03 lists both | Conflicting |

## 6. Variable access

Sources: [W specification types](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L1511-L1548), [W alternate access](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L1198-L1235), [M03 specification types](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1610-L1633), [M03 alternate access](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1532-L1566), [M03 Address](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/MMS-Object-Module-1.asn1#L554-L558), [M03 scattered access](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1A.asn1#L97-L101), [LG VariableSpecification](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/VariableSpecification.c), [LG AlternateAccessSelection](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/AlternateAccessSelection.c).

VariableAccessSpecification and VariableSpecification:

| Item | Encoding | Status |
|---|---|---|
| listOfVariable | `A0 LL` (ctx 0, implicit), a sequence of entries `30 LL` | Confirmed |
| List entry | VariableSpecification, then optional alternateAccess `A5 LL` (ctx 5, implicit) | Confirmed |
| variableListName | `A1 LL` (ctx 1, explicit ObjectName) | Confirmed |
| name | `A0 LL` (ctx 0, explicit ObjectName) | Confirmed |
| address | `A1 LL` (ctx 1, explicit Address) | Confirmed |
| variableDescription | `A2 LL` (ctx 2, implicit): an Address, then a TypeSpecification, both untagged CHOICE values | Confirmed |
| scatteredAccessDescription | `A3 LL` (ctx 3, implicit), a sequence of entries | Confirmed |
| Scattered entry | `30 LL`: `80` componentName (optional), `A1` VariableSpecification, `A2` alternateAccess (optional) | Confirmed |
| invalidated | `84 00` (ctx 4, implicit NULL) | Confirmed |

Address CHOICE:

| Alternative | Encoding | Status |
|---|---|---|
| numericAddress | `80`, implicit unsigned integer | Confirmed |
| symbolicAddress | `81`, implicit VisibleString (M03 declares an MMSString CHOICE) | Conflicting |
| unconstrainedAddress | `82`, implicit OCTET STRING | Confirmed |

AlternateAccess is a SEQUENCE OF. Each element is an untagged selection or a named selection.

| Item | Encoding | Status |
|---|---|---|
| Named selection | `A5 LL` (ctx 5, implicit): `80` component name, then one selection | Confirmed |
| Select with nested access | `A0 LL` (ctx 0, implicit): one access selection, then a nested AlternateAccess (`30 LL`) | Confirmed |
| Access selection inside `A0` | `80` component, `81` index, `A2` index range, `83 00` all elements | Confirmed |
| Access selection without nesting | `81` component, `82` index, `A3` index range, `84 00` all elements | Confirmed |
| Index range content | `80` low index, `81` number of elements, both implicit unsigned | Confirmed |
| Component name form | W and LG: one primitive tag. BN: the component tag wraps a string (`A0` or `A1`) | Conflicting |

## 7. TypeSpecification

TypeSpecification is a CHOICE: a type name, or a type description whose tags sit at the same level. Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L1166-L1196), [M03 CHOICE](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1528-L1530), [M03 TypeDescription](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/MMS-Object-Module-1.asn1#L605-L642), [BN](https://github.com/beanit/iec61850bean/blob/c5acb251b70e728d49b665a783c5e6fc90369e5c/asn1/mms.asn#L641-L679), [LG](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/TypeSpecification.c), [LH builder](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_var_access_service.c#L33-L144).

| Alternative | Encoding and fields | Status |
|---|---|---|
| typeName | `A0 LL` (ctx 0, explicit ObjectName) | Confirmed |
| array | `A1 LL`: `80` packed (BOOLEAN, default FALSE), `81` number of elements (unsigned), `A2` element TypeSpecification (explicit) | Confirmed |
| structure | `A2 LL`: `80` packed (default FALSE), `A1` components, each `30 LL` | Confirmed |
| Structure component | `80` component name (optional), `A1` component TypeSpecification (explicit) | Confirmed |
| boolean | `83 00`, NULL | Confirmed |
| bit-string | `84 LL`, integer size | Confirmed |
| integer | `85 LL`, unsigned size | Confirmed |
| unsigned | `86 LL`, unsigned size | Confirmed |
| floating-point | `A7 LL`: universal INTEGER format width, then universal INTEGER exponent width, for example `A7 06 02 01 20 02 01 08` | Confirmed |
| Floating-point widths | Format width counts all bits (sign, exponent, fraction). Exponent width counts exponent bits | Confirmed |
| floating-point in W | W has no floating-point alternative, so it names no tag `87` here | Conflicting |
| `88` | Reserved in M03 and BN, absent in W and LG | Confirmed |
| octet-string | `89 LL`, integer size | Confirmed |
| visible-string | `8A LL`, integer size | Confirmed |
| generalized-time | `8B 00`, NULL | Confirmed |
| binary-time | `8C LL`, BOOLEAN | Confirmed |
| binary-time meaning | [TRUE is the 6-octet form, FALSE the 4-octet form](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_var_access_service.c#L126-L134) | Unverified |
| bcd | `8D LL`, unsigned size | Confirmed |
| objId | `8F 00`, NULL | Confirmed |
| mMSString | `90 LL`, integer size (LG and BN). M03 declares it without the implicit keyword, which wraps an INTEGER in `B0` | Conflicting |
| utc-time | `91 00`, NULL, an IEC 61850 addition (LG and BN) | Confirmed |
| Size units | [Bits for bit-string, integer, unsigned. Octets for octet-string. Maximum length for visible-string](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/inc/mms_types.h#L62-L76) | Unverified |
| Negative size | [A negative size means "variable, up to that magnitude"](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/iec61850/server/mms_mapping/mms_mapping.c#L288) | Unverified |

The floating-point doubt of note 02 is settled: `A7` with two INTEGER fields has three agreeing sources (LG, M03, BN). Only W omits it.

## 8. Data

Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L1484-L1508), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1572-L1593), [BN](https://github.com/beanit/iec61850bean/blob/c5acb251b70e728d49b665a783c5e6fc90369e5c/asn1/mms.asn#L447-L478), [LG](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/Data.c), [LH decoder](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_access_result.c#L161-L352).

| Alternative | Tag | Content | Status |
|---|---|---|---|
| array | `A1` | sequence of Data | Confirmed |
| structure | `A2` | sequence of Data | Confirmed |
| boolean | `83` | 1 octet. libiec61850 [sends TRUE as `01`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/asn1/ber_encoder.c#L67-L79) | Confirmed |
| bit-string | `84` | unused-bit count, then bits | Confirmed |
| integer | `85` | BER INTEGER | Confirmed |
| unsigned | `86` | BER INTEGER, not negative | Confirmed |
| floating-point | `87` | 1 octet exponent width, then the IEEE 754 value, big-endian | Confirmed |
| real | `88` | W: BER REAL. M03 and BN: reserved. LG: absent | Conflicting |
| octet-string | `89` | octets | Confirmed |
| visible-string | `8A` | characters | Confirmed |
| generalized-time | `8B` | GeneralizedTime (M03, LG). W and BN do not list it | Confirmed |
| binary-time | `8C` | 4 or 6 octets | Confirmed |
| bcd | `8D` | BER INTEGER with the decimal value, not packed digits | Confirmed |
| booleanArray | `8E` | BIT STRING | Confirmed |
| objId | `8F` | OBJECT IDENTIFIER | Confirmed |
| mMSString | `90` | W, LG, BN: primitive, UTF-8 or visible characters. M03: a wrapped CHOICE (`B0`) | Conflicting |
| utc-time | `91` | 8 octets, an IEC 61850 addition (W, LG, BN) | Confirmed |

Settled doubts:

| Fact | Status |
|---|---|
| Single precision is exponent width `08` and 4 value octets: `87 05 08 ..` ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/common/mms_value.c#L601-L615), [iec61850bean](https://github.com/beanit/iec61850bean/blob/c5acb251b70e728d49b665a783c5e6fc90369e5c/src/main/java/com/beanit/iec61850bean/BdaFloat32.java#L64)) | Confirmed |
| Double precision is exponent width `0B` and 8 value octets: `87 09 0B ..` ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/common/mms_value.c#L653-L665), [iec61850bean](https://github.com/beanit/iec61850bean/blob/c5acb251b70e728d49b665a783c5e6fc90369e5c/src/main/java/com/beanit/iec61850bean/BdaFloat64.java#L75)) | Confirmed |
| binary time: 4 octets of milliseconds since midnight, then optionally 2 octets of days since 1984-01-01 ([Wireshark](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.cnf#L338-L385), [libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/common/mms_value.c#L1908-L1946)) | Confirmed |
| UTC time: 4 octets of seconds since 1970, 3 octets of fraction, 1 quality octet ([Wireshark](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.cnf#L387-L420), [libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/common/mms_value.c#L876-L945)) | Confirmed |
| booleanArray bit i is element i, and it means the same as an array of BOOLEAN ([cB-Sigma](https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/mms/data.go#L270-L280)) | Unverified |
| libiec61850 server [rejects `88`, `8B`, `8D`, `8E`, `8F`, and also `90`, inside a structure or array](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_access_result.c#L118-L148). As a single value it rejects the same tags except `90` | Unverified |

## 9. Name list, attributes, Identify, Status, and named variable lists

### GetNameList

Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L802-L840), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1143-L1153), [M03 ObjectClass](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L845-L869), [LG classes](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/ObjectClass.h), [LH server](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_namelist_service.c#L540-L615).

| Field | Encoding | Status |
|---|---|---|
| objectClass | `A0 LL` (ctx 0, explicit) holding `80 01 n` (basic object class, implicit integer) | Confirmed |
| Alternative class set | `A0 LL` holding `81 01 n`: 0 eventConditionList, 1 unitControl | Unverified |
| objectScope | `A1 LL` (ctx 1, explicit) holding `80 00` VMD, `81 LL` domain name, or `82 00` association | Confirmed |
| continueAfter | `82 LL`, implicit identifier, optional | Confirmed |
| Response listOfIdentifier | `A0 LL` (ctx 0, implicit), a sequence of `1A LL` strings | Confirmed |
| Response moreFollows | `81 01 xx`, implicit BOOLEAN, default TRUE | Confirmed |

| Class codes | Names in code order | Status |
|---|---|---|
| 0 to 5 | namedVariable, scatteredAccess, namedVariableList, namedType, semaphore, eventCondition | Confirmed |
| 6 to 11 | eventAction, eventEnrollment, journal, domain, programInvocation, operatorStation | Confirmed |
| 12, 13 | dataExchange, accessControlList (LG and M03; W stops at 11) | Confirmed |

### GetVariableAccessAttributes

Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L1288-L1300), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1655-L1667), [LG response](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/GetVariableAccessAttributesResponse.c), [LH](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_var_access_service.c#L297-L371).

| Field | Encoding | Status |
|---|---|---|
| Request | `A6 LL` holding one of: `A0` ObjectName (explicit), `A1` Address (explicit) | Confirmed |
| Response mmsDeletable | `80 01 xx`, implicit BOOLEAN | Confirmed |
| Response address | `A1 LL`, explicit Address, optional | Confirmed |
| Response typeSpecification | `A2 LL`, explicit type | Confirmed |
| Response accessControlList, meaning | ctx 3 identifier and ctx 4 VisibleString, both implicit and optional | Unverified |

### Identify and Status

Sources: [W Identify](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L845-L852), [W Status](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L778-L799), [M03 Identify](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1157-L1162), [M03 Status](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1095-L1109), [LH Identify](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_identify_service.c#L27-L66), [LH Status](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_status_service.c#L29-L85).

| Field | Encoding | Status |
|---|---|---|
| Identify request | `82 00`, NULL | Confirmed |
| vendorName, modelName, revision | `80`, `81`, `82`, implicit strings, all mandatory (M03 declares MMSString) | Conflicting |
| listOfAbstractSyntaxes | `A3 LL`, implicit sequence of OBJECT IDENTIFIER, optional | Confirmed |
| Status request | `80 01 xx`, implicit BOOLEAN "extended derivation" | Confirmed |
| vmdLogicalStatus | `80`: 0 state-changes-allowed, 1 no-state-changes-allowed, 2 limited-services-allowed, 3 support-services-allowed | Confirmed |
| vmdPhysicalStatus | `81`: 0 operational, 1 partially-operational, 2 inoperable, 3 needs-commissioning | Confirmed |
| localDetail | `82`, implicit BIT STRING up to 128 bits, optional | Confirmed |

### Named variable lists

Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L1358-L1411), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L1691-L1723), [BN](https://github.com/beanit/iec61850bean/blob/c5acb251b70e728d49b665a783c5e6fc90369e5c/asn1/mms.asn#L555-L590), [LG delete request](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/DeleteNamedVariableListRequest.c), [LH](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_named_variable_list_service.c#L68-L295).

| Field | Encoding | Status |
|---|---|---|
| Define request | `AB LL`: an untagged ObjectName (`80`, `A1`, or `82`), then `A0` sequence of `30 LL` entries (section 6) | Confirmed |
| Define response | `8B 00`, NULL | Confirmed |
| GetAttributes request | `AC LL` holding one ObjectName | Confirmed |
| GetAttributes response | `AC LL`: `80` mmsDeletable (BOOLEAN), `A1` sequence of entries | Confirmed |
| GetAttributes accessControlList | ctx 2 identifier, implicit, optional | Unverified |
| Delete scopeOfDelete | `80 01 n`, implicit integer, default 0: 0 specific, 1 aa-specific, 2 domain, 3 vmd | Confirmed |
| Delete listOfVariableListName | `A1 LL`, implicit sequence of ObjectName, optional | Confirmed |
| Delete domainName | `82 LL`, implicit identifier, optional (BN wraps it: `A2`) | Conflicting |
| Delete response | `AD LL`: `80` numberMatched, `81` numberDeleted, both implicit unsigned | Confirmed |
| Delete error information | unsigned number deleted, ctx 6 in the service-specific information | Confirmed |

## 10. Initiate

Sources: [W](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.asn#L339-L475), [M03](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/ISO-9506-MMS-1.asn1#L883-L913), [M03 bit strings](https://github.com/Wildboar-Software/asn1-typescript-libraries/blob/5e53505d856f7f039cd5b30df2cf687901376ce7/packages/mms/doc/MMS-Object-Module-1.asn1#L208-L343), [LH server](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_association_service.c#L33-L432), [LH client](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_initiate.c#L38-L115).

| Field (request `A8`, response `A9`) | Encoding | Status |
|---|---|---|
| localDetail (calling or called) | `80`, implicit integer, optional | Confirmed |
| Maximum outstanding calling | `81`, implicit integer | Confirmed |
| Maximum outstanding called | `82`, implicit integer | Confirmed |
| Data structure nesting level | `83`, implicit integer, optional | Confirmed |
| Init detail | `A4 LL`, implicit sequence | Confirmed |
| Version number | `80` inside `A4` | Confirmed |
| Parameter CBB | `81` inside `A4`, BIT STRING | Confirmed |
| Services supported | `82` inside `A4`, BIT STRING | Confirmed |
| Later fields in `A4` | ctx 3 additional services, ctx 4 additional CBB, ctx 5 privilege class identity | Unverified |

Parameter CBB bits:

| Bits | Names | Status |
|---|---|---|
| 0 to 4 | str1, str2, vnam, valt, vadr | Confirmed |
| 5 to 7 | vsca, tpy, vlis | Confirmed |
| 8 | W: real. M03: reserved | Conflicting |
| 9 | not named (reserved) | Confirmed |
| 10 | cei | Confirmed |
| 11 to 17 | aco, sem, csr, csnc, csplc, cspi, char (M03 size: 18 bits, W size: 11 bits) | Unverified |

Services supported bits:

| Bits | Names | Status |
|---|---|---|
| 0 to 77 | Bit n names the confirmed service number n of section 1 | Confirmed |
| 78 to 82 | unsolicitedStatus, informationReport, eventNotification, attachToEventCondition, attachToSemaphore | Confirmed |
| 83, 84 | conclude, cancel | Confirmed |
| 85 to 92 | getDataExchangeAttributes, exchangeData, defineAccessControlList, getAccessControlListAttributes, reportAccessControlledObjects, deleteAccessControlList, alterAccessControl, reconfigureProgramInvocation | Unverified |

W defines 85 bits. libiec61850 also [sends 85 bits](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_association_service.c#L198).

## 11. Behavior of public implementations

All rows come from reading code. None of them was run. A real product can differ.

### libiec61850 server

| Situation | Behavior | Status |
|---|---|---|
| Unsupported confirmed service, any tag size | [Reject, confirmed-request, unrecognized-service](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L324-L327) (`81 01 01`) with the invoke ID. It does not send a confirmed error | Unverified |
| Request with a modifier list | The `30` tag is not handled, so the [same reject](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L441-L444) | Unverified |
| Invoke ID already in use | [No check](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L334-L339). It answers each request as it arrives | Unverified |
| Outstanding limit | No enforcement. Requests are handled one at a time | Unverified |
| Unknown PDU type, including Cancel `85` and unconfirmed `A3` | [Reject pdu-error unknown-pdu-type](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L825-L827), no invoke ID: `A4 03 85 01 00` | Unverified |
| Cancel support | It [advertises cancel](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_association_service.c#L116) but rejects a Cancel request as above | Unverified |
| Outer length that does not parse, or under 2 octets | [No reply](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L832-L836) | Unverified |
| Service body that does not decode | Usually reject pdu-error invalid-pdu (`85 01 01`), for example [in Read](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_read_service.c#L945-L965) | Unverified |
| Bad argument in a decoded request | Reject confirmed-request invalid-argument (`81 01 04`), for example [in Write](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_write_service.c#L645) | Unverified |
| Unknown scope tag in GetNameList | [Reject confirmed-request other](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_namelist_service.c#L603-L606) (`81 01 00`) | Unverified |
| GetVariableAccessAttributes by address or association name | [No reply](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_var_access_service.c#L347-L355) | Unverified |
| DeleteNamedVariableList without scopeOfDelete | [No reply](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_named_variable_list_service.c#L153-L160). Any scope value acts as "specific" | Unverified |
| Unknown object | [Confirmed error, access, object-non-existent](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_common.c#L64-L77) (`87 01 02`) | Unverified |
| Read response above the PDU size | [Confirmed error, resource, other](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_read_service.c#L493-L502) (`83 01 00`) | Unverified |
| Reject PDU received | [Ignored](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L817-L820) | Unverified |
| Conclude request | [Replies `8C 00` at once](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_server_connection.c#L813-L815). It never sends Conclude error, and MMS state does not change | Unverified |
| Session FINISH | [Replies with RLRE in DISCONNECT](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_server/iso_connection.c#L405-L449). A [recorded test in note 15](15-more-implementations-and-community-sources.md) reports no answer to the release request | Conflicting |
| Session ABORT | [Stops the connection without a reply](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_server/iso_connection.c#L473-L477) | Unverified |

### libiec61850 client

| Situation | Behavior | Status |
|---|---|---|
| Invoke IDs it sends | [Counts up and skips 0](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L270-L285). It does not test for a collision with a call in progress | Unverified |
| Response or error for an unknown invoke ID | [Ignored](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L1468-L1474) | Unverified |
| Reject received | [Fails the matching call](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L1374-L1421). A reject without invoke ID is ignored | Unverified |
| Unknown or malformed PDU | [Sends nothing](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L1606-L1624), and the [data path ignores the result](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_client/iso_client_connection.c#L744) | Unverified |
| Conclude request from the peer | [No reply](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L1284-L1291) | Unverified |
| Conclude response | [Calls the handler, then releases ACSE](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L1292-L1305) | Unverified |
| Non-data session message after association | [Closes the connection](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_client/iso_client_connection.c#L722-L732) | Unverified |
| Initiate error | [Closes the association](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L1268-L1278) | Unverified |

### go-mms server, for comparison

| Situation | Behavior | Status |
|---|---|---|
| Unsupported service | [Reject confirmed-request unrecognized-service](https://github.com/otfabric/go-mms/blob/aa7174453cd63b061738854883325bd36b0db145/server.go#L65) | Unverified |
| Cancel request | [Cancel error, class cancel, invoke-id-unknown](https://github.com/otfabric/go-mms/blob/aa7174453cd63b061738854883325bd36b0db145/internal/serverconn/conn.go#L795-L814), because it never has a request in progress | Unverified |
| Request envelope that does not decode | [Reject invalid-argument with the invoke ID, or pdu-error invalid-pdu without it](https://github.com/otfabric/go-mms/blob/aa7174453cd63b061738854883325bd36b0db145/internal/serverconn/conn.go#L431-L448) | Unverified |

### Wireshark dissector

| Situation | Behavior | Status |
|---|---|---|
| Unknown top-level PDU tag | The CHOICE [consumes nothing](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/packet-ber.c#L3050-L3070), so the dissector adds [`mms.zero_pdu`](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/packet-mms-template.c#L461-L468), an error | Unverified |
| Unexpected field in a SEQUENCE | BER expert items [`ber.error.sequence.field_wrong` or `ber.error.unknown_field.sequence`](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/packet-ber.c#L4548-L4572) | Unverified |
| binary time that is not 4 or 6 octets | [`mms.malformed.timeofday_encoding`](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.cnf#L380-L385) | Unverified |
| UTC time that is not 8 octets | [`mms.malformed.utctime`](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.cnf#L403-L420) | Unverified |
| Invoke ID reuse | [No flag](https://github.com/wireshark/wireshark/blob/81c2516a97984e68650c2a91e7ceea49446b0335/epan/dissectors/asn1/mms/mms.cnf#L488-L560). It matches replies by invoke ID per conversation, without the direction | Unverified |
| Conclude, Cancel, Reject | No special state or check in the hand-written rules | Unverified |

The direction-free match matters for ICCP dual use, where each side numbers its own requests.

## Sources

| Title | Publisher | Commit and date | URL | Type |
|---|---|---|---|---|
| Wireshark, MMS dissector and BER library | Wireshark Foundation | 81c2516, 2026-12-23 | <https://github.com/wireshark/wireshark> | primary for its own behavior |
| libiec61850 | MZ Automation | 852d5ec, 2026-12-14 | <https://github.com/mz-automation/libiec61850> | primary for its own behavior |
| asn1-typescript-libraries, package `mms` | Wildboar Software | 5e53505, 2026-12-22 | <https://github.com/Wildboar-Software/asn1-typescript-libraries> | secondary for the standard |
| iec61850bean | beanit | c5acb25, 2023-06-23 | <https://github.com/beanit/iec61850bean> | secondary for the standard |
| iec61850 | Codebucket Solutions | f121ba3, 2026-10-11 | <https://github.com/cB-Sigma/iec61850> | secondary for the standard |
| go-mms | OT Fabric | aa71744, 2026-12-22 | <https://github.com/otfabric/go-mms> | secondary for the standard |

## Open questions

- Which EventNotification layout do TASE.2 peers send: the M03 layout or the W layout? No capture was found.
- Does any peer wrap an identifier or an MMS string, as the M03 declarations imply?
- Is service class code 3 (pdu-size) reserved in the current edition, and what do peers send for an oversize PDU?
- What does a real product, not a library, answer to a service that it does not support?
- Which reply does a real peer expect to a Cancel request?
- What does a negative size in TypeSpecification mean in the standard?
- Which range is valid for an invoke ID? M03 stops at 2147483647. BN and libiec61850 use 32 unsigned bits.
- Which rule governs an invoke ID that is in use? No source states it, and neither libiec61850 nor Wireshark checks it.
- Do the libiec61850 behaviors of section 11 occur in a run? A test against a live libiec61850 peer can settle them.

## Sources not used

| Source | Why |
|---|---|
| ISO 9506-1 and 9506-2 full text | paid, not obtained |
| [`dscsystems` stacks](https://github.com/dscsystems/go-iec61850) and [`OpenEnergyStack/iso9506-mms`](https://github.com/OpenEnergyStack/iso9506-mms) | origin of the authors not established |
| The 1999 MMS syntax page that BN cites | not opened |
| NIST reports, vendor overviews, course material | not searched for this note: the code sources already covered each item |
