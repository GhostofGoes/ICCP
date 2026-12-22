# Blog posts and articles on ICCP / TASE.2 and its MMS layers

Status as of 2026-12-22.

This note adds to [the application layer note](01-tase2-application-layer.md), [the stack note](02-osi-mms-stack-and-security.md), and [the community note](12-literature-community.md). It paraphrases all sources.

"AL-Q1" means open question 1 of the application layer note. "ST-Q1" means open question 1 of the stack note.

Each fact has one of these kinds of support:

- Capture: the post shows a screenshot of a protocol decode.
- Product: a vendor describes or shows its own product.
- Experience: the author states what they saw.
- None: the post asserts the fact and shows nothing.

## Summary

Blogs give little wire detail. The best evidence is in screenshots on two vendor-related sites.

1. A [vendor forum thread][el-1914] from 2018 shows decodes of a critical report acknowledgement and of two report forms. One product failed on the other form.
2. A [Helios article][helios] shows a complete CONNECT sent to an Axon ICCP server, with its octets and configuration screens.
3. An [Elipse knowledge base article][el-kb] documents the data set parameters and the bilateral table file of one product.
4. [COPA-DATA support articles][cd-seg] record product defects, among them a failure on very small COTP segments.
5. [MZ Automation release posts][mz-240] state that the transfer set structure depends on the version of the server.
6. The site [SCADA Protocols][sp-ts] has seven more detailed pages than the notes use. They show no captures, and some statements conflict with the notes.

No post answers AL-Q1 to AL-Q5, AL-Q7 to AL-Q13, AL-Q16, ST-Q1, ST-Q2, or ST-Q5 to ST-Q8.

## Answers to open questions

### AL-Q6. Acknowledgement of critical reports

Support: capture. Source: [Elipse forum thread 1914][el-1914], fourth screenshot. The client is Elipse ICCP driver 2.0.9, and the server is the same product.

The client sends an unconfirmed InformationReport with a list of two domain variables. These octets are the MMS PDU, typed from the screenshot. The domain `TEST` is a test name.

```text
a3 5b a0 59
  a0 46
    30 1f a0 1d a1 1b 1a 04 54 45 53 54
          1a 13 54 72 61 6e 73 66 65 72 5f 52 65 70 6f 72 74 5f 41 43 4b
    30 23 a0 21 a1 1f 1a 04 54 45 53 54
          1a 17 54 72 61 6e 73 66 65 72 5f 53 65 74 5f 54 69 6d 65 5f 53 74 61 6d 70
  a0 0f
    a2 07 86 01 00 8a 00 8a 00
    85 04 5a 5c 80 2b
```

- The first variable is `Transfer_Report_ACK`. Its value is a structure of unsigned 0 and two empty visible strings.
- The second variable is `Transfer_Set_Time_Stamp`. Its value is a 4-octet integer of seconds since 1970.
- The variable order and types agree with the two-variable form in the application layer note, section 3.7.
- The object name is empty. The acknowledged report has one value and no `Transfer_Set_Name`. Inference: the client has no name to copy, so it sends an empty one.

A server must therefore accept an empty transfer set name in an acknowledgement. This is an inference from one product pair. The server duty for a missing acknowledgement stays open.

### AL-Q14. Mismatch of bilateral table ID or version

Partial.

- The [Elipse article][el-kb] says that its client checks the expected table name and version only against an Elipse server. Support: product.
- The [SCADA Protocols decode guide][sp-ws] says that a client which disconnects just after it reads `Bilateral_Table_ID` shows a version mismatch. Support: none.

### AL-Q15. StartTime, OperatorRequest, and EventCodeRequested

Partial. Source: [SCADA Protocols on transfer sets][sp-ts]. Support: none. The page names part 503 but cites no clause.

- StartTime 0 means now. A future value delays the start of condition monitoring. A past value starts it at once.
- When an operator at the server center asks for a report, OperatorRequest fires.
- OtherExternalEvent is identified by the EventCodeRequested value.
- Only with RBE true does IntegrityTimeOut apply. The [Elipse article][el-kb] says the same for its product. Support for that: product.

### ST-Q3. Secure ICCP and application authentication

Partial.

- libtase2 2.4.0 adds A-profile security, which the vendor calls STASE, for older systems ([release post][mz-240]). Support: product.
- Axon Builder 3 has one certificate set for TLS and a second set, labelled ALS, for the application layer ([Helios screenshot][helios]). Each set holds a CA certificate, a peer certificate, a public certificate, a private key, a password, and a revocation list. Support: product.

### ST-Q4. Cipher suites

Partial, and second-hand. [SCADA Protocols on security][sp-sec] says that 62351-4:2007 sets these rules. Support: none.

- TLS 1.0.
- A mandatory suite of DH-DSS with AES-256 and SHA-1.
- 3DES and RC4 in the recommended list.
- A minimum RSA key of 1024 bits.
- A revocation list poll every 12 hours by default.

The first suite agrees with the review paper in the stack note. No post gives renegotiation intervals for ICCP.

## Wire and product facts

### A report that names its data set in two ways

Source: [Elipse forum thread 1914][el-1914], third screenshot. Support: capture and experience.

Both reports carry one bit string of 8 bits for a data set `DSSTATES` in domain `TEST`.

| Sender | VariableAccessSpecification |
|---|---|
| Triangle MicroWorks SCADA Data Gateway | `variableListName`, the data set |
| Elipse server 2.0.9 | `listOfVariable` with one entry, which names the data set |

- With the first form, the Elipse 2.0.9 client logged "Failed accessing unconfirmed List of Variables". It sent no acknowledgement.
- The user reports that driver 2.0.10 solved the problem.
- Inference: driver 2.0.9 accepted only the second form.
- The notes require a decoder to accept a data set name or a list of variables. The second form adds a case: a list entry whose name is a data set.

### MMS Identify as a liveness check

The same [thread][el-1914], first screenshot, shows the Elipse client sending Identify requests 5 s apart while no report arrives. After reports start at 5 s intervals, the capture shows no further Identify. The [Elipse article][el-kb] shows a message timeout of 5000 ms. Inference: the client uses Identify to test an idle association.

The Identify request is `a0 05 02 01 08 82 00`. The gateway answers with vendor `TriangleMicroworks, Inc`, model `MMSd`, and revision `10.0`. Elipse answers with `Elipse Software`, `ICCP Client/Server`, and `2.0.9`. Support: capture.

### A complete CONNECT sent to an Axon server

Source: [Helios article][helios], second screenshot. Support: capture. The article shows the configuration of the receiving Axon server. It does not name the sending product. The octets start at TPKT and are typed from the hex pane. All nested lengths are consistent.

```text
03 00 00 bf 02 f0 80 0d b6
05 06 13 01 00 16 01 02 14 02 00 02 33 02 00 01 34 02 00 01
c1 a0
31 81 9d a0 03 80 01 01 a2 81 95
81 04 00 00 00 01 82 04 00 00 00 01
a4 23 30 0f 02 01 01 06 04 52 01 00 01 30 04 06 02 51 01
      30 10 02 01 03 06 05 28 ca 22 02 01 30 04 06 02 51 01
88 02 06 00
61 5e 30 5c 02 01 01 a0 57
60 55 80 02 07 80 a1 07 06 05 28 ca 22 02 03
      a2 05 06 03 29 42 01 a3 03 02 01 01
      a6 05 06 03 29 01 04 a7 03 02 01 01
      be 2e 28 2c 02 01 03 a0 27
a8 25 80 02 7d 00 81 01 14 82 01 14 83 01 04
      a4 16 80 01 01 81 03 05 fb 00
      82 0c 03 6e 1d 00 00 00 00 00 64 00 01 98
```

Compare this with capture A in the stack note, section 1.6.

- The application context is `1.0.9506.2.3`. Capture A has `1.0.9506.1.1`.
- The CP has no presentation `protocol-version`.
- The EXTERNAL in the AARQ has no direct reference. It holds only the context identifier 3.
- The Initiate values equal those of capture A: PDU size 32000, outstanding calls 20, nesting level 4, CBB `05 fb 00`.
- The services string also equals capture A. It advertises event enrollment services and `eventNotification`.

### Data set parameters and limits of the Elipse driver

Source: [Elipse article][el-kb] and its screenshots, in Portuguese. Support: product.

- The bilateral table is a CSV file. Its header gives the TASE.2 version 2000 and 08.
- It has four sections: data sets, data values, devices, and messages.
- A data set line holds, in order: name, start delay, Interval, TLE, BufferTime, IntegrityCheck, conditions, BlockData, Critical, RBE, and report all changes.
- The conditions are one octet. From the most significant bit: IntervalTimeOut, IntegrityTimeOut, ObjectChange, OperatorRequest, OtherExternalEvent. This agrees with the notes.
- The client file declares the data sets. The server file does not need them.
- A device line holds the command type, the scope, a tag flag, a select flag, and the CheckBackID.
- The server screen shows a limit of 100 data set transfer sets. It has an analog deadband and an option that increments COV.
- The screens show selectors of 1, AP title `1.1.999.1.1`, and AE qualifier 12.
- The client has an option for optional fields in data sets.

A [second article][el-kb2] gives an example line. After the data set name, its values are 0, 0, 0, 0, 60, 96, 0, 0, 1, and 1. They mean IntegrityCheck 60 s, conditions IntegrityTimeOut and ObjectChange, RBE, and report all changes. BufferTime is 0.

Conflict: the application layer note records a 2000-08 peer that refused "report all changes" with BufferTime 0.

### Product defects and changes

| Fact | Source | Date | Support |
|---|---|---|---|
| A client closed the connection on a segmented InformationReport, because it rejected COTP fragments below 3 octets | [COPA-DATA][cd-seg] | fixed 2018-10-25 | product |
| With unequal data types on the two ends, a server wrote wrong values after a short connection loss, to correct points too. The fix checks the structure of each write | [COPA-DATA][cd-type] | fixed 2016-06-30 | product |
| A server did not always answer a Read with domain-specific names | [COPA-DATA][cd-read] | fixed 2019-04-05 | product |
| The Triangle MicroWorks test tool sent a tag 0 where a bit string belongs. The server stopped working. After the fix, the association with the tool still fails | [COPA-DATA][cd-assoc] | fixed 2014-12-10 | product |
| libtase2 adapts the transfer set structure to the TASE.2 version and edition of the server | [MZ Automation][mz-240] | 2025-04-07 | product |
| libtase2 now allows ObjectChange and IntervalTimeOut together with BufferTime 0 | [MZ Automation][mz-240] | 2025-04-07 | product |
| libtase2 fixed RBE interval reports that repeated with no new event | [MZ Automation][mz-231] | 2023-09-28 | product |
| For a failed data set creation, libtase2 now logs the missing entries. It also stopped ignoring the TLS revocation list | [MZ Automation][mz-231] | 2023-09-28 | product |

The MZ Automation 2.4.0 post is already a source of the notes. The notes use it only for the Java examples.

## Annotated list of posts

### SCADA Protocols, pages by Zakaria El Intissar

Language: English. Support for each fact: none, unless the entry says otherwise. No page shows a capture. Trust: low to medium. The pages name IEC parts but cite no clauses. Use them as a list of things to test.

#### [Wireshark for ICCP][sp-ws], 2026-07-16

Covers capture, identification, the start sequence, reports, controls, and errors.

- Capture ports 102 and 3782. For a capture without the association, map the presentation context to `1.0.9506.2.1`.
- The start order is: transport, session and presentation, Initiate, reads of version, features, and table ID, discovery, data sets, transfer set start.
- Data sets on most links hold `Transfer_Set_Name`, `Transfer_Set_Time_Stamp`, and `DSConditions_Detected`.
- A select is a Read, an operate is a Write, and the device state arrives in a later report.
- An AARE rejection points to the AP title or AE qualifier. A periodic reset after idle time points to a firewall.

Conflict: the page identifies servers by `TASE.2_Version`. The application layer note records `TASE2_Version` on the wire.

#### [ICCP transfer sets][sp-ts], 2026-07-16

Covers each transmission parameter and four common setups.

- The server releases a transfer set on stop, on the end of the association, and on a failed start.
- A client must not start a dynamically allocated set again after a stop. It asks for the next one.
- BufferTime starts at the first object change. A change of quality is also an object change.
- With RBE false and a full data set above the negotiated MMS PDU size, the start fails.
- When the list of changes exceeds that size, a server can send the full set as a named variable list.
- With "all changes reported", each value of a point arrives in the report. The page gives no layout.
- The client reads the initial values itself.

Conflict on AL-Q7: the community note records two implementations that use separate reports.

#### [ICCP operations and services][sp-ops], 2026-08-01

Covers the map from TASE.2 operations to MMS services and back.

- The tables agree with the application layer note, section 4.1.
- A peer can refuse a Conclude.
- The page says that the current profile excludes EventNotification. The device actions for timeout, success, failure, and local reset then cannot be sent.

Conflict: the notes record these actions as MMS event notifications. The claim about the profile is unconfirmed. The [CONNECT above](#a-complete-connect-sent-to-an-axon-server) advertises `eventNotification`.

#### [ICCP object models][sp-obj], 2026-08-01

Covers indication points, quality, time stamps, control points, and protection events.

- The quality bits agree with Amendment 1 of part 802.
- `Data_StateQTimeTag` and `Data_StateExtended` hold state and quality in one octet, with no separate value.
- Single protection events have state, duration, and time. Packed events have start or trip flags per phase. No field types.

Conflict inside the site: this page says that a select returns a structure of timeout and selection state. The [device control page][sp-sbo] says that it returns the CheckBackID. The notes agree with the second.

#### [ICCP device control][sp-sbo], 2026-07-16

Covers select before operate, tags, and errors.

- A failed select returns a positive Read response with a failure in the access result.
- The server checks existence, permission, availability, and state, with the errors `object-non-existent`, `object-access-denied`, `hardware-fault`, and `temporarily-unavailable`.
- A positive Write response means that the device received the command. It does not mean that the device moved.
- An operate from a client that did not select the device gets `temporarily-unavailable`.
- A tag cannot change while the device is armed. On VCC devices, only the client that set a tag can change it.

#### [ICCP conformance blocks][sp-cb], 2026-07-15

Covers the blocks and `Supported_Features`.

- Bit 0 is block 1, bit 1 is block 2, bit 3 is block 4, and bit 4 is block 5.
- Bits 10 and 11 are named Block11 and Block12, with no definition.
- Bit 2 is reserved, so the string does not show block 3 support.

Conflict: the application layer note maps bit n-1 to block n, which puts block 3 at bit 2.

#### [ICCP security][sp-sec], 2026-07-16

Covers the limits of the bilateral table, TLS, and ACSE authentication.

- The 2007 application mechanism signs a time stamp with RSA and sends a certificate. Both ends check it.
- A receiver aborts on more than 10 minutes of clock difference, and on a signed value seen in the last 10 minutes.
- The page says that the current profile makes this mechanism mandatory to implement.

Conflict: the community note records it as optional in the part 702 tables. That note also shows a real peer whose signature uses no hash.

#### [ICCP vs IEC 61850][sp-vs], 2026-08-03, and [Wireshark for MMS][sp-mms], 2026-04-09

The first is a comparison with no new protocol facts. The second is about IEC 61850. It explains the manual presentation context, usually identifier 3, and the MMS display filters.

### Vendor and integrator posts with detail

| Title, author, date, language | Covers and facts | Support and trust |
|---|---|---|
| [Diving into ICCP TASE.2 integration][helios], Helios Power Solutions, 2024-09-26, English | Axon Builder 3 screens and one decode. The product sets AP title, AE qualifier, invoke identifiers, three selectors, a retry time of 10 s, and a PDU size. Its data sets have switches for the four special objects, five conditions, and eight transfer parameters | Screenshots: product and capture, high. Text: low. It calls BufferTime a buffer size, and its condition names differ from the standard |
| [Configurando o Driver ICCP da Elipse][el-kb], E. Grazziotin, 2019-03-25, updated 2024-03-26, Portuguese | See "Data set parameters" above | Product, good for that product |
| [Aplicações exemplo ICCP Server e Client][el-kb2], W. S. Pagini, 2019-08-07, Portuguese | Example bilateral table lines for direct operate, select before operate, data sets, and types. Sample applications are attached | Product, good |
| [Driver ICCP 2.0.9, unconfirmed list of variables][el-1914], Elipse forum, 2018-01-16, Portuguese | Two decoded sessions. See the sections above. A vendor reply says that the driver works with SAGE, Siemens, and e-terra systems | Capture, high for the octets. The thread is a forum, not a blog |
| [Erro de associação][el-1377], [AE and AP invoke identifiers][el-1347], [ICCP server parameters][el-1468], Elipse forum, 2017, Portuguese and Spanish | Association and reconnection problems. One user reports the failure codes `0A58`, `03BC`, and `0958` with no explanation | Experience, low. Screenshots of logs and dialogs were not examined |
| [TASE.2 library 2.4.0][mz-240], M. Zillgith, 2025-04-07, English | A-profile support, run-time change of TLS configuration, a limit for outstanding calls | Product, good |
| [TASE.2 library update 2.3.1][mz-231], M. Zillgith, 2023-09-28, English | See "Product defects and changes" | Product, good |

### Posts with little protocol detail

| Post | Date | Language | Content |
|---|---|---|---|
| [ICCP / TASE.2 control center data link][tiza], S. García, Tiza Group | 2026-10-20 | English | Overview and a fault checklist. Says the current TASE.2 version is 2001-08, which conflicts with deployed 2000-08 |
| [ICCP security guide][nhimg], NHI Management Group | 2026-11-27 | English | Certificates and operations. The page says that AI tools generate it. Low trust |
| [TASE 2.0 and ICCP][infosec] ([archive copy][infosec-a]), N. Malviya, Infosec | 2020-02-13 | English | General. Places ICCP at the transport layer, which is wrong |
| [TASE.2 product sheet][ipcomm], IPCOMM | not stated | English | Lists TP0 over TCP, TP4, TP4 over UDP, and CLNP as lower layers |
| [Triangle MicroWorks gateway][tmw] | 2018-04-06 | English | Product announcement |
| [Network capacity with ICCP/TASE.2][mz-13488], MZ Automation | 2026-09-17 | English | A use case with blocks 1 and 5 |
| [Cyber security series, part 3][mz-sec], MZ Automation | 2026-07-13 | English | IEC 61850 MMS security. Says 62351-4 mandates TLS and puts MMS over TLS on port 102. The notes give port 3782 |
| [Library 1.2][li-12] and [library 2.0.4][li-204], MZ Automation | 2018, 2019 | English | Blocks 1, 2, 4, and 5, TLS, and dual roles on one TCP connection |
| [TASE.2 profile of the German gas industry][na-gas], K. Schwarz | 2014-07-09 | German | Points to the DVGW document that the notes use |
| [New editions of TASE.2][na-2014], K. Schwarz | 2014-12-04 | English | Lists the 2014 editions |
| [MMS and ASN.1 tutorial][na-mms], K. Schwarz | 2009-10-31 | English | Links to an MMS introduction |
| [Secure MMS][na-sec], K. Schwarz | 2017-05-19 | English | Announces the 2018 edition of 62351-4 |
| [UCA 2.0 for dummies][pg], R. Mackiewicz, SISCO | 2000-03-01 | English | ICCP uses point lists and bilateral tables, not substation object models |
| [How ICCP works for NSP][tdw], R. Bijoch, T&D World | 1998-12-01 | English | A utility account of early adoption |
| [Golden Spread][eeo], Survalent, Electric Energy Online | 2003 | English | ICCP over the public Internet between master stations |
| [ICCP link for a European utility][kalki], Kalkitech | 2023-12-25 | English | Lists the supported data types. A separate tool makes tables and OSI parameters |
| [N3uron 1.22.4][n3uron] | 2026-07-14 | English | A new ICCP server module |
| [What is ICCP][oracle], Oracle | not stated | English | General. TCP direction is independent of the client and server roles |
| [ICCP glossary entry][inferensys], Inferensys | not stated | English | General |
| [SCADA system article][dixit], Y. K. Dixit, LinkedIn | 2023-09-19 | English | ICCP links between Indian load dispatch centers |
| [MMS overview][mbened], M. de Benedicto, Medium | 2024-11-18 | Portuguese | General |
| [Zeek for OT networks][socfort], SOCFortress, Medium | not stated | English | One line on ICCP |
| [SISCO audit file][dbond] (archive copy), Digital Bond | 2011-02-14 | English | Says that many ICCP servers use the SISCO stack under another name |

## Not retrieved

| Item | URL | Reason |
|---|---|---|
| Introduction to the ICCP, control.com | <https://control.com/technical-articles/introduction-to-the-iccp-data-exchange-between-utilities/> | HTTP 403, no archive copy |
| control.com forum threads "ICCP problems" and "ICCP over VSAT" | <https://control.com/forums/threads/iccp-problems.6733/> and <https://control.com/forums/threads/iccp-over-vsat.4362/> | HTTP 403, archive copy HTTP 503 |
| Substation components, part 7, EE Power | <https://eepower.com/technical-articles/substation-componentspart-7-scada-and-protection-integration/> | HTTP 403 |
| Dispatch control system upgrade, Ipesoft blog | <https://d2000.ipesoft.com/blog/dispatch-control-system-upgrade-scada/> | HTTP 502 |
| SCADA to EMS data mapping | <https://smartgridprotocols.com/engineering-reliable-bridges-for-scada-to-ems-data-mapping/> | HTTP 502 |
| COPA-DATA articles on integrity reports, endless association retries, and high CPU load | <https://selfservice.copadata.com/> | titles seen, article pages not found |

Skipped by origin: posts on `blog.csdn.net`, `cnpanda.net`, `coderoad.ru`, and `digitalsubstation.com`.

## Sources

| Title | URL |
|---|---|
| Elipse forum, thread 1914 | <https://forum.elipse.com.br/t/1914> |
| Elipse forum, thread 1377 | <https://forum.elipse.com.br/t/1377> |
| Elipse forum, thread 1347 | <https://forum.elipse.com.br/t/1347> |
| Elipse forum, thread 1468 | <https://forum.elipse.com.br/t/1468> |
| Elipse knowledge base, driver configuration | <https://kb.elipse.com.br/configurando-o-driver-iccp-da-elipse/> |
| Elipse knowledge base, sample applications | <https://kb.elipse.com.br/aplicacoes-exemplo-comunicacao-entre-iccp-server-e-client/> |
| Helios Power Solutions | <https://heliosps.com/knowledgebase/diving-into-iccp-tase-2-integration-for-energy-control-centres/> |
| SCADA Protocols, Wireshark for ICCP | <https://scadaprotocols.com/wireshark-iccp-tase2-decode-guide/> |
| SCADA Protocols, transfer sets | <https://scadaprotocols.com/iccp-transfer-sets/> |
| SCADA Protocols, operations and services | <https://scadaprotocols.com/iccp-operations-services/> |
| SCADA Protocols, object models | <https://scadaprotocols.com/iccp-object-models/> |
| SCADA Protocols, device control | <https://scadaprotocols.com/iccp-device-control-sbo/> |
| SCADA Protocols, conformance blocks | <https://scadaprotocols.com/iccp-conformance-blocks/> |
| SCADA Protocols, security | <https://scadaprotocols.com/iccp-security/> |
| SCADA Protocols, ICCP vs IEC 61850 | <https://scadaprotocols.com/iccp-vs-iec-61850/> |
| SCADA Protocols, Wireshark for MMS | <https://scadaprotocols.com/wireshark-for-iec-61850-mms/> |
| COPA-DATA, segmented COTP | <https://selfservice.copadata.com/portal/en/kb/articles/zenpg-iccp-as-client-closes-connection-while-received-an-informationreport-with-segmented-cotp-sections-19-7-2022> |
| COPA-DATA, type mismatches | <https://selfservice.copadata.com/portal/en/kb/articles/while-type-mismatches-zenon-process-gateway-iccp-tase-2-as-server-is-corrupting-value-of-not-mismatched-variables-after-short-connection-loss-19-7-2022> |
| COPA-DATA, Read requests | <https://selfservice.copadata.com/portal/en/kb/articles/zenpg-iccp-tase-2-server-does-not-respond-to-read-request-from-client-19-7-2022> |
| COPA-DATA, test client | <https://selfservice.copadata.com/portal/en/kb/articles/zenon-process-gateway-iccp-tase-2-stops-working-during-association-with-particular-iccp-test-client-19-7-2022> |
| MZ Automation, library 2.4.0 | <https://www.mz-automation.de/13084/tase2libraryupdate/> |
| MZ Automation, library 2.3.1 | <https://www.mz-automation.de/12343/tase2-september-2023/> |
| MZ Automation, network capacity | <https://www.mz-automation.de/13488/network-capacity-with-iccp-tase-2/> |
| MZ Automation, cyber security part 3 | <https://www.mz-automation.de/13422/cyber-security-iec-protocols-part-3/> |
| libIEC61850 site, library 1.2 | <https://libiec61850.com/tase-2-iccp-protocol-library-version-1-2/> |
| libIEC61850 site, library 2.0.4 | <https://libiec61850.com/tase-2-iccp-protocol-library/> |
| Tiza Group | <https://tizagrp.com/en/guides/iccp-tase2-iec-60870-6-control-center-link/> |
| NHI Management Group | <https://nhimg.org/iccp-tase2-security-guide> |
| Infosec | <https://www.infosecinstitute.com/resources/scada-ics-security/tase-2-0-and-iccp/> |
| Infosec, archive copy | <https://web.archive.org/web/20260317130813/https://www.infosecinstitute.com/resources/scada-ics-security/tase-2-0-and-iccp/> |
| IPCOMM | <https://www.ipcomm.de/protocol/TASE2/en/sheet.html> |
| Triangle MicroWorks on Medium | <https://medium.com/scada-communication/triangle-microworks-offers-cost-effective-gateway-for-integration-with-scada-systems-using-iec-4bcf3442c970> |
| NettedAutomation, gas profile | <https://blog.nettedautomation.com/2014/07/deutsche-gasversorgung-nutzt-profil-fur.html> |
| NettedAutomation, new editions | <https://blog.nettedautomation.com/2014/12/new-editions-for-iec-60870-6-tase2-iccp.html> |
| NettedAutomation, MMS tutorial | <https://blog.nettedautomation.com/2009/10/mms-and-asn1-tutorial.html> |
| NettedAutomation, secure MMS | <https://blog.nettedautomation.com/2017/05/data-and-communication-security-for-mms.html> |
| Power Grid International, UCA 2.0 | <https://www.renewableenergyworld.com/power-grid/uca-20-for-dummies/> |
| T&D World, NSP | <https://www.tdworld.com/home/article/20968859/adopting-a-standard-how-iccp-works-for-nsp> |
| Electric Energy Online, Golden Spread | <https://electricenergyonline.com/energy/magazine/77/article/Golden-Spread.htm> |
| Kalkitech | <https://kalkitech.com/enabling-communication-between-multiple-control-centers-for-major-transmission-utility-in-europe-via-iccp/> |
| N3uron | <https://n3uron.com/n3uron-1-22-4-iccp-grid-connectivity/> |
| Oracle | <https://www.oracle.com/utilities/ot-integration/what-is-iccp/> |
| Inferensys | <https://inferensys.com/glossary/smart-grid-energy-optimization/automated-generation-control/inter-control-center-communications-protocol-iccp> |
| LinkedIn, Y. K. Dixit | <https://www.linkedin.com/pulse/supervisory-control-data-acquisition-scada-system-y-k-dixit> |
| Medium, M. de Benedicto | <https://mbenedicto.medium.com/integra%C3%A7%C3%A3o-it-ot-iso-9506-manufacturing-message-specification-mms-8c6129ba326b> |
| Medium, SOCFortress | <https://socfortress.medium.com/ot-and-cybersecurity-part-iii-network-monitoring-and-intrusion-detection-using-zeek-556b3ec3325c> |
| Digital Bond, archive copy | <https://web.archive.org/web/20170929134855/http://www.digitalbond.com/blog/tag/iccp/> |

[el-1914]: https://forum.elipse.com.br/t/1914
[el-1377]: https://forum.elipse.com.br/t/1377
[el-1347]: https://forum.elipse.com.br/t/1347
[el-1468]: https://forum.elipse.com.br/t/1468
[el-kb]: https://kb.elipse.com.br/configurando-o-driver-iccp-da-elipse/
[el-kb2]: https://kb.elipse.com.br/aplicacoes-exemplo-comunicacao-entre-iccp-server-e-client/
[helios]: https://heliosps.com/knowledgebase/diving-into-iccp-tase-2-integration-for-energy-control-centres/
[sp-ws]: https://scadaprotocols.com/wireshark-iccp-tase2-decode-guide/
[sp-ts]: https://scadaprotocols.com/iccp-transfer-sets/
[sp-ops]: https://scadaprotocols.com/iccp-operations-services/
[sp-obj]: https://scadaprotocols.com/iccp-object-models/
[sp-sbo]: https://scadaprotocols.com/iccp-device-control-sbo/
[sp-cb]: https://scadaprotocols.com/iccp-conformance-blocks/
[sp-sec]: https://scadaprotocols.com/iccp-security/
[sp-vs]: https://scadaprotocols.com/iccp-vs-iec-61850/
[sp-mms]: https://scadaprotocols.com/wireshark-for-iec-61850-mms/
[cd-seg]: https://selfservice.copadata.com/portal/en/kb/articles/zenpg-iccp-as-client-closes-connection-while-received-an-informationreport-with-segmented-cotp-sections-19-7-2022
[cd-type]: https://selfservice.copadata.com/portal/en/kb/articles/while-type-mismatches-zenon-process-gateway-iccp-tase-2-as-server-is-corrupting-value-of-not-mismatched-variables-after-short-connection-loss-19-7-2022
[cd-read]: https://selfservice.copadata.com/portal/en/kb/articles/zenpg-iccp-tase-2-server-does-not-respond-to-read-request-from-client-19-7-2022
[cd-assoc]: https://selfservice.copadata.com/portal/en/kb/articles/zenon-process-gateway-iccp-tase-2-stops-working-during-association-with-particular-iccp-test-client-19-7-2022
[mz-240]: https://www.mz-automation.de/13084/tase2libraryupdate/
[mz-231]: https://www.mz-automation.de/12343/tase2-september-2023/
[mz-13488]: https://www.mz-automation.de/13488/network-capacity-with-iccp-tase-2/
[mz-sec]: https://www.mz-automation.de/13422/cyber-security-iec-protocols-part-3/
[li-12]: https://libiec61850.com/tase-2-iccp-protocol-library-version-1-2/
[li-204]: https://libiec61850.com/tase-2-iccp-protocol-library/
[tiza]: https://tizagrp.com/en/guides/iccp-tase2-iec-60870-6-control-center-link/
[nhimg]: https://nhimg.org/iccp-tase2-security-guide
[infosec]: https://www.infosecinstitute.com/resources/scada-ics-security/tase-2-0-and-iccp/
[infosec-a]: https://web.archive.org/web/20260317130813/https://www.infosecinstitute.com/resources/scada-ics-security/tase-2-0-and-iccp/
[ipcomm]: https://www.ipcomm.de/protocol/TASE2/en/sheet.html
[tmw]: https://medium.com/scada-communication/triangle-microworks-offers-cost-effective-gateway-for-integration-with-scada-systems-using-iec-4bcf3442c970
[na-gas]: https://blog.nettedautomation.com/2014/07/deutsche-gasversorgung-nutzt-profil-fur.html
[na-2014]: https://blog.nettedautomation.com/2014/12/new-editions-for-iec-60870-6-tase2-iccp.html
[na-mms]: https://blog.nettedautomation.com/2009/10/mms-and-asn1-tutorial.html
[na-sec]: https://blog.nettedautomation.com/2017/05/data-and-communication-security-for-mms.html
[pg]: https://www.renewableenergyworld.com/power-grid/uca-20-for-dummies/
[tdw]: https://www.tdworld.com/home/article/20968859/adopting-a-standard-how-iccp-works-for-nsp
[eeo]: https://electricenergyonline.com/energy/magazine/77/article/Golden-Spread.htm
[kalki]: https://kalkitech.com/enabling-communication-between-multiple-control-centers-for-major-transmission-utility-in-europe-via-iccp/
[n3uron]: https://n3uron.com/n3uron-1-22-4-iccp-grid-connectivity/
[oracle]: https://www.oracle.com/utilities/ot-integration/what-is-iccp/
[inferensys]: https://inferensys.com/glossary/smart-grid-energy-optimization/automated-generation-control/inter-control-center-communications-protocol-iccp
[dixit]: https://www.linkedin.com/pulse/supervisory-control-data-acquisition-scada-system-y-k-dixit
[mbened]: https://mbenedicto.medium.com/integra%C3%A7%C3%A3o-it-ot-iso-9506-manufacturing-message-specification-mms-8c6129ba326b
[socfort]: https://socfortress.medium.com/ot-and-cybersecurity-part-iii-network-monitoring-and-intrusion-detection-using-zeek-556b3ec3325c
[dbond]: https://web.archive.org/web/20170929134855/http://www.digitalbond.com/blog/tag/iccp/
