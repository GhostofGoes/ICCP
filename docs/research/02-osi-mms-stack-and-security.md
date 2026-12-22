# The OSI and MMS stack below ICCP (TASE.2), and Secure ICCP

Status as of 2026-12-22.

This note covers the layers that a pure-Rust ICCP implementation must encode and decode: TPKT, COTP, ISO Session, ISO Presentation, ACSE, and MMS. It also covers Secure ICCP, ASN.1 module licensing, and public test material. TASE.2 objects and conformance blocks are out of scope.

Conventions:

- Hex octets are in `monospace`. `LI` or `LL` is a length.
- "Capture A" is the [Wireshark `mms.pcap.gz` sample](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/mms.pcap.gz). Its variable names mark it as ICCP traffic, and its Identify response names an Areva e-terracomm stack.
- "Capture B" is the [IP-anonymized ICCP capture](https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84fa012146d4d1c51680b07ae91539820e44/pcaps/iccp_with_switchover_anon.pcap) in `chaugan/wireshark-iccp-dissector`.
- "Derived" marks a conclusion drawn from the cited sources that no single source states.
- "Unconfirmed" marks a fact that no source confirmed. "Second-hand" marks a fact taken from a source that does not own it.

## 0. Facts that most affect the design

1. The stack is small in practice. Each layer needs a handful of message types (section 1). Data transfer adds a fixed `01 00 01 00` session header and a short presentation wrapper to each MMS PDU.
2. Decoders must accept more than encoders send. Real peers differ in optional fields, in the MMS application context name (`1.0.9506.2.3` or `1.0.9506.1.1`), and in the TPDU size negotiation (section 1.8).
3. No source found grants a license to redistribute the ISO 9506 MMS ASN.1 module (section 3).
4. Secure ICCP needs TLS features that rustls does not provide, for example renegotiation and non-forward-secret suites (section 5.4).

## 1. Layering over TCP

```text
MMS PDU (ISO 9506)                    context id 3 in Presentation
ACSE APDU (X.227)                     context id 1; association setup and release only
Presentation PPDU (X.226), BER
Session SPDU (X.225)
COTP TPDU, class 0 (X.224)
TPKT (RFC 1006 / RFC 2126)
TCP port 102, or TLS on port 3782
```

The context identifiers 1 and 3 are the values [libiec61850 proposes](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_presentation/iso_presentation.c#L936-L937) and both captures use. [X.226](https://www.itu.int/rec/T-REC-X.226-199407-I) requires only that identifiers from the initiator are odd, so a responder must read them from the CP PPDU.

### 1.1 TPKT

[RFC 1006 section 6](https://www.rfc-editor.org/rfc/rfc1006#section-6) defines a 4-octet header.

| Octet | Value |
|---|---|
| 1 | version `03` |
| 2 | reserved `00` |
| 3-4 | total packet length, big-endian, header included. Minimum 7, maximum 65535 |

RFC 1006 reserves [TCP port 102](https://www.rfc-editor.org/rfc/rfc1006#section-5). [RFC 2126](https://www.rfc-editor.org/rfc/rfc2126) updates the description and keeps port 102, without requiring it for all connections. [IANA](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=3782) lists 102 as `iso-tsap` and 3782 as `iso-tp0s` ("Secure ISO TP0 port").

Minimum: read exactly 4 octets, make sure that the version is 3, bound the length, then read the rest. A packet larger than the buffer [is rejected](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_cotp/cotp.c#L869-L883) by libiec61850.

### 1.2 COTP class 0

Every TPDU starts with a length indicator (LI) that counts the header octets after itself, then a code octet ([X.224](https://www.itu.int/rec/T-REC-X.224-199511-I) clause 13).

CR (`E0`) and CC (`D0`):

| Octets | CR | CC |
|---|---|---|
| 1 | LI | LI |
| 2 | `E0` | `D0` |
| 3-4 | DST-REF, zero | DST-REF, the peer's SRC-REF |
| 5-6 | SRC-REF | SRC-REF |
| 7 | class and options, `00` | `00` |
| 8.. | parameters as code, length, value | same |

Parameters ([X.224](https://www.itu.int/rec/T-REC-X.224-199511-I) 13.3.4):

- `C0` TPDU size, 1 octet holding the base-2 exponent: `07`=128 up to `0B`=2048. X.224 marks `0C` (4096) and `0D` (8192) as not allowed in class 0. The default is 128.
- `C1` calling T-selector, `C2` called (CR) or responding (CC) T-selector. X.224 gives no length for them.
- `F0` preferred maximum TPDU size, in units of 128 octets. A responder can ignore it.
- A CR must not exceed 128 octets, and class 0 allows no user data in CR or CC.

Conflict on TPDU size. [RFC 1006 section 5](https://www.rfc-editor.org/rfc/rfc1006#section-5) makes the default 65531 octets, and [RFC 2126](https://www.rfc-editor.org/rfc/rfc2126#section-4.1.1) permits non-standard sizes up to 65531. RFC 2126 [section 6.4](https://www.rfc-editor.org/rfc/rfc2126#section-6.4) recommends that the CC always state the size. libiec61850 [defaults to 8192](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_cotp/cotp.c#L38-L42) and [accepts exponents 7 to 13](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_cotp/cotp.c#L495-L503). Capture A negotiates 1024 in both directions. In capture B, some CRs omit the parameter and the CC states 1024.

DT (`F0`): `02 F0 80` marks a last segment, and `02 F0 00` marks a segment with more to follow. Octet 3 holds the EOT bit (bit 8) and a sequence number that is zero in class 0 ([X.224](https://www.itu.int/rec/T-REC-X.224-199511-I) 13.7). User data per TPDU is at most the negotiated size minus 3. libiec61850 [segments this way](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_cotp/cotp.c#L269-L384) and [reassembles until EOT](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_cotp/cotp.c#L757-L766) in its COTP code. Capture B shows thousands of DT segments without EOT at a 1024-octet TPDU size, so reassembly is mandatory.

DR (`80`) refuses or clears a connection: LI, `80`, DST-REF, SRC-REF, reason. Class 0 allows these reasons and no user data ([X.224](https://www.itu.int/rec/T-REC-X.224-199511-I) 13.5): 0 (not specified), 1 (congestion at TSAP), 2 (session entity not attached), and 3 (address unknown). Class 0 has no DC TPDU (13.6). TCP close ends the transport connection ([RFC 2126](https://www.rfc-editor.org/rfc/rfc2126#section-4.1.3)). Capture B contains DR replies to CRs. libiec61850 [treats any code other than CR, CC, and DT as an error](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_cotp/cotp.c#L746-L772).

Minimum: CR, CC, DT with reassembly, DR receipt (send is useful for refusal), TPDU size negotiation, and T-selectors. Skip unknown parameters.

### 1.3 Session

An SPDU is an identifier (SI), a length, then parameters. Parameters are PI units (code, length, value) or PGI groups that nest PI units. A length of 0 to 254 takes one octet. A length of 255 to 65535 takes `FF` plus two octets ([X.225](https://www.itu.int/rec/T-REC-X.225-199511-I) 8.2). Units at one level are ordered by ascending code.

| SPDU | SI | Parameters that matter |
|---|---|---|
| CONNECT (CN) | 13 | 5 Connect/Accept Item (19 protocol options, 22 version), 20 user requirements, 51 calling S-selector, 52 called S-selector, 193 user data or 194 extended user data |
| ACCEPT (AC) | 14 | 5, 20, 51, 52 (responding S-selector), 193 |
| REFUSE (RF) | 12 | 17 transport disconnect, 20, 22, 50 reason code |
| FINISH (FN) | 9 | 17, 193 |
| DISCONNECT (DN) | 10 | 193 |
| NOT FINISHED (NF) | 8 | 193 |
| ABORT (AB) | 25 | 17 transport disconnect and reason flags, 49 reflected values, 193 |
| ABORT ACCEPT (AA) | 26 | none |
| GIVE TOKENS (GT) | 1 | concatenation prefix |
| DATA TRANSFER (DT) | 1 | user information follows |

Source: [X.225](https://www.itu.int/rec/T-REC-X.225-199511-I) 8.3.

CONNECT as sent ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L365-L397), and both captures):

```text
0D LI
  05 06  13 01 00  16 01 02      protocol options 0 (no extended concatenation), version 2
  14 02 00 02                    user requirements: duplex functional unit
  33 LL <calling S-selector>
  34 LL <called S-selector>
  C1 LL <CP PPDU>
```

ACCEPT uses SI `0E` and the same items. libiec61850 [sends only selector 52](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L459-L486), and the ACCEPT in each capture carries no selector.

Data. Each data TSDU starts `01 00 01 00` ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L274)): GIVE TOKENS with no parameters, then DATA TRANSFER with no parameters. DATA TRANSFER is a category 2 SPDU that never travels alone, and GIVE TOKENS is category 0 ([X.225](https://www.itu.int/rec/T-REC-X.225-199511-I) 6.3.7).

Release and abort as sent by libiec61850:

- FINISH: `09 LI C1 LL <presentation data with RLRQ>` ([code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L420-L437)).
- DISCONNECT: `0A LI C1 LL <presentation data with RLRE>` ([code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L439-L456)).
- ABORT: `19 LI 11 01 0B C1 LL <ARU PPDU>`. `0B` means transport released, user abort, no reason ([code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L399-L418), [X.225](https://www.itu.int/rec/T-REC-X.225-199511-I) 8.3.9.3).
- REFUSE: libiec61850 [neither builds it](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L488-L503) nor [parses it](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L541-L618).
- REFUSE reason 129 is "session selector unknown" and 2 carries user data from the called user ([X.225](https://www.itu.int/rec/T-REC-X.225-199511-I) 8.3.5.10).

Length limits. X.225 limits user data (193) in CN to 512 octets and extended user data (194) to 10240 octets (Table 11). libiec61850 [writes a single length octet](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L388-L392) and [does not handle 194](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_session/iso_session.c#L259-L262) in its session code. An AARQ that carries a certificate can exceed both 254 and 512 octets (derived). `go-iec61850` [switches to extended user data above 512](https://github.com/dscsystems/go-iec61850/blob/1685d9c705ae40b3fc766c7618a3ebf37dcc822d/internal/osi/session/session.go#L92-L101) and reports that IEC 62351-4 requires it (second-hand).

Minimum: CN, AC, RF, FN, DN, AB, the data header, three-octet lengths, and user data 193 and 194. NF and AA only need to be tolerated.

### 1.4 Presentation

All PPDUs use BER ([X.226](https://www.itu.int/rec/T-REC-X.226-199407-I) 8.3, [X.690](https://www.itu.int/rec/T-REC-X.690-202102-I)). Only normal mode matters here. X.690 allows definite and indefinite lengths for constructed values, so a decoder must accept both.

CP-type (in CONNECT) and CPA-PPDU (in ACCEPT), from the ASN.1 in [X.226](https://www.itu.int/rec/T-REC-X.226-199407-I) 8.2:

```text
31 LL                                  CP / CPA (SET)
  A0 03 80 01 01                       mode-selector = normal-mode
  A2 LL                                normal-mode-parameters
     80 02 07 80                       protocol-version        (optional)
     81 LL <calling P-selector>        CP only
     82 LL <called P-selector>         CP only
     83 LL <responding P-selector>     CPA only
     A4 LL { 30 LL 02 01 <id>  06 LL <abstract syntax>  30 LL { 06 LL <transfer syntax> } }*   CP only
     A5 LL { 30 LL 80 01 <result> [81 LL <transfer syntax>] [82 01 <reason>] }*               CPA only
     88 02 06 00                       presentation-requirements (optional; sent by some peers)
     61 LL <PDV-list>                  user data (fully-encoded-data)
```

Result is 0 acceptance, 1 user rejection, or 2 provider rejection. CPA results are in the order of the proposed contexts.

Object identifiers:

| Use | OID | BER content | Source |
|---|---|---|---|
| ACSE abstract syntax | 2.2.1.0.1 | `52 01 00 01` | [X.227](https://www.itu.int/rec/T-REC-X.227-199504-I) 9.1, [code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_presentation/iso_presentation.c#L40) |
| MMS abstract syntax | 1.0.9506.2.1 | `28 CA 22 02 01` | [code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_presentation/iso_presentation.c#L42), [Wireshark](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/packet-mms-template.c#L748) |
| BER transfer syntax | 2.1.1 | `51 01` | [X.227](https://www.itu.int/rec/T-REC-X.227-199504-I) 9.2, [code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_presentation/iso_presentation.c#L44) |
| MMS application context (ACSE) | 1.0.9506.2.3 | `28 CA 22 02 03` | [code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L35) |

User data in every data PPDU ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_presentation/iso_presentation.c#L625-L653) code):

```text
61 LL                  fully-encoded-data [APPLICATION 1]
  30 LL                PDV-list
    [06 LL <transfer syntax>]     optional
    02 01 03                      presentation-context-identifier (MMS)
    A0 LL <MMS PDU>               single-ASN1-type
```

X.226 8.4.2 also allows `octet-aligned` (`81`) and `arbitrary` (`82`), but requires `single-ASN1-type` for one BER value. The list can hold more than one PDV-list.

Refusal and abort. CPR (reject) is a SEQUENCE (`30`) in normal mode with `83`, `A5`, `8A` provider reason, and user data. A user abort (ARU) is `A0 LL { [context-identifier list] [user data] }`. A provider abort (ARP) is a SEQUENCE of reason and event. Both abort layouts come from [X.226](https://www.itu.int/rec/T-REC-X.226-199407-I) 8.2, with the tag bytes derived from the ASN.1. libiec61850 [sends ARU without the identifier list](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_presentation/iso_presentation.c#L943-L961).

Minimum: CP, CPA, CPR receipt, ARU, data PPDUs, context list negotiation, and P-selectors.

### 1.5 ACSE

APDU tags from [X.227](https://www.itu.int/rec/T-REC-X.227-199504-I) 9.1:

| APDU | Tag | Fields (context tag octet) |
|---|---|---|
| AARQ | `60` | `80` protocol version, `A1` application context, `A2` called AP-title, `A3` called AE-qualifier. `A4`/`A5` called invocation ids, `A6` calling AP-title, `A7` calling AE-qualifier. `A8`/`A9` calling invocation ids, `8A` requirements, `8B` mechanism name. `AC` authentication value, `BE` user information |
| AARE | `61` | `80`, `A1`, `A2` result, `A3` source and diagnostic. `A4` responding AP-title, `A5` responding AE-qualifier, `A6`/`A7` invocation ids. `88` requirements, `89` mechanism name, `AA` authentication value, `BE` |
| RLRQ | `62` | `80` reason, `BE` |
| RLRE | `63` | `80` reason, `BE` |
| ABRT | `64` | `80` source (0 user, 1 provider), `81` diagnostic, `BE` |

- AARE result: 0 accepted, 1 rejected-permanent, 2 rejected-transient. The diagnostic includes codes for unrecognized AP-title, AE-qualifier, mechanism, and failed authentication.
- AP-title is a CHOICE of a directory name (form 1) or an OID (form 2). AE-qualifier is an RDN (form 1) or an INTEGER (form 2). When both are present they must use the same form. Invocation identifiers are integers.
- User information is a SEQUENCE OF EXTERNAL: `BE LL 28 LL [06 02 51 01] 02 01 03 A0 LL <MMS initiate PDU>`. The indirect reference is the MMS presentation context identifier. Capture A includes the direct reference in the AARQ and omits it in the AARE, so both forms must decode.
- Release: libiec61850 [sends](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L855-L886) RLRQ `62 03 80 01 00` and RLRE `63 00`. It [sends ABRT](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L833-L853) as `64 03 80 01 xx`.
- When no AP-title is configured, libiec61850 [omits AP-title and AE-qualifier](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L743-L782). Its AARE [carries neither](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L589-L623) of these.

How peers identify each other. MZ Automation's [libtase2 guide](https://support.mz-automation.de/doc/libtase2/manual/latest/tase2_developer_guide.html) says that the AP-title and AE-qualifier match a client to a server and its bilateral table by default. It says selectors are usually not compared. It also says versions from 2.2 compare both calling and called addresses. An [Ipesoft D2000 page](https://doc.ipesoft.com/pages/viewpage.action?pageId=17282639) reportedly matches on all selectors, AP-title, and AE-qualifier (second-hand, and the page was not retrieved). The design therefore needs a configurable match policy (derived).

Minimum: all five APDUs, form 2 titles, tolerance for absent titles and for form 1 on receipt.

### 1.6 Annotated handshake (capture A)

```text
CR  03 00 00 16 | 11 E0 00 00 B0 01 00 | C0 01 0A | C1 02 00 01 | C2 02 00 02
CC  03 00 00 0E | 09 D0 B0 01 18 02 00 | C0 01 0A

CONNECT            03 00 00 C5 | 02 F0 80 | 0D BC
                   05 06 13 01 00 16 01 02 | 14 02 00 02 | 33 02 00 01 | 34 02 00 02 | C1 A6
  CP               31 81 A3 | A0 03 80 01 01 | A2 81 9B | 80 02 07 80
                   81 04 00 00 00 01 | 82 04 00 00 00 02
                   A4 23  30 0F 02 01 01 06 04 52 01 00 01 30 04 06 02 51 01
                          30 10 02 01 03 06 05 28 CA 22 02 01 30 04 06 02 51 01
                   88 02 06 00 | 61 60 30 5E 02 01 01 A0 59
  AARQ             60 57 80 02 07 80 | A1 07 06 05 28 CA 22 01 01
                   A2 04 06 02 29 02 | A3 03 02 01 02 | A6 04 06 02 29 01 | A7 03 02 01 01
                   BE 32 28 30 06 02 51 01 02 01 03 A0 27
  Initiate-Request A8 25 | 80 02 7D 00 | 81 01 14 | 82 01 14 | 83 01 04
                   A4 16 | 80 01 01 | 81 03 05 FB 00 | 82 0C 03 6E 1D 00 00 00 00 00 64 00 01 98

Data (Identify)    03 00 00 1C | 02 F0 80 | 01 00 01 00 | 61 0F 30 0D 02 01 03 A0 08 | A0 06 02 02 11 4F 82 00
```

[Capture A](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/mms.pcap.gz) is the source of the capture bytes, which are data.

### 1.7 Open-source implementations

Wireshark has dissectors for [TPKT](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/packet-tpkt.c), [COTP](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/packet-ositp.c), [Session](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/packet-ses.c), [Presentation](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/pres), [ACSE](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/acse), and [MMS](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms) layers. They make a useful differential oracle for an encoder. libiec61850 implements the whole stack under [`src/mms`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms). It is GPLv3 ([COPYING](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/COPYING) file). MZ Automation also [sells commercial licenses](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/README.md#L278-L280) for it.

Other stacks built on their own OSI layers:

- [`dscsystems/go-iec61850`](https://github.com/dscsystems/go-iec61850/blob/1685d9c705ae40b3fc766c7618a3ebf37dcc822d) (Go, GPLv3)
- [`cB-Sigma/iec61850`](https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2) (Go, Apache-2.0, includes TASE.2 types)
- [`janfietz/telcon-tase2`](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5) (Rust, MIT or Apache-2.0, version 0.1.0-dev, sans-I/O MMS stack plus TASE.2)

The first two have MMS interoperability tests with libiec61850 (notes [03](03-prior-art-and-test-assets.md) and [09](09-traffic-captures.md)). The interoperability of telcon-tase2 is unconfirmed.

### 1.8 Interoperability variations to tolerate

| Variation | Evidence |
|---|---|
| Application context `1.0.9506.1.1` | Capture A uses it in AARQ and AARE. In capture B, 6 of 9 AARQs use it, and 5 of those 6 are answered with `.2.3` and 1 with `.1.1`. The other 3 AARQs use `.2.3`. All examined open-source stacks send `.2.3` ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L35), [go-iec61850](https://github.com/dscsystems/go-iec61850/blob/1685d9c705ae40b3fc766c7618a3ebf37dcc822d/internal/osi/acse/acse.go#L23), [cB-Sigma](https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2/mms/osi.go#L61), [telcon-tase2](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/osi/acse.rs#L78)). The formal name and status of `.1.1` are unconfirmed |
| Responder ignores the requested context name | libiec61850 [skips it](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L319-L321) and [replies `.2.3`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L591-L595) |
| CR without a TPDU size parameter | Capture B |
| An ACCEPT of 159 octets split into DT segments of 24 and 135 octets | Capture B. Reassemble before parsing the SPDU, whatever the TPDU size |
| Presentation `protocol-version` and `presentation-requirements` present or absent | Captures A and B. libiec61850 sends neither |
| T-selector longer than 4 octets | libiec61850 [rejects it](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_cotp/cotp.c#L514-L538) |
| AP-title encodings longer than 10 octets | libiec61850 client [buffers 10 octets](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/inc/iso_connection_parameters.h#L171-L180) |

## 2. MMS (ISO 9506)

ISO 9506-1 (services) and 9506-2 (protocol) are paid standards. The tags and field names below come from the [Wireshark ASN.1 module](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn) and from libiec61850. The module states that it derives from a SISCO copy and was modified. Treat them as implementation evidence, not as the normative text.

### 2.1 PDUs

Top-level CHOICE ([mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L45-L62)):

| Tag | PDU | Body |
|---|---|---|
| `A0` | confirmed-Request | `02 LL <invokeID>`, then the service |
| `A1` | confirmed-Response | `02 LL <invokeID>`, then the service |
| `A2` | confirmed-Error | `80` invokeID, `81` modifierPosition (optional), `A2` serviceError |
| `A3` | unconfirmed | `A0` informationReport |
| `A4` | reject | `80` originalInvokeID (optional), then one reason `81`..`8B` |
| `85`/`86`/`A7` | cancel request, response, error | |
| `A8`/`A9`/`AA` | initiate request, response, error | |
| `8B`/`8C`/`AD` | conclude request (`8B 00`), response (`8C 00`), error | |

Services ([mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L113-L130)). The request and response use the same CHOICE number.

| Service | Number | Request tag | Response tag |
|---|---|---|---|
| Status | 0 | `80` (BOOLEAN) | `A0` |
| GetNameList | 1 | `A1` | `A1` |
| Identify | 2 | `82 00` | `A2` |
| Read | 4 | `A4` | `A4` |
| Write | 5 | `A5` | `A5` |
| GetVariableAccessAttributes | 6 | `A6` | `A6` |
| DefineNamedVariableList | 11 | `AB` | `8B 00` |
| GetNamedVariableListAttributes | 12 | `AC` | `AC` |
| DeleteNamedVariableList | 13 | `AD` | `AD` |
| InformationReport | unconfirmed 0 | `A3 LL A0 LL` | none |

Service bodies ([mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L1249-L1409)). `vas` is a VariableAccessSpecification.

| Service | Request fields | Response fields |
|---|---|---|
| Identify | empty | `80` vendor, `81` model, `82` revision, `A3` abstract syntaxes (optional) |
| Status | BOOLEAN (request extended derivation) | `80` logical status, `81` physical status, `82` local detail (optional) |
| Read | `80` specificationWithResult (default false), `A1` vas | `A0` vas (optional), `A1` list of AccessResult |
| Write | vas, `A0` list of Data | one per variable: `80` DataAccessError or `81 00` success |
| GetVariableAccessAttributes | `A0` ObjectName or `A1` address | `80` mmsDeletable, `A1` address (optional), `A2` TypeSpecification |
| DefineNamedVariableList | list name, `A0` list of variables | NULL |
| GetNamedVariableListAttributes | ObjectName | `80` mmsDeletable, `A1` list of variables |
| DeleteNamedVariableList | `80` scope (0 specific, 1 aa, 2 domain, 3 VMD), `A1` list names, `82` domain | `80` numberMatched, `81` numberDeleted |

Per [mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L499-L530), a ServiceError holds `A0` errorClass, a CHOICE of class tags, each with an integer code. Optional additional code, description, and service-specific information follow, by the same source.

Capture B uses Identify, GetNameList, Read, Write, DefineNamedVariableList, DeleteNamedVariableList, InformationReport, and confirmed errors. The TASE.2 specification defines which services each conformance block requires.

InformationReport holds a VariableAccessSpecification (`A0` list of variables, or `A1` variable list name), then `A0` list of AccessResult. Per [mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L1484-L1520), an AccessResult is `80 <DataAccessError>` or a Data value.

Reject reasons for a confirmed request include unrecognized-service (1), invalid-invokeID (3), invalid-argument (4), max-serv-outstanding-exceeded (6), and max-recursion-exceeded (8). `pdu-error` reasons are unknown-pdu-type (0), invalid-pdu (1), and illegal-acse-mapping (2) ([mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L680-L760)).

Abort has no MMS PDU in this table. An MMS abort travels as the ACSE ABRT inside a presentation ARU and a session ABORT. This is derived from the [CHOICE](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L45-L62) and the [libiec61850 abort path](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_client/iso_client_connection.c#L1090-L1106) code.

### 2.2 Initiate negotiation

```text
Initiate-Request  A8 { 80 localDetailCalling, 81 maxOutstandingCalling, 82 maxOutstandingCalled,
                       83 nestingLevel, A4 { 80 version, 81 parameter CBB, 82 servicesSupported } }
```

The response (`A9`) has the same tags with the negotiated values ([mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L341-L372)).

| Parameter | libiec61850 client | libiec61850 server | Capture A (e-terracomm, both directions) | Capture B requests | Capture B responses |
|---|---|---|---|---|---|
| localDetail | [configured max, 65000](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/config/stack_config.h#L34) | lower of the two, [minimum 128](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_association_service.c#L343-L367) | 32000 | 32000 or 65531 | 32000, 65531, 32022, or 15360 |
| max outstanding (calling/called) | [5/5](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/config/stack_config.h#L274-L277) | capped at 5 | 20/20 | 20/20 or 5/5 | 5/5 or 2/5 |
| nesting level | [10](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/inc_private/mms_common_internal.h#L33) | echoes | 4 | 4 | 4 |
| version | 1 | [1](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_association_service.c#L84) | 1 | 1 | 1 |
| parameter CBB | [`05 F1 00`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_initiate.c#L104-L109) | intersection with `F1 00` | `05 FB 00` | `05 FB 00` | `05 FB 00` or `05 F9 00` |
| services (11 octets) | [`ee 1c 00 00 04 08 00 00 79 ef 18`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_initiate.c#L39) | [built from configuration](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_association_service.c#L91-L198) | `6e 1d 00 00 00 00 00 64 00 01 98` | `6e 1d ...` or `6e 1c ...` | mostly `6e 1c ...`, and one peer sends a much larger set |

Parameter CBB is an 11-bit string ([mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L374-L386)): str1(0), str2(1), vnam(2), valt(3), vadr(4), vsca(5), tpy(6), vlis(7), real(8), cei(10). `F1 00` is str1, str2, vnam, valt, vlis. `FB 00` adds vadr and tpy.

Services supported is an 85-bit string, so `82 0C 03 ...` (11 value octets, 3 unused bits). Bit numbers in [mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L388-L475) are as follows:

- status 0, getNameList 1, identify 2, read 4, write 5
- getVariableAccessAttributes 6, defineNamedVariableList 11, getNamedVariableListAttributes 12
- deleteNamedVariableList 13, getNamedTypeAttributes 15
- informationReport 79, conclude 83, cancel 84

The `6e 1d ...` value of capture A sets these services and bits:

- getNameList, identify, read, write, getVariableAccessAttributes
- bits 11-13 and 15
- the event enrollment services 57, 58, and 61
- informationReport, eventNotification (80), conclude, and cancel

Bit order in a BER bit string is most significant bit first, and the first content octet counts the unused bits ([X.690](https://www.itu.int/rec/T-REC-X.690-202102-I) 8.6.2).

### 2.3 Data and TypeSpecification

| Data alternative | Tag | Content |
|---|---|---|
| array / structure | `A1` / `A2` | sequence of Data |
| boolean | `83` | 1 octet |
| bit-string | `84` | unused-bit count, then bits |
| integer / unsigned | `85` / `86` | BER INTEGER octets |
| floating-point | `87` | exponent width octet, then IEEE 754 big-endian |
| real | `88` | BER REAL |
| octet-string | `89` | octets |
| visible-string | `8A` | characters |
| binary-time | `8C` | 4 or 6 octets |
| bcd / booleanArray / objId | `8D` / `8E` / `8F` | |
| mMSString | `90` | UTF-8 |
| utc-time | `91` | 8 octets (IEC 61850 addition) |

Sources are [mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L1484-L1508) and the [libiec61850 decoder](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_access_result.c#L162-L351) code.

- Floating point. Single precision is `87 05 08 xx xx xx xx`. Double precision is `87 09 0B` plus 8 octets ([encoder](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/asn1/ber_encoder.c#L336-L357), [widths](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/common/mms_value.c#L601-L668)). Capture B holds many `87 05 08` values and no `87 09 0B`.
- Bit-string padding. libiec61850 [zeroes the unused bits](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/asn1/ber_encoder.c#L137-L171) on encode and [rejects a count above 7](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_access_result.c#L248-L260).
- binary-time (TimeOfDay): 4 octets of milliseconds since midnight, optionally 2 octets of days since 1984-01-01, both big-endian ([Wireshark](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.cnf#L338-L385), [libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/common/mms_value.c#L1908-L1946)).
- utc-time: 4 octets of seconds since 1970, 3 octets of binary fraction, 1 quality octet ([Wireshark](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.cnf#L387-L420), [libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/common/mms_value.c#L822-L845) sources). TASE.2 timestamps are integers in the [Oracle ICCP data type reference](https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-cm-guide/Configuration-Manager/CMUG-Iccp-Reference.htm), not utc-time.
- visible-string is tag `8A`. Identifiers inside names use the universal VisibleString tag `1A` ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_namelist_service.c#L496)).

TypeSpecification, as in the [mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L1166-L1199) module:

- typeName `A0`
- array `A1 { 80 packed, 81 count, A2 type }`
- structure `A2 { 80 packed, A1 { 30 { 80 name, A1 type } } }`
- boolean `83`, bit-string `84` size, integer `85` width, unsigned `86` width
- octet-string `89`, visible-string `8A` size, generalized-time `8B`
- binary-time `8C`, bcd `8D`, objId `8F`

The encoding of floating-point is `A7 { 02 format-width, 02 exponent-width }` ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_var_access_service.c#L104-L110), [tags](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/TypeSpecification.c)). The Wireshark module omits floating-point from TypeSpecification, so it is not a complete grammar.

Conflict. The [Oracle reference](https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-cm-guide/Configuration-Manager/CMUG-Iccp-Reference.htm) describes `Data_Real` as format width 24 with exponent width 8. libiec61850 declares single precision as format width 32, and the wire value carries 4 octets after the exponent octet.

### 2.4 Object names, invoke IDs, and sizes

ObjectName ([mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L308-L318)): vmd-specific `80 <id>`, domain-specific `A1 { 1A <domainId>, 1A <itemId> }`, aa-specific `82 <id>`.

GetNameList ([mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L826-L845)): request is `A0 { 80 objectClass }`, `A1` scope (`80 00` VMD, `81` domain name, `82 00` association), and optional `82 continueAfter`. Response is `A0` list of identifiers and `81 moreFollows`, whose default is TRUE. libiec61850 therefore [encodes it only for a false value](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_namelist_service.c#L504-L505). Object classes include namedVariable 0, namedVariableList 2, domain 9.

Invoke ID is an Unsigned32 chosen by the requester and returned in the response or error. libiec61850 [counts up and skips 0](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L271-L285) and [matches replies against outstanding calls](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L288-L308). The negotiated outstanding limit bounds concurrency.

Maximum PDU size is the negotiated localDetail. There is no generic MMS-level segmentation of a PDU in the module (derived). COTP segments the TSDU (derived). Consequences:

- GetNameList pages with `moreFollows` and `continueAfter` ([libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_get_namelist_service.c#L446-L463)).
- An oversize Read response becomes a [confirmed error](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_read_service.c#L493-L502).
- An oversize InformationReport is [dropped](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_information_report.c#L53-L57).
- ISO New England's [OP-18 appendix](https://www.iso-ne.com/static-assets/documents/2016/11/a6_4_op18a_clean.pdf) says the maximum MMS PDU size is typically 8k bytes or more. Transpower's [2011 draft](https://static.transpower.co.nz/public/plain-page/attachments/ICCP_standard_tp.dc2902_1_Vol3_draft_5_appendix_I.pdf?VersionId=_gpiB2ZftzFk4m3uBxxpaNVAx7LXclkh) gives 1024 to 8192 for Secure ICCP. Both that draft and its [current guideline](https://static.transpower.co.nz/public/bulk-upload/documents/GL-SD-1045%20Market%20Dispatch%20Integration%20-%20ICCP%20and%20Web%20Services%20Guideline.pdf?VersionId=1TseCSWjUG_8vZgQy2GzNSIPUNK5IsWB) recommend at most 800 data items per data set.
- Capture B negotiates localDetail values from 15360 to 65531, and its largest MMS PDU is about 19 kB.

Minimum: the PDUs in 2.1, bounded recursion on Data (libiec61850 [limits depth to 25](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/server/mms_access_result.c#L361-L364)), and enforced bounds on every length. Both captures advertise the cancel service, so a responder needs at least to decode a cancel request. What reply real peers expect is unconfirmed.

## 3. ASN.1 modules and licensing

This section is not legal advice.

| Module | Where it is | License terms found |
|---|---|---|
| ISO 9506-1/-2 (MMS) | Paid standard. The [9506-2:2000 preview](https://cdn.standards.iteh.ai/samples/28061/b3ffab27372644ccaf1442fd62718f4e/ISO-9506-2-2000.pdf) says machine-readable modules come from the SC 4 Secretariat at a NEMA address that did not answer | The preview states that all rights are reserved and reproduction needs written permission. No open license found |
| ISO Standards Maintenance Portal | [standards.iso.org](https://standards.iso.org/) | Use of electronic inserts is permitted only unmodified and for the purposes of their standard. The `iso` and `iso-iec` listings showed no 9506, 8650, or 8823 folder |
| Presentation (X.226 \| ISO 8823-1), ACSE (X.227 \| ISO 8650-1) | Free [X.226](https://www.itu.int/rec/T-REC-X.226-199407-I) and [X.227](https://www.itu.int/rec/T-REC-X.227-199504-I) PDFs, and [ITU-T ASN.1 module page for ACSE](https://www.itu.int/ITU-T/formal-language/itu-t/x/x227/1995/ACSE-1.html) | The PDFs reserve all rights in the publication. The [ITU-T Software Copyright Guidelines 2.1.1](https://www.itu.int/ITU-T/dbase/copyright/softguidelines.pdf) section 2.2 say ASN.1 is treated like text. They say implementers can use it free of the submitter's copyright assertion, and ITU keeps its rights in the Recommendation as a document. No GPL-compatible redistribution license found |
| Wireshark `mms.asn` | [mms.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L1-L11) | Header cites SISCO as origin. The file has no license or permission statement. The surrounding [dissector code](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/packet-mms-template.c) is GPL-2.0-or-later |
| Wireshark `acse.asn`, `ISO8823-PRESENTATION.asn` | [acse.asn](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/acse/acse.asn#L1-L7), [pres](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/pres/ISO8823-PRESENTATION.asn#L1) | Headers cite ITU-T, with no separate license line |
| libiec61850 | GPLv3 ([COPYING](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/COPYING)) | The repository ships only a GOOSE `.asn`. Its MMS code is [asn1c output from `mms-extended.asn`](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/asn1c/MmsPdu.h#L1-L6), which is not in the tree |
| IEC 62351-4 modules | [IEC 62351-4:2018 preview](https://cdn.standards.iteh.ai/samples/22022/a85dae220aed4df7a3b97706f65a0dcf/IEC-62351-4-2018.pdf) | The preview says its ASN.1 and XSD are "Code Components" under [IEC licensing conditions](https://www.iec.ch/CCv1), which were not retrieved |

Answer: whether a GPLv3 project is allowed to include the MMS module is unconfirmed. Nothing found grants it. Wireshark's inclusion of a copy is practice, not evidence of permission.

opinion: Do not commit any `.asn` file or generated output derived from ISO, Wireshark, or IEC modules. Hand-write the codec types from tag numbers and field layouts, cite the sources, and test the codec types against captures and peer stacks. Ask a lawyer or ISO (<copyright@iso.org>) before adding a module file.

## 4. Addressing parameters

| Parameter | Layer and field | Size limit | Typical values |
|---|---|---|---|
| T-selector | COTP `C1`/`C2` | not set by [X.224](https://www.itu.int/rec/T-REC-X.224-199511-I), libiec61850 [4 octets](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/inc/iso_connection_parameters.h#L136-L139), Oracle [2 or 4](https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-cm-guide/G39143.pdf) | `00 01` |
| S-selector | Session PI 51/52 | [16 octets](https://www.itu.int/rec/T-REC-X.225-199511-I) | `00 01` |
| P-selector | CP `81`/`82`, CPA `83` | OCTET STRING in [X.226](https://www.itu.int/rec/T-REC-X.226-199407-I), libiec61850 [16](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/inc/iso_connection_parameters.h#L156-L159), Oracle 2 or 4 | `00 00 00 01` |
| AP-title | ACSE `A2`/`A6`/`A4` | OID (form 2) | see below |
| AE-qualifier | ACSE `A3`/`A7`/`A5` | INTEGER, and Oracle and Transpower say [32-bit signed](https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-cm-guide/G39143.pdf) | `1`, `2`, `12`, `101` |
| AP and AE invocation ids | ACSE | INTEGER | Not sent by [libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L735-L782) or in either capture |

Values from documents:

| Source | TSEL | SSEL | PSEL | AP-title | AE-qualifier |
|---|---|---|---|---|---|
| [libiec61850 client defaults](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_mms/client/mms_client_connection.c#L1686-L1693) | `00 01` | `00 01` | `00 00 00 01` | local `1.1.1.999`, remote `1.1.1.999.1` | 12 |
| [Oracle Live Energy Connect tutorial](https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-cm-guide/Configuration-Manager/CMUG-Creating-Iccp-Client.htm) | `00 01` / `00 02` | `00 01` / `00 02` | `00 00 00 01` / `00 00 00 02` | `2 16 3826 86 67 67 65 49 73` | 101 / 202 |
| [PNNL Secure ICCP report, 2017, SISCO stack](https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-26729.pdf) | `00 01` | `00 01` | `00 00 00 01` | `2 16 3826 84 69 77 83 49 73` | 1 or 2 |
| [Transpower ICCP guideline](https://static.transpower.co.nz/public/bulk-upload/documents/GL-SD-1045%20Market%20Dispatch%20Integration%20-%20ICCP%20and%20Web%20Services%20Guideline.pdf?VersionId=1TseCSWjUG_8vZgQy2GzNSIPUNK5IsWB) | `00 01` | `00 01` | `00 00 00 01` | `1 1 1 1` style | 1 |
| Capture A | `00 01` / `00 02` | `00 01` / `00 02` | `00 00 00 01` / `00 00 00 02` | `1.1.1`, `1.1.2` | 1, 2 |

- North American AP-title convention. ISO New England's [OP-18 appendix](https://www.iso-ne.com/static-assets/documents/2016/11/a6_4_op18a_clean.pdf) sets nine arcs: 2, 16, 3826, four ASCII codes for the node, one for the node number, and 73 for ICCP. It notes that some vendors give no interface for AP-titles, so users edit a directory file.
- Entry format pitfall. Oracle's tutorial shows an [ASCII TSEL field](https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-cm-guide/Configuration-Manager/CMUG-Creating-Iccp-Client.htm) in which typing `00 01` yields the octets `30 30 20 30 31`. Take selectors as explicit hex in the API (derived).
- SISCO's public [AX-S4 ICCP product sheet](https://www.sisconet.com/products/ax-s4-iccp/sisco-ax-s4-iccp-product-sheet.pdf) gives no addressing values. A SISCO user guide was not retrieved.
- Two archived LiveData documents exist ([note 14](14-more-industry-sources.md), E6 and E7). Note 14 records no addressing values from them.

## 5. Secure ICCP

### 5.1 Standards, editions, years

| Standard | Edition | Content |
|---|---|---|
| [IEC 62351-3:2023](https://webstore.iec.ch/en/publication/68410) | 2.0, 2023-06, stability date 2026 | TLS profile for TCP/IP protocols, TLS 1.2 and 1.3. Replaces the 2014 edition and amendments of 2018 and 2020 |
| [IEC 62351-4:2018+AMD1:2020](https://webstore.iec.ch/en/publication/67350) | 1.1, 2020-07, stability date 2026 | Transport and application security for MMS and derivatives |
| IEC TS 62351-4:2007 | superseded | The T-profile and A-profile that ICCP deployments use. The [2018 preview](https://cdn.standards.iteh.ai/samples/22022/a85dae220aed4df7a3b97706f65a0dcf/IEC-62351-4-2018.pdf) says ICCP implementations depend on it |
| [IEC TS 62351-100-4:2023](https://cdn.standards.iteh.ai/samples/102271/1266d400f7644ae99685fee2e672e3db/IEC-TS-62351-100-4-2023.pdf) | 1.0 | Conformance testing for part 4 |

The two webstore pages list no newer edition or amendment.

### 5.2 TLS profile (IEC 62351-3) and port

- The [2023 preview](https://cdn.standards.iteh.ai/samples/105100/b7a344cdd98f47e4a67e4a94e9df50b5/IEC-62351-3-2023.pdf) says the edition fully profiles TLS, so a referencing standard only has to give the port. It defines security events, CRL and OCSP handling, session resumption, and renegotiation for TLS 1.2, and key update for TLS 1.3. Its clause text on cipher suites is not in the preview.
- Renegotiation in the previous edition. The [2020 amendment preview](https://cdn.standards.iteh.ai/samples/102867/3e630eb110e3415da5feff03c5450f6e/IEC-62351-3-2014-AMD2-2020.pdf) requires resumption interval < renegotiation interval <= 24 h. It marks both as mandatory at least every 24 h. It also mentions renegotiation every 12 h with resumption every 2 h. These are Ed. 1 rules. The Ed. 2 values are unconfirmed.
- Port 3782 is registered with [IANA](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=3782) as "Secure ISO TP0 port" (2003). libiec61850 [uses 102 and 3782](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_server/iso_server.c#L48-L49), and so does [Oracle](https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-security-guide/Security-Guide/SG-Protocol-Considerations.htm). TLS wraps the whole TPKT stream ([code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_cotp/cotp.c#L166-L177)).
- Cipher suites. The 62351-4:2018 preview does not show them. libiec61850 [labels as mandatory under 62351-4:2018](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/hal/tls/mbedtls3/tls_mbedtls.c#L940-L945) these suites: `TLS_RSA_WITH_AES_128_CBC_SHA256`, `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256`, and `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. It labels [as mandatory under 62351-3:2023](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/hal/tls/mbedtls3/tls_mbedtls.c#L956-L966) the TLS 1.3 suites AES-128-GCM, AES-256-GCM, and AES-128-CCM. Both statements are second-hand.
- Conflict. A [review paper](https://vuir.vu.edu.au/41538/1/Taha_trans_jour.pdf) says 62351-4:2018 requires `TLS_DH_DSS_WITH_AES_256_SHA` at minimum for compatibility mode and `TLS_RSA_WITH_AES_128_CBC_SHA256` for native mode. [go-iec61850](https://github.com/dscsystems/go-iec61850/blob/1685d9c705ae40b3fc766c7618a3ebf37dcc822d/README.md#L58-L60) says native mode mandates `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256`. The standard's own table is unconfirmed.

### 5.3 Application-layer security (IEC 62351-4)

Two different things share the name.

A-profile (the 2007 mechanism, "compatibility mode" since 2018). Peer authentication in ACSE only. It encrypts nothing and runs over TLS. The following comes from one open-source implementation, [go-iec61850](https://github.com/dscsystems/go-iec61850/blob/1685d9c705ae40b3fc766c7618a3ebf37dcc822d/iec62351/aprofile/aprofile.go#L1-L45) (second-hand):

- The AARQ and AARE carry `sender-acse-requirements`, `mechanism-name`, and the authentication value (`AC` in AARQ, `AA` in AARE).
- The value is the `external` alternative (`A2`) holding `MMS-Authentication-value ::= certificate-based [0] { certificate, time (GeneralizedTime), signature }` ([encoding](https://github.com/dscsystems/go-iec61850/blob/1685d9c705ae40b3fc766c7618a3ebf37dcc822d/iec62351/aprofile/aprofile.go#L75-L115)).
- The signature is RSASSA-PKCS1-v1_5 with SHA-256 over the time string's content octets.
- The receiver allows 10 minutes of clock skew and rejects a repeated time from the same certificate.
- The code gives the mechanism name as `1.0.62351.4.3.1` and a legacy value `1.0.840.0.1.0.1.1` sent by some 2007 implementations. The same project's [guide](https://github.com/dscsystems/go-iec61850/blob/1685d9c705ae40b3fc766c7618a3ebf37dcc822d/docs/iec62351-4-implementation-guide.md#L183-L184) lists only the legacy value as the A-profile name, so its two documents disagree. Its author [reports](https://github.com/dscsystems/go-iec61850/pull/20) that interoperability with a Triangle MicroWorks gateway did not yet work as of 2026-10-12.

ICCP products call their application authentication MACE (MMS Application Certificate Exchange). [Transpower](https://static.transpower.co.nz/public/bulk-upload/documents/GL-SD-1045%20Market%20Dispatch%20Integration%20-%20ICCP%20and%20Web%20Services%20Guideline.pdf?VersionId=1TseCSWjUG_8vZgQy2GzNSIPUNK5IsWB) requires Secure ICCP with two independent parts, MACE for application authentication and SSL/TLS with mutual certificates for transport. [PNNL](https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-26729.pdf), using a SISCO stack, reports that each server needs separate certificate pairs for MACE and for TLS. Whether MACE is wire-compatible with the A-profile above is unconfirmed.

Password authentication is a different, older option in libiec61850: mechanism `2.2.3.1` with the password as `charstring` ([code](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L784-L805)). It is not certificate security.

Native mode (2018). End-to-end security covers both handshake and data transfer. It uses shared key management, optional application-layer encryption, and zero or more intermediaries ([preview](https://cdn.standards.iteh.ai/samples/22022/a85dae220aed4df7a3b97706f65a0dcf/IEC-62351-4-2018.pdf), clause 1.1 and contents). It defines new session, presentation, and ACSE mappings (clause 15). Its wire format is in the paid text. No evidence was found of ICCP products or deployments that use it.

### 5.4 What deployments and libraries support

| Product or library | Support |
|---|---|
| [SISCO AX-S4 ICCP](https://www.sisconet.com/products/ax-s4-iccp/sisco-ax-s4-iccp-product-sheet.pdf) | Optional add-on: TLS through OpenSSL with periodic key renegotiation, 1024 or 2048-bit certificates, application authentication "per IEC 62351-4", secure and plain associations at the same time |
| [Oracle Live Energy Connect](https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-security-guide/Security-Guide/SG-Protocol-Considerations.htm) | "ICCP tunneled via TLS, with some additional protocol message signing", port 3782. A [security flag](https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-cm-guide/Configuration-Manager/CMUG-Iccp-Reference.htm) makes the product examine certificates at the ACSE level |
| [libtase2](https://support.mz-automation.de/doc/libtase2/manual/latest/tase2_developer_guide.html) | TLS per IEC 62351-3/4 and application authentication since 2.4.0. The guide names "IEC TS 62351-3:2007" for the latter, which looks like an error for part 4 |
| [libiec61850](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/hal/inc/tls_config.h) | TLS through mbedTLS 2.28 or 3.6, or OpenSSL 3.5 (see the [README](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/README.md#L87-L101) file). [Defaults](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/hal/tls/mbedtls3/tls_mbedtls.c#L898-L926): client certificate required, minimum TLS 1.2, renegotiation off until configured, resumption 6 h. ACSE passes the [TLS peer certificate to the authenticator](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/src/mms/iso_acse/acse.c#L82-L115). There is no A-profile signature |

Deployment reality. PNNL ([2017](https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-26729.pdf)) states that Secure ICCP is rarely implemented and that links are more often protected by VPNs. PNNL's [RADIANCE report](https://www.osti.gov/servlets/purl/1999671) says most North American control center links use site-to-site IPsec instead, and that per-connection certificates proved cumbersome. PNNL also reports that the stack it used can be configured to fall back to an unsecured connection.

Rust implications. rustls 0.23 [lists as non-features](https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html) renegotiation, discrete-log Diffie-Hellman, and suites without forward secrecy. It therefore cannot offer `TLS_RSA_WITH_AES_128_CBC_SHA256` or the DHE suite, and cannot meet a TLS 1.2 renegotiation requirement (derived). OpenSSL 3 is [Apache-2.0](https://openssl-library.org/source/license/), which the FSF lists as [compatible with GPLv3](https://www.gnu.org/licenses/license-list.html#apache2).

opinion: Make the TLS backend pluggable. Offer rustls for TLS 1.3 and ECDHE TLS 1.2, and OpenSSL for Secure ICCP interoperability. Never fall back to plaintext silently. Put application authentication behind a hook that sees the raw ACSE authentication value and the TLS peer certificate.

### 5.5 NERC and DOE guidance

- [CIP-012-2](https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-012-2.pdf) requires a documented plan to protect confidentiality, integrity, and availability of Real-time Assessment and monitoring data between Control Centers. It gives encryption as an example method and names neither ICCP, TLS, nor IEC 62351. Its effective date is set by an implementation plan. A date of July 1, 2026 is reported (second-hand, unconfirmed).
- The [CIP-012-1 implementation guidance](https://www.nerc.com/globalassets/programs/compliance/compliance-guidance/implementation/cip-012-1-communications-between-control-centers-2016-02-sdt.pdf) shows IPsec VPNs for links that carry ICCP, and also allows application-layer SSL/TLS.
- A [ReliabilityFirst article](https://www.rfirst.org/wp-content/uploads/2023/09/39-2020-07b-CIP-012-1-In-Depth.pdf) (2020) describes ICCP as unencrypted by default, describes Secure ICCP, and points to the PNNL report.
- DOE lab work: [Sandia SAND2007-3345](https://www.energy.gov/sites/prod/files/oeprod/DocumentsandMedia/19-Secure_ICCP_Integration.pdf) (2007) and the PNNL reports above. No DOE or CISA document that recommends a specific ICCP security configuration was found.

## 6. Public test material

| Material | Content | License |
|---|---|---|
| [Wireshark `mms.pcap.gz`](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/mms.pcap.gz) | ICCP-style MMS association and reports (capture A). Listed on the [SampleCaptures wiki](https://wiki.wireshark.org/SampleCaptures) as MMS traffic | GNU GPL with no version stated, from the license page of the wiki. Whether it covers captures is unconfirmed ([note 09](09-traffic-captures.md)) |
| [Wireshark `COTP_Example.pcapng.gz`](https://wiki.wireshark.org/uploads/fce52472307ec7a4538651186f0b05ca/COTP_Example.pcapng.gz) | COTP over RFC 1006, per the wiki description | GNU GPL with no version stated, from the license page of the wiki. Whether it covers captures is unconfirmed ([note 09](09-traffic-captures.md)) |
| [iccp_with_switchover_anon.pcap](https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84fa012146d4d1c51680b07ae91539820e44/pcaps/iccp_with_switchover_anon.pcap) | Real ICCP traffic with anonymized IPs: CR/CC/DR, segmentation, InformationReports, switchover (capture B) | Repository is [GPL-2.0-or-later](https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84fa012146d4d1c51680b07ae91539820e44/README.md#L899-L901). Variable names look like real utility names despite IP anonymization. Local reference for wire structure only: copy no part of it, and download it in no test ([decision Z1](../decisions.md)) |
| [Synthetic ICCP captures](https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84fa012146d4d1c51680b07ae91539820e44/pcaps/generated) | Generated traffic with a [generator script](https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84fa012146d4d1c51680b07ae91539820e44/scripts/gen-iccp-pcap.py) | GPL-2.0-or-later |
| [MITM datasets for Modbus and MMS](https://zenodo.org/record/8375657) | IEC 61850-oriented, presence of raw pcaps unconfirmed | CC BY 4.0 |
| [SANDI-2024 substation dataset](https://zenodo.org/records/14096593) | Raw IEC 61850 and 104 pcaps, MMS content unconfirmed | CC BY-NC-SA 4.0 (non-commercial) |
| [automayt/ICS-pcap](https://github.com/automayt/ICS-pcap/tree/13b7ae335529146b40535c2d7aa756886040d8ad) | ICS pcap collection. No file named for ICCP or MMS found | No license file found |

No public capture of Secure ICCP, of an A-profile AARQ, or of a session REFUSE, FINISH, or ABORT from an ICCP product was found. libiec61850 also has a [fuzz directory](https://github.com/mz-automation/libiec61850/blob/852d5ec6b7b434e9c7ddd1869a1959482cbe41a8/fuzz).

Capture A is a committed test fixture ([decision B13](../decisions.md)). Do not commit capture B, and do not download it in a test (decision Z1). Tests run offline.

## Not retrieved

| Source | URL | Why |
|---|---|---|
| ISO customer license agreement | <https://www.iso.org/terms-conditions-licence-agreement.html> | HTTP 403 |
| IEC Code Components license | <https://www.iec.ch/CCv1> | HTTP 403 |
| ISO 9506 module download | <http://forums.nema.org:8080/~iso_tc184_sc5> | connection timed out |
| SISCO MMS abstract syntax file | <http://www.sisconet.com/wp-content/uploads/2016/03/mms_abstract_syntax.txt> | connection failed |
| SISCO AX-S4 ICCP user guide | <https://pdfcoffee.com/usergdaxs4iccp142095pdf-pdf-free.html> | unofficial upload, not opened |
| Ipesoft D2000 ICCP page | <https://doc.ipesoft.com/pages/viewpage.action?pageId=17282639> | redirects to an unrelated page |
| OID registry entry 1.0.9506.1 | <http://oid-info.com/get/1.0.9506.1> | HTTP 502 |
| IEC 60870-6-702 (TASE.2 application profile) | <https://webstore.iec.ch> | paid, only the preview of the 2014 edition was read ([note 01](01-tase2-application-layer.md)) |
| Full text of ISO 9506-1/-2, IEC 62351-3, IEC 62351-4 | iso.org, webstore.iec.ch | paid, only previews read |

## Sources

| Title | Publisher | Year | URL | Type |
|---|---|---|---|---|
| RFC 1006, ISO Transport Service on top of the TCP | IETF | 1987 | <https://www.rfc-editor.org/rfc/rfc1006> | primary |
| RFC 2126, ISO Transport Service on top of TCP (ITOT) | IETF | 1997 | <https://www.rfc-editor.org/rfc/rfc2126> | primary |
| Service Name and Port Number Registry | IANA | current | <https://www.iana.org/assignments/service-names-port-numbers> | primary |
| X.224, connection-mode transport protocol | ITU-T | 1995 | <https://www.itu.int/rec/T-REC-X.224-199511-I> | primary |
| X.225, connection-oriented session protocol | ITU-T | 1995 | <https://www.itu.int/rec/T-REC-X.225-199511-I> | primary |
| X.226, connection-oriented presentation protocol | ITU-T | 1994 | <https://www.itu.int/rec/T-REC-X.226-199407-I> | primary |
| X.227, connection-oriented ACSE protocol | ITU-T | 1995 | <https://www.itu.int/rec/T-REC-X.227-199504-I> | primary |
| X.690, BER, CER, and DER | ITU-T | 2021 | <https://www.itu.int/rec/T-REC-X.690-202102-I> | primary |
| Software Copyright Guidelines 2.1.1 | ITU-T | 2005 | <https://www.itu.int/ITU-T/dbase/copyright/softguidelines.pdf> | primary |
| ISO 9506-2 preview | ISO, via iTeh | 2000 | <https://cdn.standards.iteh.ai/samples/28061/b3ffab27372644ccaf1442fd62718f4e/ISO-9506-2-2000.pdf> | primary (preview) |
| Standards Maintenance Portal | ISO | current | <https://standards.iso.org/> | primary |
| IEC 62351-3 webstore page and preview | IEC | 2023 | <https://webstore.iec.ch/en/publication/68410> and <https://cdn.standards.iteh.ai/samples/105100/b7a344cdd98f47e4a67e4a94e9df50b5/IEC-62351-3-2023.pdf> | primary (preview) |
| IEC 62351-3 AMD2 preview | IEC | 2020 | <https://cdn.standards.iteh.ai/samples/102867/3e630eb110e3415da5feff03c5450f6e/IEC-62351-3-2014-AMD2-2020.pdf> | primary (preview) |
| IEC 62351-4 webstore page and preview | IEC | 2018, 2020 | <https://webstore.iec.ch/en/publication/67350> and <https://cdn.standards.iteh.ai/samples/22022/a85dae220aed4df7a3b97706f65a0dcf/IEC-62351-4-2018.pdf> | primary (preview) |
| IEC TS 62351-100-4 preview | IEC | 2023 | <https://cdn.standards.iteh.ai/samples/102271/1266d400f7644ae99685fee2e672e3db/IEC-TS-62351-100-4-2023.pdf> | primary (preview) |
| libiec61850, commit 852d5ec | MZ Automation | 2026 | <https://github.com/mz-automation/libiec61850> | primary for its own behavior |
| Wireshark, commit 9872f11 | Wireshark Foundation | 2026 | <https://github.com/wireshark/wireshark> | primary for its own behavior |
| libtase2 developer guide 2.4 | MZ Automation | 2025 | <https://support.mz-automation.de/doc/libtase2/manual/latest/tase2_developer_guide.html> | primary (vendor) |
| AX-S4 ICCP product sheet | SISCO | 2026 | <https://www.sisconet.com/products/ax-s4-iccp/sisco-ax-s4-iccp-product-sheet.pdf> | primary (vendor) |
| Live Energy Connect tutorial, references, security guide | Oracle | current | <https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-cm-guide/Configuration-Manager/CMUG-Creating-Iccp-Client.htm>, <https://docs.oracle.com/en/industries/utilities/live-energy-connect/lec-cm-guide/Configuration-Manager/CMUG-Iccp-Reference.htm>, <https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-cm-guide/G39143.pdf>, <https://docs.oracle.com/en/industries/utilities/live-energy-connect/72000/lec-security-guide/Security-Guide/SG-Protocol-Considerations.htm> | primary (vendor) |
| ICCP and Web Services Guideline GL-SD-1045 V4 | Transpower NZ | 2026 | <https://static.transpower.co.nz/public/bulk-upload/documents/GL-SD-1045%20Market%20Dispatch%20Integration%20-%20ICCP%20and%20Web%20Services%20Guideline.pdf?VersionId=1TseCSWjUG_8vZgQy2GzNSIPUNK5IsWB> | primary (operator) |
| TP.DC 29.02 volume 3, appendix I, draft 5 | Transpower NZ | 2011 | <https://static.transpower.co.nz/public/plain-page/attachments/ICCP_standard_tp.dc2902_1_Vol3_draft_5_appendix_I.pdf?VersionId=_gpiB2ZftzFk4m3uBxxpaNVAx7LXclkh> | primary (operator) |
| OP-18 appendix A, ICCP node requirements | ISO New England | draft revision 7 | <https://www.iso-ne.com/static-assets/documents/2016/11/a6_4_op18a_clean.pdf> | primary (operator) |
| Secure ICCP Final Report, PNNL-26729 | PNNL | 2017 | <https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-26729.pdf> | primary (deployment study) |
| RADIANCE report, PNNL-29313 | PNNL | not confirmed | <https://www.osti.gov/servlets/purl/1999671> | primary (study) |
| Secure ICCP Integration Considerations, SAND2007-3345 | Sandia | 2007 | <https://www.energy.gov/sites/prod/files/oeprod/DocumentsandMedia/19-Secure_ICCP_Integration.pdf> | primary (study) |
| CIP-012-2 | NERC | see text | <https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-012-2.pdf> | primary |
| CIP-012-1 implementation guidance | NERC | 2020 | <https://www.nerc.com/globalassets/programs/compliance/compliance-guidance/implementation/cip-012-1-communications-between-control-centers-2016-02-sdt.pdf> | primary |
| CIP-012-1 In-Depth, The Lighthouse | ReliabilityFirst | 2020 | <https://www.rfirst.org/wp-content/uploads/2023/09/39-2020-07b-CIP-012-1-In-Depth.pdf> | primary (regional entity) |
| Review of IEC 62351 for IEC 61850 messages | Victoria University | not confirmed | <https://vuir.vu.edu.au/41538/1/Taha_trans_jour.pdf> | secondary |
| go-iec61850, commit 1685d9c | dscsystems | 2026 | <https://github.com/dscsystems/go-iec61850/blob/1685d9c705ae40b3fc766c7618a3ebf37dcc822d> | secondary for the standards |
| cB-Sigma/iec61850, commit f121ba3 | cB-Sigma | 2026 | <https://github.com/cB-Sigma/iec61850/blob/f121ba3464665ea06a0e7f7bc81316beb7312dd2> | secondary for the standards |
| telcon-tase2, commit c84e119 | J. Fietz | 2026 | <https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5> | secondary for the standards |
| wireshark-iccp-dissector, commit 332a84f | chaugan | 2026 | <https://github.com/chaugan/wireshark-iccp-dissector/blob/332a84fa012146d4d1c51680b07ae91539820e44> | primary for its captures |
| rustls manual, features (0.23.49) | rustls | 2026 | <https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html> | primary |
| License list and OpenSSL license | FSF and OpenSSL | current | <https://www.gnu.org/licenses/license-list.html>, <https://openssl-library.org/source/license/> | primary |

## Open questions

- Q1. Is the project allowed to include any ISO 9506 ASN.1 text? Who decides, and is an ISO inquiry wanted? Settled by [decision D11](../decisions.md): no `.asn` file enters the repository.
- Q2. What is application context `1.0.9506.1.1`, and does IEC 60870-6-702 require it, `.2.3`, or either?
- Q3. Does any target peer require Secure ICCP, and with which product and version? Is MACE/A-profile interoperability in scope for the first release? [Decision L1](../decisions.md) settles the scope of MACE: it ships only with enough public evidence.
- Q4. What exact cipher suites, renegotiation intervals, and session limits do IEC 62351-3:2023 and 62351-4:2018+AMD1 require? This needs the paid texts.
- Q5. What is the exact A-profile encoding that SISCO sends (mechanism name, time precision, user data 193 or 194)? This needs a capture from a SISCO peer.
- Q6. Which TPDU size do real peers accept above 2048, given the X.224 and RFC conflict?
- Q7. Which OSI and MMS behaviors does the required TASE.2 conformance block set add (for example Cancel, Status, event services named in the captured service bits)?
- Q8. Can the project get a peer for interoperability tests (libtase2 evaluation, a vendor stack, or a utility test system)?
