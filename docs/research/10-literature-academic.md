# ICCP / TASE.2: academic and laboratory literature

Status of the facts: as of 2026-12-22.

This note adds academic papers, theses, and laboratory reports to notes [01](01-tase2-application-layer.md) and [02](02-osi-mms-stack-and-security.md). It paraphrases its sources. Page numbers are PDF page numbers unless stated.

## Summary

The literature has little detail about encodings. None of the documents read here gives the ASN.1 types of 503 clause 8 or the Extended data types. The useful finds are these:

- A 2023 dissertation measured live ICCP traffic at a power system operator. It shows one report payload, with its layer sizes and value layout ([Ortiz Silva](#ortiz-silva-2023)).
- A PNNL report states that a set Normal Value bit means abnormal. This answers part of open question 3 of note 01 ([PNNL-32391](#pnnl-32391-2021)).
- Two university testbeds show `libtase2` message sequences for reporting and device control ([Ilgner](#ilgner-2021), [Al Homoud](#al-homoud-2025)).
- One of them shows the client writing each transfer set attribute in a separate request. Note 01 says that the client writes the whole structure.
- A 1999 paper that note 01 failed to read is readable ([Schwarz](#schwarz-1999)).
- A 2013 paper draws the select-before-operate state machine, with the effect of each tag ([Malik](#malik-2013)).

Still missing are transfer set and data type definitions, and acknowledgement and block data layouts. Also missing are information message and protection event types, and mismatch behavior. The Secure ICCP application authentication encoding is missing too.

## Open questions with new evidence

### Note 01, question 3: polarity of NormalValue and TimeStampQuality

NormalValue is answered by a secondary source. TimeStampQuality stays open.

- [PNNL-32391](#pnnl-32391-2021), section 4.2.8 (PDF pp. 33-34), derives its quality codes from IEC 60870-6-802. A set NormalValue bit (mask `0x02`) means abnormal.
- The same table gives Validity as 0x00 valid, 0x10 held, 0x20 suspect, and 0x30 not valid.
- It gives CurrentSource as 0x00 telemetered, 0x04 calculated, 0x08 entered, and 0x0C estimated.
- These masks agree with section 3.9 of note 01. They disagree with the third-party Wireshark plugin that note 01 names.
- Trust: the authors' own reading of 802. It is not the standard text.

### Note 01, question 10: names of the select-before-operate variables

The select and operate names have a second witness. The configuration variables and the tag bit order stay open.

- In [Al Homoud](#al-homoud-2025), Figure 7 (p. 6), the client selects with a Read of `Gen2_SBO` in domain `icc1`. It operates with a Write of `Gen2`.
- Figure 8 (p. 6) is a Wireshark view of the operate request. It is an MMS Write with a domain-specific name and floating-point data `08 43 2f 00 00` (175.0).
- Trust: measurement of one implementation (`libtase2`). The figure does not show the check-back ID.

### Note 01, question 16: scope of `Next_DSTransfer_Set`

This is answered only for a domain data set.

- [Ilgner](#ilgner-2021), Figure 3 (p. 5), and [Al Homoud](#al-homoud-2025), Figure 7, read `Next_DSTransfer_Set` in domain `icc1`.
- Both use `libtase2`. Neither shows a VCC data set.

## Documents

Access is `free`, `free with login`, or `paid`.

### Read

#### Ortiz Silva 2023

- Title: Real-World Insights into SCADA Traffic: A Cross-Infrastructure Network Measurement Analysis
- Author: Neil Anderson Ortiz Silva. PhD dissertation, University of California, Santa Cruz, December 2023
- URL: <https://escholarship.org/uc/item/6310x4tg>. Access: free
- Covers: captures from real grid operators. One capture is ICCP at a transmission system operator, with 14 hosts and 8.2 hours (Table 4.1, p. 30).
- Trust: measurement. The captures are not published with the dissertation.
- Protocol facts:
  - The traffic was unencrypted, on TCP port 102 (pp. 37-38).
  - Figure 7.7a (p. 80) splits one typical ICCP packet. TPKT has 4 octets, COTP 3, the two session SPDUs 2 each, presentation 15, and MMS 443.
  - That report carries 11 points. It lists each point as a vmd-specific (VCC scope) name, not as a data set name.
  - Each value is a floating-point of 5 octets (`08` plus 4) and a quality bit string `00` with no padding.
  - The capture holds these MMS types: structure, floating-point, unsigned, bit string, string, integer, and boolean (p. 87).
  - ICCP had the largest packets and the largest spread of packet sizes of all protocols in the study (pp. 79-81).
  - Endpoints send both periodic and spontaneous packets, with different configurations per partner (pp. 81-83).
  - More packets went from the operator to its partners than from the partners to the operator (p. 88).
  - No control commands were seen on ICCP, only configuration commands (pp. 89-90).
  - One partner was connected to both operator servers at the same time. One third of its data went to one server and two thirds to the other (p. 74).
- Answers: none of the open questions.
- Conflicts: none. The value layout agrees with `Data_RealQ` in note 01, and the 15 presentation octets agree with note 02.
- Related: Ortiz, Cardenas, and Wool, "SCADA World", POMACS 8(1), 2024, <https://doi.org/10.1145/3639036>. It was not retrieved.

#### PNNL-32391 2021

- Title: Universal Utility Data Exchange (UUDEX): Protocol Design, Rev. 1
- Authors: S. Neumann and others. Pacific Northwest National Laboratory, 2021
- URL: <https://www.osti.gov/servlets/purl/1839599>. Access: free
- Covers: a proposed successor to TASE.2, with a comparison.
- Trust: the authors' own description.
- Protocol facts:
  - `Data_Flags` has two unused bits, then Validity (2), CurrentSource (2), NormalValue (1), and TimeStampQuality (1). Bit 0 is the most significant (section 4.2.8).
  - TASE.2 data sets are defined in advance and ordered (section 5.1.7, p. 42).
  - Peers need external configuration that describes each exchanged value (p. 54).
  - Products come as toolkits, as parts of SCADA or EMS products, and as integration hubs (section 1).
- Answers: note 01, question 3 (NormalValue only).
- Conflicts: none with the notes.

#### Ilgner 2021

- Title: SCADA-Based Message Generator for Multi-Vendor Smart Grids: Distributed Integration and Verification of TASE.2
- Authors: Petr Ilgner, Petr Cika, Martin Stusek. Sensors 21(20), 6793, 2021
- URL: <https://doi.org/10.3390/s21206793>. Access: free (CC BY)
- Covers: a traffic generator built on the `libtase2` library 2.1.13, and load tests across four Azure regions.
- Trust: the authors' own description. The sequence figures are simplified diagrams, not packet dumps.
- Protocol facts:
  - Figure 2 (p. 5): after the MMS Initiate, the TCP listener sends Identify. The TCP connector then sends Identify too.
  - Figure 3 (p. 5), push mode: the TCP listener acts as the TASE.2 client. It reads the data set members, then reads `Next_DSTransfer_Set`.
  - It then sends 8 separate Write requests: data set, interval, integrity check, RBE, critical, buffer time, requested conditions, and status (section 2.3, p. 4).
  - Each value change then produces an unconfirmed report.
  - Figure 4 (p. 6), pull mode: a plain Read with no transfer set.
  - Table 2 (p. 11) names the library version.
  - Table 3 and section 4.3 (p. 12): average delay from a value update to the report was below 20 ms on a path with 11.7 ms round-trip time.
  - Section 4.4: one generator host can serve about 500 to 750 simultaneous clients. CPU grew about linearly with clients.
  - Section 4.5: TLS used about 25 % more bandwidth than plain TCP.
  - Conclusion: up to 700 connections, and up to 35,000 messages per second with load balancing.
- Answers: note 01, question 16, in part.
- Conflicts:
  - Note 01, section 3.5, says that the client writes the whole transfer set structure. This paper shows one Write for each attribute. The `libtase2` [client API](https://support.mz-automation.de/doc/libtase2/c/latest/group__tase2__client.html) also has one write function for each attribute, each of which writes to the server at once. A server must accept both styles. The MMS form of a single-attribute Write is unconfirmed.
  - Figure 3 shows the `Next_DSTransfer_Set` answer as a visible string. Note 01 gives an object name structure. The diagram is probably simplified (unconfirmed).
  - Section 2.2 says that a client connects to only one node at a time. Note 01 cites sources for several associations.

#### Al Homoud 2025

- Title: Analysing a multi-stage cyber threat and its impact on the power system
- Authors: Leen Al Homoud and others, Texas A&M University. IET Cyber-Physical Systems: Theory and Applications, 2025
- URL: <https://doi.org/10.1049/cps2.12107>. Access: free
- Covers: a security study. Only its testbed and normal ICCP traffic are used here.
- Trust: the authors' own description, with one Wireshark figure.
- Protocol facts:
  - The testbed uses the `libtase2` library with no TLS. The ICCP server is at the utility and the client is at the balancing authority (section 4.2.2).
  - Figure 7: Read `Next_DSTransfer_Set`, read of the data set, select by Read of `Gen2_SBO`, operate by Write of `Gen2`.
  - The server side also sends data set reports of analog values.
- Answers: note 01, questions 10 and 16, in part.
- Conflicts: none. The select and operate forms agree with section 3.11 of note 01.
- A conference version is: Al Homoud and others, "On Grid Resiliency", IEEE SmartGridComm 2023, <https://doi.org/10.1109/SmartGridComm57358.2023.10333970>. It adds no protocol detail.

#### Malik 2013

- Title: Formal Design of Communication Checkers for ICCP using UPPAAL
- Authors: Salman Malik, Robin Berthier, Rakesh Bobba, Roy Campbell, William Sanders. IEEE SmartGridComm 2013
- URL: <https://www.perform.illinois.edu/Papers/USAN_papers/13MAL02.pdf>. Access: free
- Covers: a formal model of the Block 5 device control functions. Only the protocol behavior is used here.
- Trust: the authors' reading of the standard.
- Protocol facts:
  - Device operations are Select, Operate, Set Tag, and Get Tag. Server actions are Timeout, Local Reset, Success, and Failure.
  - Figure 2 (p. 3): Select on a device that is not select-before-operate gives an error.
  - Select on a device tagged open-and-close inhibit gives an error. Otherwise the device goes from IDLE to ARMED.
  - Select on an ARMED device gives an error.
  - Operate on a device tagged open-and-close inhibit gives an error.
  - With the close-only inhibit tag, an Operate with a close or raise command gives an error.
  - In the model, an ARMED device returns to IDLE after a timeout.
- Answers: none of the open questions.
- Conflicts: none. Note 01 does not state the effect of a tag on Select and Operate.

#### Schwarz 1999

- Title: Telecontrol standard IEC 60870-6 TASE.2 globally adopted
- Author: Karlheinz Schwarz. Fieldbus Technology (FeT'99), Springer, 1999
- URL (author copy): <https://content.nettedautomation.com/n/download/tase2_1999_09_24.pdf>. Access: free
- Covers: an overview and the early deployments. Note 01 lists it as not retrieved.
- Trust: the author's own description.
- Protocol facts:
  - Parts 60870-6-1 to -4 define what the TASE.1 and TASE.2 series share (section 2).
  - TASE.2 runs over ISO transport, or over TCP/IP with RFC 1006 or RFC 1070 (section 2).
  - One connection usually carries both the client and the server role (section 2).
  - European operators chose TASE.2 over TCP/IP for their URTICA real-time network in place of ELCOM-90 and TASE.1 (section 4).
  - The planned data were voltages, powers, and switch states in real time, with optional schedules, accounts, messages, and network models (section 4).
  - An estimated 150 to 200 implementations existed in the United States in 1999 (section 5).
- Answers: none. It adds a source for the "UNCONFIRMED" row on parts 60870-6-1 and -2 in note 01, section 1.1.
- Conflicts: none.

#### SAND2007-3345, facts that the notes do not have

- Title: Secure ICCP Integration Considerations and Recommendations
- Sandia National Laboratories, 2007. Listed in notes 01 and 02
- URL: <https://www.energy.gov/sites/default/files/oeprod/DocumentsandMedia/19-Secure_ICCP_Integration.pdf>. Access: free
- Trust: laboratory study with measurements.
- Protocol facts:
  - A client can open two associations with a high and a low priority. It services the high queue first. This priority is local to the client and server, and it does not help against network congestion (section 3.1.4, p. 21).
  - The average ICCP packet was 165 octets over about 1300 packets in their test setup (section 3.7.4, p. 68).
  - Secure ICCP uses certificates twice: for TLS and for peer authentication at the MMS layer. The report recommends separate certificates for each use (section 3.5.1, p. 36).
  - TLS sessions can stay open for months. A revoked certificate then stays unnoticed until a new handshake, so the report recommends periodic renegotiation (section 3.5.3, pp. 38-39).
  - The report recommends that access rules name the certificate's distinguished name, not one certificate (section 3.5.2).
- Answers: none.
- Conflicts: none.

#### PNNL-26729, further facts

- Title: Secure ICCP Final Report. PNNL, 2017. Listed in notes 01 and 02
- URL: <https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-26729.pdf>. Access: free
- Trust: laboratory configuration record of a SISCO stack and an Alstom EMS.
- Protocol facts (Appendix B, pp. 23-26):
  - A remote partner is configured with its domain name, TASE.2 version (1996), bilateral table ID, and a maximum scan rate of 10.
  - Each link has a retry timeout of 30.
  - Each partner has two paths, to a primary and a second application reference.
  - The domain name is built from the two site names, in the order remote then local or local then remote.
  - A data set is configured with a periodic trigger, a period of 10, and all points in each report.
  - The points are REAL32 with quality, and no time stamp or COV.
  - The stack can be set to permit a fallback to an unsecured connection after a failure of the secure one (section 3.2.4).
- Answers: none.
- Conflicts: the report disagrees with itself on certificate counts. Section 3.2.3 says four per server, and section 6 says three.

#### SAND2000-0922

- Title: A Protection Profile for TASE.2
- Authors: Rolf Carlson, Cheryl Beaver. Sandia National Laboratories, 2000
- URL: <https://www.osti.gov/servlets/purl/756047>. Access: free
- Covers: security requirements in Common Criteria form. It has no encoding or service detail.
- Protocol facts: either the client utility or the server utility can open the connection (p. 7). A bilateral table governs access.
- Trust: the authors' own description.
- Answers: none. Conflicts: none.

#### Jang 2000

- Title: Implementation of Communication Protocol between Control Centers using ICCP
- Authors: Kyung-Soo Jang and others. Transactions of the Korea Information Processing Society 7(12), 2000
- URL: <https://koreascience.kr/article/JAKO200011919555383.page>. Access: free
- Covers: a Block 1 subset on an MMS library over TCP/IP, configured with SISCO stack tools. The body is in Korean and is a scan. Only the English record and pages 1, 6, and 8 were read.
- Protocol facts: association uses Initiate, Conclude, and Abort. The data set model has the special members that note 01 lists.
- Trust: the authors' own description.
- Answers: none. Conflicts: none found on the pages read.

#### Other documents with no new protocol detail

- INL/EXT-20-59466, "Cyber-Physical System Test Bed Data Sources, Communications and Controls Formulation", 2020, <https://www.osti.gov/servlets/purl/2564401> (free). It gives a short overview of TASE.2 only.
- PNNL-29313, "RADIANCE", <https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-29313.pdf> (free). Listed in note 02. It adds that ICCP configuration often takes weeks to months before production.

### Not retrieved

| Document | URL | Access and reason |
|---|---|---|
| Ericsson and Johnsson, "Examination of ELCOM-90, TASE.1, and ICCP/TASE.2 for inter-control center communication", IEEE Trans. Power Delivery 12(2), 1997. Compares profiles, functions, and operation | <https://doi.org/10.1109/61.584329> | paid |
| Robinson and others, "Development of the Intercontrol Center Communications Protocol (ICCP)", IEEE PICA 1995. The abstract, as a search listing shows it, reports a three-year EPRI project and utility demonstrations | <https://doi.org/10.1109/PICA.1995.515277> | paid |
| Kaib, "Information exchange between control centres: theory and putting into practice of TASE.2", Elektrizitaetswirtschaft 97(14), 1998 (German). The abstract says that it describes three European applications | <https://www.osti.gov/etdeweb/biblio/631704> | paid. Record only |
| Malik, "Security analysis of inter control center communication protocol using model checking", University of Illinois thesis, 2013 | <https://www.ideals.illinois.edu/items/44166> | listed as open. HTTP 403 |
| "Experimenting a real-time industrial messaging service for a power utility: TASE.2 over the real-time micro-kernel pSOS+", 2001 | <https://hal.science/hal-01124676> | listed as open. The site denied access |
| Savic, Popovic, Atlagic, Temerinac, "Implementation of TASE.2, MMS and APLI Protocols", ICEST 2008 | <http://rcvt.tu-sofia.bg/ICEST2008_164.pdf> | free. HTTP 404 over HTTPS |
| Ortiz, Cardenas, Wool, "SCADA World", POMACS 2024 | <https://doi.org/10.1145/3639036> | HTTP 403 |
| Degefa and others, "Challenges of TSO-DSO Voltage Regulation Under Real-Time Data Exchange Paradigm", 2023. A testbed with ICCP and bilateral tables, by search listing (unconfirmed) | <https://ieeexplore.ieee.org/document/10026253/> | not opened |
| da Cunha and others, "Electrical utilities control center data exchange with ICCP and CIM/XML", IEEE PES T&D Latin America 2004 | <https://doi.org/10.1109/TDC.2004.1432388> | paid |
| EPRI TR-105552, "ICCP Interoperability Test Version 5.1", 1995. A test procedure document that possibly answers several behavior questions (unconfirmed) | <https://www.osti.gov/biblio/103144> | OSTI record with no full text |
| EPRI ICCP demonstration final report, 1995 | <https://www.osti.gov/biblio/197804> | OSTI record, not opened |

### Skipped by source rule

No document that bears on the subject came from a Russian, Chinese, or Iranian site.

## Sources

| Source | URL | Date | Kind |
|---|---|---|---|
| Ortiz Silva, dissertation, UC Santa Cruz | <https://escholarship.org/uc/item/6310x4tg> | 2023-12 | measurement |
| PNNL-32391, UUDEX Protocol Design Rev. 1 | <https://www.osti.gov/servlets/purl/1839599> | 2021 | authors' description |
| Ilgner, Cika, Stusek, Sensors 21, 6793 | <https://doi.org/10.3390/s21206793> | 2021-10 | authors' description |
| Al Homoud and others, IET CPS | <https://doi.org/10.1049/cps2.12107> | 2025 | authors' description |
| Al Homoud and others, SmartGridComm 2023 | <https://doi.org/10.1109/SmartGridComm57358.2023.10333970> | 2023 | authors' description |
| Malik and others, SmartGridComm 2013 | <https://www.perform.illinois.edu/Papers/USAN_papers/13MAL02.pdf> | 2013 | authors' reading of the standard |
| Schwarz, FeT'99 | <https://content.nettedautomation.com/n/download/tase2_1999_09_24.pdf> | 1999-09 | author's description |
| SAND2007-3345 | <https://www.energy.gov/sites/default/files/oeprod/DocumentsandMedia/19-Secure_ICCP_Integration.pdf> | 2007 | laboratory study |
| PNNL-26729 | <https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-26729.pdf> | 2017 | laboratory study |
| SAND2000-0922 | <https://www.osti.gov/servlets/purl/756047> | 2000-05 | authors' description |
| Jang and others, KIPS Transactions | <https://koreascience.kr/article/JAKO200011919555383.page> | 2000-12 | authors' description |
| INL/EXT-20-59466 | <https://www.osti.gov/servlets/purl/2564401> | 2020 | laboratory report |
| PNNL-29313 | <https://pnnldoc.pnnl.gov/main/publications/external/technical_reports/PNNL-29313.pdf> | 2019 | laboratory report |
| `libtase2` client API | <https://support.mz-automation.de/doc/libtase2/c/latest/group__tase2__client.html> | read 2026-12-22 | vendor document |
