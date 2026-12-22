# ICCP / TASE.2: more academic, laboratory, and government sources

Status of the facts: as of 2026-12-22.

This note adds sources to notes [01](01-tase2-application-layer.md), [02](02-osi-mms-stack-and-security.md), and [10](10-literature-academic.md). It paraphrases its sources. Page numbers are PDF page numbers unless stated.

## Summary

- A 2001 paper from CNAM and EDF shows the 12 DS Transfer Set fields of the 1996-08 edition, with type names ([Becquet](#becquet-2001)). It confirms the field order of note 01.
- The NIST OSI implementation agreements of 1992 give limits for COTP, Session, Presentation, ASN.1, and MMS ([NIST SP 500-206](#nist-sp-500-206-1992)).
- DVGW published new editions of its TASE.2 gas profile in 2019 and 2026. Note 12 uses the 2012 edition ([DVGW](#dvgw-information-gas-nr-18-2019-and-2026)).
- One laboratory report says that a product needs the optional local detail field in the MMS Initiate request ([INL](#inlcrada-11-02-2013)).

No new source gives the ASN.1 module of 503 clause 8 or an A-profile encoding.

## Answered open questions

### Note 01, question 5: DS Transfer Set form on 1996-08

The fields after RBE are Status and then EventCodeRequested.

- [Becquet](#becquet-2001), Figure 2 (p. 11), lists 12 fields. The figure has no AllChangesReported field.
- The order is DataSetName, StartTime, Interval, TLE, BufferTime, IntegrityCheck, DSConditionsRequested, BlockData, Critical, RBE, Status, EventCodeRequested.
- Status is a boolean with 1 for enabled and 0 for disabled.
- The order agrees with section 3.5 of note 01. That section marks the Status position in the 12-field form as inferred.
- Trust: a figure by authors who cite 503 version 1996-08. It is not the standard text or a capture.

### Note 01, question 4: ASN.1 types of the transfer set

This is answered only for type names.

- [Becquet](#becquet-2001), Figure 2, gives MMS ObjectName for DataSetName and GMTBasedS for StartTime.
- Interval, TLE, BufferTime, and IntegrityCheck have type TimeIntervalS.
- DSConditionsRequested has type DSConditions with five named bits.
- EventCodeRequested has type Integer16.
- The figure does not give the width of TimeIntervalS.

### Note 01, question 15: meaning of OperatorRequest, EventCodeRequested, and StartTime

This is answered only for the plain meaning. Edge cases stay open.

- [Becquet](#becquet-2001), Table 2 (p. 10): StartTime is the time to begin periodic reporting.
- OperatorRequest is for a report that an operator at the control center requests.
- EventCodeRequested specifies an application event.

### Note 02, question 2: MMS application context name

The NIST profile uses `1.0.9506.2.3`. A system that also supports draft-standard peers accepts their context name.

- [NIST](#nist-sp-500-206-1992), Part 5, clause 13.5, names `1.0.9506.2.3` for MMS.
- Part 20, Annex A, covers peers of the draft standard (DIS 9506). Such a peer negotiates MMS version 0.
- To support such peers, a newer caller and a newer responder accept the older context name (Annex A).
- Annex B says that a draft-based implementation ignores the received context name.
- The document does not print the draft name. A link to `1.0.9506.1.1` of note 02 is unconfirmed.
- The requirement of IEC 60870-6-702 stays open.

### Note 02, question 3: use of the Secure ICCP A-profile

One 2012 workshop statement says that no A-profile deployment was known.

- [PNNL-22144](#pnnl-22144-2012), section 7.0 (p. 14), records this. It also records that T-profile security was more popular.
- Trust: participant remarks. The statement covers MMS in general, not only ICCP.
- Conflict: note 02 shows that Transpower requires MACE application authentication. The 2012 statement is older.

### Note 02, question 5: Session user data 193 or 194

The NIST profile answers this for conforming stacks. It does not say what SISCO sends.

- [NIST](#nist-sp-500-206-1992), Part 5, clause 9.3.5: a CN that proposes versions 1 and 2 holds at most 512 octets under PGI 193.
- A CN that proposes only version 2 uses PGI 193 up to 512 octets. Longer data uses PGI 194, up to 10240 octets.
- After version 2 is negotiated, PGI 193 can hold 10240 octets in all SPDUs.

### Note 02, questions 6 and 7: partial evidence only

- Question 6: the NIST class 0 profile allows TPDU sizes of 128 to 2048 only (Part 4, clause 5.2.2.1). This agrees with X.224. It says nothing about current peers.
- Question 7: a 1998 thesis lists the MMS service groups that TASE.2 uses ([Arab-Mansour](#arab-mansour-1998)). The list has no Cancel or Status entry.

## New sources

Access is `free`, `free to read but blocks automated clients`, or `paid`.

### Becquet 2001

- Title: Experimenting a Real-Time Industrial Messaging Service For A Power Utility: TASE-2 over the Real-Time Microkernel pSOS+
- Authors: Erwan Becquet, Eric Gressier-Soudan, Erwan Legrand, Georg Hellack (CNAM, EDF, GHF Automation)
- Year and language: 2001 (put on HAL in 2019), English
- URL: <https://hal.science/hal-01124676>. Access: free. Note 10 lists it as not retrieved.
- Covers: a port of a commercial TASE.2 server, blocks 1, 2, and 5, and its functional tests against a client of another vendor.
- Protocol facts:
  - Table 1 (p. 9) lists the indication point types by quality, time stamp, and COV counter.
  - Table 2 (p. 10) puts Interval, StartTime, IntervalTimeOut, and OperatorRequest in block 1, with RBE false.
  - The same table puts RBE, IntegrityCheck, TLE, BufferTime, Critical, ObjectChange, and IntegrityTimeOut in block 2, with RBE true.
  - Figure 2 (p. 11) numbers the detected condition bits 0 to 4: IntervalTimeOut, IntegrityTimeOut, ObjectChange, OperatorRequest, OtherExternalEvent.
  - The figure lists the report content: transfer set name, time stamp, detected conditions, event code, then the data values.
  - The test client of the other vendor allocated data sets and transfer sets only at the start (p. 16).
  - The authors judged that the standard did not specify access control well enough (pp. 8 and 19).
- Answers: note 01, question 5. Parts of questions 4 and 15.
- Trust: the authors' reading of the 1996 edition, plus tests of one unnamed product. No packet data.
- Conflicts: the paper calls RBE false periodic reporting and RBE true event reporting. Note 01 shows that RBE selects changed or all members.

### NIST SP 500-206 1992

- Title: Stable Implementation Agreements for Open Systems Interconnection Protocols, Version 6 Edition 1, December 1992
- Authors: OSE Implementors' Workshop, edited by Tim Boland and Brenda Gray (NIST)
- Year and language: 1992 (printed 1993), English
- URL: part 1 <https://archive.org/details/stableimplement5002bola_0>, part 2 <https://archive.org/details/stableimplement5002bola_1>. Access: free. The text copy has scan errors.
- Covers: government and industry profiles for the OSI layers, with Upper Layers in Part 5 and MMS in Part 20.
- Protocol facts, Part 4, clause 5.2.2.1 (class 0, written for use over X.25):
  - A sender states both the preferred and the existing TPDU size parameters in the CR (recommended).
  - An unlimited TSDU length is mandatory.
- Protocol facts, Part 5:
  - Presentation context identifiers are 0 to 32767. A system handles at least two contexts (clause 8.3.2).
  - A local P-selector is at most 4 octets (clause 8.3.4).
  - A receiver accepts both the `single-ASN1-type` and the `octet-aligned` forms of user data (clause 8.5).
  - Session segmenting is not necessary, and a system can refuse it (clause 9.3.2).
  - An S-selector is at most 16 octets (clause 9.3.8).
  - A receiver handles tags up to 16383 and length fields up to 5 octets (clauses 10.1 and 10.2).
  - Integers in protocol control information have at most 4 content octets (clause 10.4).
  - MMS uses the ACSE and Presentation kernels, and Session kernel plus duplex, version 2 (clause 13.5).
- Protocol facts, Part 20:
  - The local detail values set the maximum PDU size. The limit does not apply to the three Initiate PDUs (clause 7.1).
  - A receiver processes each PDU up to that size (clause 7.1).
  - For a larger PDU, it sends a Reject (`pdu-error`, `invalid-pdu`) or accepts the PDU (clause 7.1).
  - For a response that is too large, a server returns a service error with class `service` and code `other` (clause 7.1).
  - A responder accepts at most one presentation context for an MMS abstract syntax (clause 8.1.1).
  - A system proposes or offers at least 1 outstanding service (clause 8.1.1).
  - An absent `localDetailCalling` means no size limit. A present value is at least 64, and 512 is recommended (clause 8.1.1).
  - When the request has `localDetailCalling`, the response has `localDetailCalled` with an equal or lower value (clause 8.1.1).
- Answers: note 02, questions 2 and 5 in part, with evidence for question 6.
- Trust: agreed profile of a public workshop. It predates TASE.2 and is not IEC 60870-6-702.
- Conflicts:
  - Note 02 shows that libiec61850 takes P-selectors of 16 octets. The profile limit is 4. Accept longer values.
  - Note 02 shows a libiec61850 minimum of 128 for local detail. The profile minimum is 64.

### PNNL-22144 2012

- Title: IEC 61850 and IEC 62351 Cyber Security Acceleration Workshop
- Authors: Samuel Clements, Thomas Edgar, David Manz (PNNL)
- Year and language: 2012, English
- URL: <https://www.osti.gov/servlets/purl/1097341>. Access: free
- Protocol facts: section 7.0 (p. 14) records that no A-profile deployment was known. It questions whether IEC 62351-4 is needed.
- Answers: note 02, question 3, in part.
- Trust: workshop remarks, not a survey.
- Conflicts: see note 02, question 3, above.

### INL/CRADA-11-02 2013

- Title: Siemens-INL SCADA System Assessments: Spectrum Power TG and Spectrum Power 3
- Authors: Trent Taylor and others (Idaho National Laboratory)
- Year and language: 2013, English
- URL: <https://www.osti.gov/servlets/purl/1096993>. Access: free
- Covers: a product security assessment. Only one interoperability fact is used here.
- Protocol facts:
  - A tested ICCP server needs the optional local detail field in the MMS Initiate request (p. 31).
  - The report calls the field `localDetailCalled`. In MMS, the request field is `localDetailCalling`.
- Answers: none of the open questions.
- Trust: laboratory test of one product version.
- Conflicts: none. The NIST profile permits a request without the field, so a server must accept that too.

### DVGW-Information Gas Nr. 18, 2019 and 2026

- Title: Prozessdatenaustausch zwischen Leitzentralen der Gaswirtschaft auf Basis von TASE.2
- Authors: DVGW
- Year and language: July 2019 and July 2026, German
- URL: records <https://d-nb.info/1192942264> and <https://d-nb.info/1412062926>. Access: paid (no free copy is known)
- Contents pages (free): <https://d-nb.info/1192942264/04> and <https://d-nb.info/1412062926/04>
- Facts from the contents pages:
  - Annex A specifies the implementation, annex B gives typical errors, and annex C covers commissioning.
  - Both editions have sections on access protection and on deviations from the standard.
  - The 2026 edition lists Data_Real, Data_Discrete, Data_Flags, and Data_TimeStamp. It has no Data_State entry, unlike the 2012 contents.
- Answers: unconfirmed. These editions possibly update the facts that note 12 takes from the 2012 edition.
- Trust: operator association profile. Only the contents pages were read.
- Conflicts: none known.

### Arab-Mansour 1998

- Title: Conception et intégration des communications des systèmes automatisés distribués
- Author: Ikbal Arab-Mansour. Thesis, Université Henri Poincaré, Nancy
- Year and language: 1998, French
- URL: <https://hal.univ-lorraine.fr/tel-01747556>. Access: free
- Protocol facts: p. 74 says that TASE.2 uses MMS services for variables, variable lists, program invocations, operator stations, and events.
- Answers: note 02, question 7, in part.
- Trust: a short remark in a thesis on another subject.
- Conflicts: note 01 lists no TASE.2 operation that uses the MMS operator station service. Treat that item as unconfirmed.

### Sources with no new protocol detail

| Document | URL | Access | Content |
|---|---|---|---|
| Tagliavia, secure communication between SCADA control centers, Novi Sad, 2019 (Serbian) | <https://doi.org/10.24867/05TI02Tagliavia> | free | An ICCP simulator with TLS and MACE options. Its two performance figures do not agree with its stated 5 % loss |
| Vuković, "Data Integrity and Availability in Power System Communication Infrastructures", KTH, 2013 | <https://kth.diva-portal.org/smash/get/diva2:622429/FULLTEXT01> | free | Overview of TASE.2 and IEC 62351 |
| Vrdoljak and others, AGC for transmission and generation centres, Journal of Energy, 2018 | <https://hrcak.srce.hr/file/311963> | free | Names ICCP links of an Albanian operator |
| Loor Toro, functional requirements of control centers, EPN Quito, 2005 (Spanish) | <https://bibdigital.epn.edu.ec/bitstream/15000/5866/1/T2424.pdf> | free | A requirement for ICCP blocks 1, 2, 4, 5, 7, and 8 (p. 205) |
| Castori, "Architecture de systèmes dans l'environnement MMS", EPFL thesis 1501, 1996 (French) | <https://infoscience.epfl.ch/bitstreams/bcd3729d-1799-4ed1-9072-19b58c3b80d2/download> | free | MMS scheduling and events. It only names TASE.2 |
| PNNL-22511-1, conformance tool design for IEC 62351, 2013 | <https://www.osti.gov/servlets/purl/1134528> | free | A test tool for IEC 62351 parts 3, 4, and 6. Its one example test is for TLS |

## Not retrieved

| Document | URL | Access and reason |
|---|---|---|
| Castori, "Event Management with TASE.2", IASTED High Technology in the Power Industry, 1996. Cited in his EPFL thesis. It possibly covers block 7 | no URL | No online copy known |
| Ustun and Hussain, "IEC 62351-4 Security Implementations for IEC 61850 MMS Messages", IEEE Access, 2020. The abstract reports laboratory tests. It is possibly relevant to note 02, question 5 | <https://doi.org/10.1109/ACCESS.2020.3001926> | Free to read but blocks automated clients (HTTP 418) |
| Benassi, diploma thesis, University of Ljubljana, 2016 (Slovene). The abstract says that it extends a CIM platform with TASE.2 data | <https://repozitorij.uni-lj.si/IzpisGradiva.php?id=83796> | Free to read but blocks automated clients (CAPTCHA) |
| Könneke, "Entwurf eines Testbetts für Assistenzsysteme in der Netz- und Systemführung", 2023 (German). A link to TASE.2 is unconfirmed | <https://doi.org/10.25673/101742> | Free to read but blocks automated clients |
| Cunha Júnior, CIM/XML data exchange between control centers, USP dissertation, 2005 (Portuguese) | <https://teses.usp.br/teses/disponiveis/3/3143/tde-20082005-184734/publico/dissertacao.pdf> | The site did not answer |
| Becker and others, "Open communication platforms for telecontrol applications: benefits from the new standard IEC 60870-6 TASE.2 (ICCP)", VDE, 1999 | ISBN 978-3-8007-2467-3 | paid |
| Mohan and others, "Self healing ICCP", IEEE ISGT Asia, 2013. The abstract describes software agents that manage ICCP logical ports | <https://doi.org/10.1109/ISGT-Asia.2013.6698731> | paid |
| Nugraha and others, AGC over ICCP in Kalimantan, 2020. The abstract has no protocol detail | <https://doi.org/10.1109/ICT-PEP50916.2020.9249891> | paid |
| Chowdhury and others, securing MMS in legacy systems, ETFA 2014. The abstract reports a TLS profile and its memory cost | <https://doi.org/10.1109/ETFA.2014.7005355> | paid |

Status changes for documents in note 10:

- EPRI TR-105552: EPRI permits the download only for companies that bought rights.
- Malik thesis of 2013: the University of Illinois and CORE copies both answer HTTP 403 to automated clients.
- Savic and others, ICEST 2008: the TU Sofia file still answers HTTP 404.
- Degefa and others, 2023: the IEEE, TechRxiv, and Norwegian archive copies all refuse automated clients.

### Skipped by source rule

- "Comparison of IEC61850 with IEC60870-6 (TASE.2)", 2001, on CQVIP, and two records on CNKI (China).
- "An Improved Security Scheme for IEC 61850 MMS Messages", a journal with a publisher in China.
- "Research and Application of Substation Safety Communication Based on MMS Alternative Protocol", 2021. Its origin in China is unconfirmed.
- Theses of SPbPU and a paper in a Russian journal that mention IEC 60870-6.

## Sources

| Source | URL | Date | Kind |
|---|---|---|---|
| Becquet and others, TASE.2 over pSOS+ | <https://hal.science/hal-01124676> | 2001 | authors' description and tests |
| NIST SP 500-206, part 1 | <https://archive.org/details/stableimplement5002bola_0> | 1992-12 | government profile |
| NIST SP 500-206, part 2 | <https://archive.org/details/stableimplement5002bola_1> | 1992-12 | government profile |
| PNNL-22144 | <https://www.osti.gov/servlets/purl/1097341> | 2012-04 | laboratory report |
| INL/CRADA-11-02 | <https://www.osti.gov/servlets/purl/1096993> | 2013-10 | laboratory report |
| DVGW-Information Gas Nr. 18, 2019 contents | <https://d-nb.info/1192942264/04> | 2019-07 | national library record |
| DVGW-Information Gas Nr. 18, 2026 contents | <https://d-nb.info/1412062926/04> | 2026-07 | national library record |
| Arab-Mansour, thesis | <https://hal.univ-lorraine.fr/tel-01747556> | 1998-12 | thesis |
| Tagliavia, Novi Sad | <https://doi.org/10.24867/05TI02Tagliavia> | 2019 | authors' description |
| Vuković, KTH | <https://kth.diva-portal.org/smash/get/diva2:622429/FULLTEXT01> | 2013 | thesis |
| Vrdoljak and others | <https://hrcak.srce.hr/file/311963> | 2018 | authors' description |
| Loor Toro, EPN | <https://bibdigital.epn.edu.ec/bitstream/15000/5866/1/T2424.pdf> | 2005-06 | thesis |
| Castori, EPFL thesis | <https://infoscience.epfl.ch/bitstreams/bcd3729d-1799-4ed1-9072-19b58c3b80d2/download> | 1996 | thesis |
| PNNL-22511-1 | <https://www.osti.gov/servlets/purl/1134528> | 2013-05 | laboratory report |
