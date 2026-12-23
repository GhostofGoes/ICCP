# Evidence register

This register holds the wire facts that the project implements, with a status and the sources for each one (decision Q1). The section [Evidence](design.md#evidence) of the design defines it. The register has the facts of [milestone 1](plans/milestone-1-codec-and-lower-layers.md): the BER codec, the five layers below MMS, and the dissector. It also has the facts of [part A of milestone 2](plans/milestone-2a-mms-codec.md), which is the MMS codec.

## Statuses

| Status | Meaning |
|---|---|
| `Confirmed` | A capture of a real product shows the fact, or two independent sources agree |
| `Unverified` | One source supports the fact |
| `Conflicting` | Sources disagree |
| `From a draft` | A 1996 draft of the standard supports the fact, and no other source does. The published text can differ |

## How to read the tables

- The status is about the fact in the row, and not about the rule of a decoder.
- The column Sources lists the main sources of the fact in the research notes, with the clause of a standard.
- The text of a standard counts as one source. A fact that only a standard supports is therefore `Unverified`.
- "The reference capture" is the [public capture](../testdata/captures/README.md) of a real product in `testdata/captures/`.
- "The Axon capture" is a CONNECT that an ICCP server of Axon received. Its octets are in [note 16][n16], "A complete CONNECT sent to an Axon server". The product that sent it is not known.
- In this register, a "local reference" is a capture of a real product that does not enter the repository (decision Z1). No test can show a fact from it.
- A note is a file in [`research/`](research/).
- The column Code names the module, and the `Deviation` variant or a test that covers the fact.

## Deviations

Each variant of [`Deviation`](../crates/tase2/src/dialect.rs) has a row in the tables. The strict mode rejects a deviation. The tolerant mode accepts it and reports it.

- The reference capture has no deviation, and that includes its MMS PDUs. The test `the_reference_capture_also_decodes_in_strict_mode` shows that.
- The sources show peers with three deviations. For `CotpTpduSizeNotClass0`, libiec61850 uses a TPDU size of 8,192 octets by default, and one product offers that size. For `MmsIdentifierTooLong`, a low-trust source records longer identifiers from the server of libiec61850. For `MmsErrorClassNotContext`, the server code of libiec61850 writes a universal tag for one error class.
- `MmsIdentifierCharacter` is about the name `TASE.2_Version`, which has a dot. A clause heading of part 503 of IEC 60870-6 (2002) has this name, the `icsnpp-iccp` parser expects it, and cB-Sigma reads it after `TASE2_Version`. No capture shows a peer that sends it.
- `SessionUserDataOver512` is a derived case, and it is about parameter 193 only. An association request with a certificate can be that long, but no source shows a peer that sends it in this parameter.
- `PresentationContextAssumed` is not about a peer. It reports that the dissector has no negotiated identifiers for the presentation contexts.
- No source shows a peer with one of the other deviations. The tolerant mode accepts them as a precaution.

## BER

| Fact | Status | Sources | Code |
|---|---|---|---|
| A constructed element can have an indefinite length | `Confirmed` | ITU-T X.690 (02/2021), 8.1.3.2. One project reports it from a real peer: [note 01][n01], section 6 | `ber`, test `reads_definite_and_indefinite_content` |
| A definite length can have more octets than its shortest form | `Unverified` | ITU-T X.690 (02/2021), 8.1.3.5 | `ber`, test `decodes_each_length_form` |
| A peer can send an integer that is not in its shortest form, which X.690 does not permit | `Unverified` | One project reports it from a real peer: [note 01][n01], section 6. The rule is ITU-T X.690 (02/2021), 8.3.2 | `ber`, test `accepts_an_integer_that_is_not_minimal` |
| Each octet other than zero is the boolean value true | `Confirmed` | ITU-T X.690 (02/2021), 8.2.2. One project reports it from a real peer: [note 01][n01], section 6 | `ber`, test `decodes_booleans` |

## TPKT

| Fact | Status | Sources | Code |
|---|---|---|---|
| The version of a TPKT is 3, and its length includes the header of four octets | `Confirmed` | The reference capture and the Axon capture. RFC 1006, section 6, and RFC 2126, section 4.3 | `tpkt`, test `decodes_a_frame_and_reports_the_rest` |
| A real product sends the value zero in the reserved octet | `Confirmed` | The reference capture and the Axon capture. RFC 2126, section 4.3, gives the value zero, and section 6.10 tells a receiver to ignore the octet. RFC 1006 gives no value | `tpkt`, `TpktReservedNonZero` |

For the reserved octet, the strict mode is stricter than the rule for a receiver in RFC 2126, section 6.10.

## COTP

| Fact | Status | Sources | Code |
|---|---|---|---|
| A real product negotiates a TPDU size of 1024 octets | `Confirmed` | The reference capture, and one capture that is a local reference: [note 02][n02], section 1.2. It is the default of one product: [note 11][n11], D3. An operator also has it as the default: [note 14][n14], E9 | `cotp`, test `decodes_the_connect_exchange_of_the_capture` |
| Stacks and one product use the TPDU size exponents 12 and 13, which X.224 does not permit in class 0 | `Confirmed` | libiec61850: [note 02][n02], section 1.2. go-cotp, which also names iec61850bean: [note 17][n17]. The product D2000 offers up to 8,192 octets: [note 11][n11], D3. An archived stack, which is a low-trust source (decision Y11), uses 8,192 octets by default: [note 15][n15], entry 3. The rule is ITU-T X.224 (11/95), 13.3.4 | `cotp`, `CotpTpduSizeNotClass0` |
| A CR can have no TPDU size | `Confirmed` | One capture that is a local reference: [note 02][n02], section 1.8. ITU-T X.224 (11/95), 13.3.4, and RFC 1006, section 5, give a default value | `cotp`, test `an_unknown_parameter_is_a_deviation_only_in_a_connect_confirm` |
| The preferred maximum TPDU size is a count of units of 128 octets, and the count is 1 or more | `Unverified` | ITU-T X.224 (11/95), 13.3.4. A profile recommends the parameter, but the note gives no unit: [note 13][n13], NIST SP 500-206 | `cotp`, tests `the_preferred_size_counts_units_of_128_octets` and `each_parameter_error_comes_with_the_octet_that_causes_it` |
| A real product sends a CR and a CC with no user data. X.224 permits none in class 0 | `Confirmed` | The reference capture. ITU-T X.224 (11/95), 13.3.5 and 13.4.5. The `icsnpp-iccp` parser has the same rule: [note 19][n19] | `cotp`, `CotpUserDataInConnect` |
| A real product sends the sequence number zero in each DT, as X.224 requires in class 0 | `Confirmed` | The reference capture and the Axon capture. ITU-T X.224 (11/95), 13.7.3 | `cotp`, `CotpDataSequenceNonZero` |
| If a parameter occurs two times, a receiver uses the last value | `Unverified` | ITU-T X.224 (11/95), 13.2.3 | `cotp`, `CotpDuplicateParameter` |
| A receiver ignores a parameter of a CR that X.224 does not define. In a CC, such a parameter is a protocol error | `Unverified` | ITU-T X.224 (11/95), 13.2.3 | `cotp`, `CotpUnknownParameter` |
| A CC for class 0 has none of the parameters that X.224 does not use in class 0 | `Unverified` | ITU-T X.224 (11/95), 13.3.4 and 13.4.4 | `cotp`, `CotpParameterNotClass0` |
| A session ACCEPT can arrive in two DT TPDUs | `Confirmed` | One capture that is a local reference. [Note 02][n02], section 1.8 | `cotp`, test `joins_an_accept_that_is_split_at_24_octets` |

go-cotp also accepts the exponents 14 to 16 ([note 17][n17]). Both modes reject them.

## Session

| Fact | Status | Sources | Code |
|---|---|---|---|
| The session ACCEPT of a real product carries no selector | `Confirmed` | The reference capture, and one capture that is a local reference: [note 02][n02], section 1.3 | `session`, test `decodes_connect_and_accept_of_the_capture` |
| A data TSDU starts with the octets `01 00 01 00`, and user information follows them | `Confirmed` | The reference capture. libiec61850: [note 02][n02], section 1.3. A study of real traffic: [note 10][n10], Ortiz Silva. ITU-T X.225 (11/95), 6.3.7 and 8.3.11.4. In the synthetic `icsnpp-iccp` set, the `direct-mms-*` files have only one `01 00`. That set is no proof of the wire format: [note 09][n09] | `session`, test `a_data_tsdu_has_the_full_header_and_user_information` |
| A length from 0 to 254 has one octet | `Confirmed` | The reference capture and the Axon capture. ITU-T X.225 (11/95), 8.2.5 | `session`, `SessionLengthNotShortest` |
| A length of 255 or more has three octets, and the first one is `FF` | `Confirmed` | ITU-T X.225 (11/95), 8.2.5. One project reports it from a real peer: [note 12][n12], "ST-Q3 and ST-Q5" | `session`, test `reads_a_three_octet_length` |
| A real product sends the parameters in the ascending order of their codes | `Confirmed` | The reference capture and the Axon capture. libiec61850: [note 02][n02], section 1.3. ITU-T X.225 (11/95), 8.2.6 | `session`, `SessionParameterOrder` |
| Each SPDU has its own list of permitted parameters | `Unverified` | ITU-T X.225 (11/95), 8.2.1 and the tables of 8.3. The text gives a receiver no rule for a parameter of another list | `session`, `SessionParameterNotPermitted` |
| A receiver ignores a parameter whose code X.225 does not define | `Unverified` | ITU-T X.225 (11/95), 8.2.6 and A.4.3.1.1 | `session`, test `applies_the_two_modes` |
| For a parameter that is not mandatory, a length of zero means that the parameter is absent | `Unverified` | ITU-T X.225 (11/95), 8.2.6 | `session`, test `a_length_of_zero_means_that_an_optional_parameter_is_absent` |
| A session selector has at most 16 octets | `Confirmed` | ITU-T X.225 (11/95), Tables 11 and 14. A profile has the same limit: [note 13][n13], NIST SP 500-206. So does the standard of an operator: [note 11][n11], D8 | `session`, test `a_parameter_that_the_decoder_reads_has_a_permitted_length` |
| The user data of a CONNECT in parameter 193 can exceed 512 octets | `Unverified` | Derived from the size of a request with a certificate: [note 02][n02], section 1.3. ITU-T X.225 (11/95), Table 11, permits 512 octets. No source shows a peer that sends more in this parameter | `session`, `SessionUserDataOver512` |
| A CONNECT can have its user data in parameter 194 in place of parameter 193 | `Confirmed` | ITU-T X.225 (11/95), 8.3.1.21. One project reports it from a real peer: [note 12][n12], "ST-Q3 and ST-Q5". go-iec61850 does it above 512 octets: [note 02][n02], section 1.3. A profile has the same rule: [note 13][n13], NIST SP 500-206 | `session`, test `more_than_512_octets_of_user_data_in_a_connect_are_a_deviation` |
| A REFUSE with the reason 2 can carry user data of the peer in the same parameter | `Unverified` | ITU-T X.225 (11/95), 8.3.5.10 | `dissect`, test `an_spdu_that_opens_a_connection_selects_the_decoder_of_its_user_data` |

## Presentation

| Fact | Status | Sources | Code |
|---|---|---|---|
| Peers use the presentation context identifiers 1 for ACSE and 3 for MMS | `Confirmed` | The reference capture and the Axon capture. libiec61850, and one capture that is a local reference: [note 02][n02], section 1. Answers on a Wireshark forum give 3 to MMS: [note 17][n17]. X.226 requires only odd identifiers from the caller | `dissect`, `PresentationContextAssumed` |
| A real product sends user data with the full encoding (tag `61`), and an MMS PDU in it as a single ASN.1 value | `Confirmed` | The reference capture. The Axon capture shows the same for an AARQ. libiec61850: [note 02][n02], section 1.4. ITU-T X.226 (07/94), 8.4.2 | `presentation`, test `decodes_the_pdv_of_a_data_ppdu` |
| The protocol version and the presentation requirements of a CP and a CPA can be absent | `Confirmed` | The CP of the Axon capture has no version. The CPA of the reference capture has no requirements. libiec61850 sends neither: [note 02][n02], section 1.8. ITU-T X.226 (07/94), 8.2 | `presentation`, tests `decodes_the_cpa_of_the_capture` and `a_ppdu_with_only_the_mode_selector_has_no_fields` |
| A real product sends the fields of a CP and a CPA in the order of the definition | `Confirmed` | The reference capture. The Axon capture shows the same for a CP. ITU-T X.226 (07/94), 8.2, and ITU-T X.690 (02/2021), 8.9.2 | `presentation`, `FieldOrder` |
| A receiver ignores a field of a CP that X.226 does not define. In each other PPDU, such a field is an error | `Unverified` | ITU-T X.226 (07/94), 8.5.1 and 6.4.4.3 | `presentation`, `UnknownField` |
| The first amendment of X.226 adds the fields 11, 12, and 14 to a CP, and the fields 11 and 13 to a CPA | `Unverified` | ITU-T X.226 Amendment 1 (08/97) | `presentation`, tests `a_cp_can_have_fields_that_the_decoder_does_not_read` and `a_cpa_applies_the_rules_for_its_fields_in_both_modes` |
| More user data elements can follow a CP. They repeat its user data in other transfer syntaxes | `Unverified` | ITU-T X.226 (07/94), 8.2 and 8.3.3 | `presentation`, test `more_user_data_can_follow_a_cp` |
| A CP can name a default context | `Confirmed` | ITU-T X.226 (07/94), 8.2 and 6.2.6.2. Part 702 of IEC 60870-6 asks for the name: [note 12][n12], "AL-Q13 and ST-Q7", and [note 14][n14], from a 1996 draft. Only X.226 gives the layout, with an abstract syntax and a transfer syntax. No capture shows it | `presentation`, test `a_cp_can_name_a_default_context` |
| A CPA gives a transfer syntax for each accepted context | `Confirmed` | The reference capture. ITU-T X.226 (07/94), 6.2.3.5 | `presentation`, test `decodes_the_cpa_of_the_capture` |
| A CPA gives a reason for each context that the provider rejects | `Unverified` | ITU-T X.226 (07/94), 6.2.3.5. The reference capture shows only accepted contexts | `presentation`, test `wrap_cpa_writes_the_fields_that_each_result_requires` |

A profile also tells a receiver to accept user data in the octet-aligned form ([note 13][n13], NIST SP 500-206). `decode_user_data` reads that form, and the dissector rejects it.

## ACSE

| Fact | Status | Sources | Code |
|---|---|---|---|
| The application context name `1.0.9506.1.1` is in use, and so is `1.0.9506.2.3` | `Confirmed` | The reference capture has the first name, and the Axon capture has the second. A capture that is a local reference has both, and four open stacks send the second: [note 02][n02], section 1.8. A profile names the second: [note 13][n13], NIST SP 500-206. So does the `icsnpp-iccp` parser: [note 19][n19]. An archived stack, which is a low-trust source (decision Y11), accepts the second, and its tests record that libiec61850 proposes it: [note 15][n15], entry 3 | `acse`, tests `decodes_the_aarq_of_the_capture` and `accepts_an_aarq_with_no_titles_and_the_other_context_name` |
| An `EXTERNAL` in the user information can carry or omit the direct reference | `Confirmed` | The AARQ of the reference capture has it, and its AARE does not: [note 02][n02], section 1.5. The AARQ of the Axon capture has none | `acse`, tests `decodes_the_aarq_of_the_capture`, `decodes_the_aare_of_the_capture`, and `an_external_has_three_optional_fields_and_a_value` |
| A real product sends an object identifier as the AP title and an integer as the AE qualifier (form 2) | `Confirmed` | The reference capture and the Axon capture. Documents of more products: [note 02][n02], section 4, and [note 11][n11], D3 and D4. Documents of two operators: [note 14][n14], E9 and E10. Part 702 of IEC 60870-6 tells a sender to use form 2: [note 12][n12], "AL-Q13 and ST-Q7", and [note 11][n11], D1 | `acse`, test `decodes_the_aarq_of_the_capture` |
| An AP title and an AE qualifier can have form 1 | `Confirmed` | ITU-T X.227 (04/95), 9.1. Part 702 of IEC 60870-6 tells a receiver to accept form 1: [note 12][n12], "AL-Q13 and ST-Q7", and [note 11][n11], D1. Only X.227 gives the layout: a directory name, and a relative distinguished name. No capture shows it | `acse`, test `a_title_and_a_qualifier_have_two_forms` |
| The AP titles and the AE qualifiers can be absent | `Confirmed` | libiec61850: [note 02][n02], section 1.5. ITU-T X.227 (04/95), 9.1 | `acse`, test `accepts_an_aarq_with_no_titles_and_the_other_context_name` |
| A real product sends the fields of an AARQ and an AARE in the order of the definition | `Confirmed` | The reference capture. The Axon capture shows the same for an AARQ. ITU-T X.227 (04/95), 9.1, and ITU-T X.690 (02/2021), 8.9.2 | `acse`, `FieldOrder` |
| In an AARE, the fields 12, 13, and 14 come after the field 29. X.227 bis adds them | `Unverified` | ITU-T X.227 bis (09/98), 9.1 | `acse`, test `the_order_of_an_aare_is_not_the_order_of_the_tag_numbers` |
| A receiver ignores a field of an AARQ that X.227 does not define. In each other APDU, such a field is an error | `Unverified` | ITU-T X.227 (04/95), 7.4 and 7.3.3.4 | `acse`, `UnknownField` |
| The list of application context names is the field 13 of an AARQ and the field 11 of an AARE | `Unverified` | ITU-T X.227 (04/95), 9.1 | `acse`, test `the_decoder_skips_the_defined_fields_that_it_does_not_read` |
| The authentication has three fields: 10 to 12 in an AARQ, and 8 to 10 in an AARE | `Confirmed` | ITU-T X.227 (04/95), 9.1. go-iec61850 sends the three fields, with the tags `AC` and `AA` for the value: [note 02][n02], section 5.3. One project reports a mechanism name and a value from a real peer: [note 12][n12], "ST-Q3 and ST-Q5". libiec61850 has an option with a mechanism name and a password as the value: [note 02][n02], section 5.3. Only X.227 gives the numbers of the first two fields | `acse`, test `an_aarq_and_an_aare_have_three_authentication_fields` |
| An AARE has a result source with a diagnostic, as X.227 requires | `Confirmed` | The reference capture. ITU-T X.227 (04/95), 9.1 | `acse`, tests `decodes_the_aare_of_the_capture` and `a_missing_required_field_is_an_error_at_the_apdu` |
| A sender can select one of three encodings for the value of an `EXTERNAL` | `Unverified` | ITU-T X.690 (02/2021), 8.18.6 | `acse`, test `an_external_has_three_optional_fields_and_a_value` |

Both modes accept these variations, although a standard does not permit them. No source shows a peer with one of them.

- An AARE has no diagnostic (ITU-T X.227 (04/95), 9.1).
- An `EXTERNAL` has no reference (ITU-T X.690 (02/2021), 8.18.4).
- An AP title and an AE qualifier have different forms (ITU-T X.227 (04/95), 9.1).

## MMS

The project has no copy of ISO 9506, so no row cites a clause of that standard. The facts come from captures and from public implementations. [Note 20][n20] lists the implementations with their commits, and it says which ones are independent.

- All implementations restate the same standard. If they agree, that does not prove its text.
- A row that lists fields has them in the order of the definition.
- If the sources disagree, the row says which reading the code follows.
- If only the documentation of an item has the fact, the column Code names that item.
- The section [Limits of the MMS decoder](design.md#limits-of-the-mms-decoder) of the design lists the parts that the codec does not decode. Only the action result of an event has a row for its content.

### PDUs

The first octet of an MMS PDU gives its type.

| Fact | Status | Sources | Code |
|---|---|---|---|
| The first octets of a confirmed request and response are `A0` and `A1`, and that of an unconfirmed PDU is `A3`. For an initiate request and response, they are `A8` and `A9` | `Confirmed` | The reference capture. The module of Wireshark: [note 02][n02], section 2.1. Captures in [note 16][n16] show `A0`, `A3`, and `A8` | `mms`, test `the_reference_capture_decodes_in_tolerant_mode` |
| The requests and the responses for cancel (`85`, `86`) and conclude (`8B`, `8C`) are primitive. A cancel PDU holds an invoke ID, and a conclude PDU has no content | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 3 | `mms`, tests `decodes_each_type_of_pdu` and `a_conclude_with_content_is_an_error` |
| The first octets of a confirmed error, a reject, a cancel error, and an initiate error are `A2`, `A4`, `A7`, and `AA` | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], sections 3 and 5 | `mms`, test `decodes_each_type_of_pdu` |
| The first octet of a conclude error is `AD` | `Conflicting` | The modules of Wireshark and Wildboar have `AD`, but the client code of libiec61850 looks for `8D`: [note 20][n20], section 3. The decoder accepts only `AD` | `mms`, tests `decodes_each_type_of_pdu` and `an_unknown_pdu_type_is_an_error` |
| A confirmed request has an invoke ID as a universal integer, an optional list of modifiers (`30`), and the service. A confirmed response has the invoke ID and the service | `Confirmed` | The reference capture, whose requests have no modifiers. The modules of Wireshark and Wildboar: [note 20][n20], section 1 | `mms`, tests `decodes_the_confirmed_request_of_the_reference_capture` and `a_request_keeps_its_modifiers_and_its_detail` |
| After the service, a confirmed request, a confirmed response, and an unconfirmed PDU can have a detail. It is a field with the tag number 79, in the primitive form or in the constructed form | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 1 | `mms`, tests `decodes_each_type_of_pdu` and `a_request_keeps_its_modifiers_and_its_detail` |
| An invoke ID has a value from 0 to 4,294,967,295 | `Conflicting` | iec61850bean and libiec61850 use 32 unsigned bits. The module of Wildboar stops at 2,147,483,647: [note 20][n20], "Open questions". The decoder accepts all 32 bits | `mms`, test `an_invoke_id_outside_32_bits_is_an_error` |
| A confirmed error has the invoke ID (`80`), an optional modifier position (`81`), and a service error (`A2`). A cancel error has the invoke ID (`80`) and a service error (`A1`) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 3 | `mms`, tests `decodes_each_small_pdu` and `decodes_each_type_of_pdu` |
| An initiate error and a conclude error hold the fields of a service error, with no more element around them | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 3 | `mms`, test `decodes_each_small_pdu` |

### Initiate

| Fact | Status | Sources | Code |
|---|---|---|---|
| An initiate request and an initiate response have the same fields. They are the local detail (`80`), two limits of outstanding services, the nesting level (`83`), and a detail (`A4`). The limits are for the calling peer (`81`) and for the called peer (`82`). The fields `80` and `83` are optional | `Confirmed` | The reference capture. The Axon capture shows the same for a request. The modules of Wireshark and Wildboar: [note 20][n20], section 10 | `mms::initiate`, tests `decodes_the_initiate_request_of_the_reference_capture` and `an_initiate_without_the_optional_fields_decodes` |
| The detail has the version of MMS (`80`), the parameter CBB (`81`), and the supported services (`82`) | `Confirmed` | The reference capture. The Axon capture shows the same for a request. The modules of Wireshark and Wildboar: [note 20][n20], section 10 | `mms::initiate`, test `decodes_the_initiate_request_of_the_reference_capture` |
| The detail can have three later fields, with the tag numbers 3, 4, and 5 | `Unverified` | One source: [note 20][n20], section 10. If the fields come last and in this order, the decoder skips them with no report | `mms::initiate`, test `skips_the_later_fields_of_the_detail` |
| The local detail is the maximum size of an MMS PDU | `Confirmed` | The code of libiec61850: [note 02][n02], sections 2.2 and 2.4. A profile has the same meaning in its part 20, clause 7.1, but the note gives no unit: [note 13][n13], NIST SP 500-206. The unit is an octet, and only the code of libiec61850 gives it | `mms::initiate`, documentation of `Initiate` |
| The bits 0 to 3 of the parameter CBB are `str1`, `str2`, `vnam`, and `valt`. The bits 4 to 7 are `vadr`, `vsca`, `tpy`, and `vlis`, and the bit 10 is `cei` | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 10 | `mms::initiate`, test `each_constant_has_the_number_of_its_bit` |
| In the supported services, the bit of a confirmed service from 0 to 77 is the number of the service. The bits 78 to 84 are `unsolicitedStatus`, `informationReport`, `eventNotification`, `attachToEventCondition`, `attachToSemaphore`, `conclude`, and `cancel` | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 10 | `mms::initiate`, test `names_each_service_number` |
| The bits 85 to 92 of the supported services are services for data exchange, access control, and program invocations | `Unverified` | One source: [note 20][n20], section 10 | `mms::initiate`, test `names_each_service_number` |

### Service numbers

| Fact | Status | Sources | Code |
|---|---|---|---|
| The tag number of a service is its number, and a confirmed request and its response have the same number. The codec decodes the confirmed services 1, 2, 4, 5, 6, 11, 12, and 13 | `Confirmed` | The reference capture has the services 1, 2, 4, 5, and 12. One capture that is a local reference also has 11 and 13: [note 02][n02], section 2.1. The modules of Wireshark and Wildboar: [note 20][n20], section 1 | `mms::service`, test `each_service_has_its_number` |
| An Identify request (`82`) and the response to a define request (`8B`) have no content. Each other request and response with one of these numbers is constructed | `Confirmed` | The reference capture shows it for the services that it has. The modules of Wireshark and Wildboar: [note 20][n20], section 1 | `mms::service`, test `each_service_has_its_number`, and `mms::object_services`, test `an_identify_request_with_content_is_an_error` |
| The unconfirmed services are `informationReport` (0), `unsolicitedStatus` (1), and `eventNotification` (2) | `Confirmed` | The reference capture has the service 0. The modules of Wireshark and Wildboar: [note 20][n20], section 2 | `mms::initiate`, test `names_each_service_number` |
| Each confirmed service from 0 to 77 has a name, for example `status` (0) and `fileDirectory` (77) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 1 | `mms::initiate`, test `names_each_service_number` |
| The confirmed service 78 is `additionalService`, and the number 79 is reserved. The numbers 80 to 86 are services for data exchange and access control | `Unverified` | One source for each number: [note 20][n20], section 1 | `mms::initiate`, test `names_each_service_number` |

### Names

An identifier is the name of a domain, or of an object in its scope.

| Fact | Status | Sources | Code |
|---|---|---|---|
| The name of an object of the virtual manufacturing device (VMD) has the tag `80`. The name of an object of a domain has the tag `A1`, and it holds two identifiers with the universal tag `1A`. They are the domain, and then the object | `Confirmed` | The reference capture. The module of Wireshark: [note 02][n02], section 2.4 | `mms::name`, test `decodes_the_three_forms_of_an_object_name` |
| The name of an object of an application association has the tag `82` | `Conflicting` | The module of Wireshark has this form: [note 02][n02], section 2.4. The module of Wildboar has one more element around the identifier: [note 20][n20], "M03 caveat". The reference capture has no such name. The decoder accepts only `82` | `mms::name`, tests `decodes_the_three_forms_of_an_object_name` and `a_name_with_another_tag_is_an_error` |
| An identifier with a context tag is one primitive string | `Conflicting` | The module of Wireshark and the deployed code that note 20 examined have this form. The module of Wildboar declares an identifier as a choice of two string types: [note 20][n20], "M03 caveat". Its context tag therefore has one more element inside. The library iec61850bean also wraps the domain of a delete request: [note 20][n20], section 9. The reference capture shows the primitive form only for two identifiers: a VMD-specific name (`80`) and the domain of a name list request (`81`). The decoder accepts only the primitive form | `mms::name`, test `a_name_with_another_tag_is_an_error`, and `mms::object_services`, test `a_service_or_a_field_in_the_other_form_is_an_error` |
| A peer can send an identifier with more than 32 octets, which the rule for an identifier does not permit | `Unverified` | An archived stack, which is a low-trust source (decision Y11), records it in a test against the server of libiec61850: [note 15][n15], entry 3. Two other stacks accept up to 64 and up to 255 characters: [note 01][n01], section 5.1. The limit of 32 is in [note 01][n01], section 5.1, in [note 12][n12], "AL-Q12", and in [note 19][n19], "Limits" | `mms::name`, `MmsIdentifierTooLong` |
| An identifier has only letters, digits, `$`, and `_`, and it does not start with a digit | `Conflicting` | [Note 01][n01], section 5.1, and [note 19][n19], "Limits", have this rule, but libtase2 does not permit `$`. The `icsnpp-iccp` parser expects the name `TASE.2_Version`, which has a dot: [note 19][n19], "Special variables". The record of that parser calls the name an exception: [note 12][n12], "AL-Q12". A clause heading of part 503 of IEC 60870-6 (2002) also has the dotted name. Deployed peers send `TASE2_Version`, and cB-Sigma reads that name first and then the dotted one: [note 01][n01], section 1.4. The strict mode follows this rule, and the tolerant mode accepts each other octet and reports the first one | `mms::name`, `MmsIdentifierCharacter` |

### Data values

The section [BER](#ber) has the facts about lengths, integers, and booleans.

| Fact | Status | Sources | Code |
|---|---|---|---|
| The tag of a data value gives its kind. `A1` is an array, and `A2` is a structure. `83` is a boolean, `84` is a bit string, `85` is an integer, and `86` is an unsigned integer. `87` is a floating-point value, `89` is an octet string, and `8A` is a visible string | `Confirmed` | The reference capture has each one except the array and the octet string. The modules of Wireshark and Wildboar: [note 20][n20], section 8 | `mms::data`, test `decodes_each_kind_of_data` |
| More tags are `8B` (generalized time), `8C` (binary time), `8D` (BCD), `8E` (boolean array), `8F` (object identifier), and `91` (UTC time) | `Confirmed` | Two or more sources for each tag: [note 20][n20], section 8 | `mms::data`, test `decodes_each_kind_of_data` |
| The content of a bit string and of a boolean array starts with the count of unused bits. An unsigned integer is not negative. A BCD value is an integer and not a series of digits | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 8 | `mms::data`, tests `decodes_each_kind_of_data` and `rejects_wrong_lengths_and_values` |
| A floating-point value starts with the width of its exponent, and the value in the IEEE 754 format follows. The width 8 has four octets after it, and the width 11 has eight | `Confirmed` | The reference capture has only the width 8. libiec61850 and iec61850bean have both: [note 20][n20], section 8 | `mms::data`, test `decodes_floating_point_values_in_both_widths` |
| A binary time has four octets with the milliseconds since midnight. Two more octets can have the days since 1984-01-01 | `Confirmed` | Wireshark and libiec61850: [note 20][n20], section 8 | `mms::data`, tests `decodes_each_kind_of_data` and `rejects_wrong_lengths_and_values` |
| A UTC time has four octets with the seconds since 1970, three octets with the fraction of a second, and one octet with the quality | `Confirmed` | Wireshark and libiec61850: [note 20][n20], section 8 | `mms::data`, tests `decodes_each_kind_of_data` and `rejects_wrong_lengths_and_values` |
| The first bit of a boolean array is its first element | `Unverified` | cB-Sigma: [note 20][n20], section 8 | `mms::data`, documentation of `Data::BooleanArray` |
| The tag `88` is a value of the ASN.1 type `REAL` | `Conflicting` | The module of Wireshark has this tag. The module of Wildboar and iec61850bean have it as reserved: [note 20][n20], section 8. The decoder accepts the tag and gives the octets | `mms::data`, test `decodes_each_kind_of_data` |
| An MMS string is one primitive element with the tag `90` | `Conflicting` | The module of Wireshark, iec61850bean, and the generated code of libiec61850 have this form. The module of Wildboar has one more element around the string: [note 20][n20], section 8. The decoder accepts only the primitive form | `mms::data`, tests `decodes_each_kind_of_data` and `a_tag_that_is_not_a_kind_of_data_is_an_error` |

### Types

| Fact | Status | Sources | Code |
|---|---|---|---|
| The tag of a type gives its kind. `A0` is the name of a type, `A1` is an array, and `A2` is a structure. The tags `83` to `86`, `89` to `8D`, `8F`, and `91` have the same meaning as in a data value | `Confirmed` | Two or more sources for each tag: [note 20][n20], section 7 | `mms::types`, test `decodes_each_kind_of_type` |
| A bit string, an integer, an unsigned integer, an octet string, a visible string, and a BCD type have a size as their content. A binary time has a boolean. A boolean, a generalized time, an object identifier, and a UTC time have no content | `Confirmed` | Two or more sources for each type: [note 20][n20], section 7 | `mms::types`, tests `decodes_each_kind_of_type` and `rejects_wrong_lengths_and_values` |
| An array has the flag packed (`80`), the number of elements (`81`), and the type of an element (`A2`). A structure has the flag packed (`80`) and a list of components (`A1`). The default value of the flag is false | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 7 | `mms::types`, tests `decodes_each_kind_of_type` and `accepts_the_encodings_of_real_peers` |
| A component is a sequence (`30`) with an optional name (`80`) and a type (`A1`) | `Conflicting` | The module of Wireshark has this form: [note 02][n02], section 2.3. The module of Wildboar agrees on the sequence and on the type: [note 20][n20], section 7. It has one more element around the name: [note 20][n20], "M03 caveat". The reference capture has no component. The decoder accepts only the primitive form of the name | `mms::types`, tests `a_structure_type_gives_its_components` and `rejects_wrong_lengths_and_values` |
| The floating-point type is `A7` with two universal integers: the format width, and then the exponent width. The exponent width is the number of bits of the exponent | `Confirmed` | The module of Wildboar, iec61850bean, and the generated code of libiec61850: [note 20][n20], section 7 | `mms::types`, test `decodes_each_kind_of_type` |
| MMS has a floating-point type | `Conflicting` | The three sources of the row above have it, and the module of Wireshark does not: [note 20][n20], section 7. The decoder accepts the type | `mms::types`, test `decodes_each_kind_of_type` |
| The format width of a floating-point type counts the sign, the exponent, and the fraction | `Conflicting` | [Note 20][n20], section 7, has this rule. libiec61850 gives the width 32 to a value of 32 bits: [note 02][n02], section 2.3. Amendment 1 of IEC 60870-6-802 gives the same width to `Data_Real`: [note 01][n01], section 3.9. A document of Oracle gives the width 24 to that type: [note 02][n02], section 2.3. The documentation of the code follows the rule | `mms::types`, documentation of `TypeSpecification` |
| No type has the tag number 8 | `Confirmed` | The module of Wildboar and iec61850bean have the number as reserved, and the module of Wireshark does not have it: [note 20][n20], section 7 | `mms::types`, test `a_tag_that_is_not_a_kind_of_type_is_an_error` |
| The type of an MMS string is a primitive integer with the tag `90` | `Conflicting` | iec61850bean and the generated code of libiec61850 have this form. The module of Wildboar has one more element around the integer: [note 20][n20], section 7. The decoder accepts only the primitive form | `mms::types`, tests `decodes_each_kind_of_type` and `a_tag_that_is_not_a_kind_of_type_is_an_error` |
| The unit of a size is a bit for a bit string, an integer, and an unsigned integer, and an octet for an octet string. The size of a visible string is its maximum length. A negative size means a variable length, up to that number | `Unverified` | The code of libiec61850: [note 20][n20], section 7. The decoder gives the number of the PDU and does not interpret it | `mms::types`, documentation of `TypeSpecification` |
| In the type of a binary time, true means a time with a date, and false means a time without one | `Unverified` | The code of libiec61850: [note 20][n20], section 7 | `mms::types`, documentation of `TypeSpecification` |

### Access to variables

| Fact | Status | Sources | Code |
|---|---|---|---|
| A variable access is a list of variables (`A0`) or the name of a variable list (`A1`). An entry of the list is a sequence (`30`) with a variable and an optional alternate access (`A5`) | `Confirmed` | The reference capture has both forms, with no alternate access. The modules of Wireshark and Wildboar: [note 20][n20], section 6 | `mms::variable`, tests `decodes_each_kind_of_variable` and `decodes_a_variable_list_name` |
| A variable has a name (`A0`), an address (`A1`), a description (`A2`), or a scattered access (`A3`). The empty element `84` is a variable that is not valid | `Confirmed` | The reference capture has only names. The modules of Wireshark and Wildboar: [note 20][n20], section 6 | `mms::variable`, test `decodes_each_kind_of_variable` |
| An address can be an unsigned integer (`80`) or a series of octets (`82`) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 6 | `mms::variable`, test `decodes_each_form_of_an_address` |
| An address can also be a symbolic address (`81`), which is one primitive string | `Conflicting` | The module of Wireshark has this form. The module of Wildboar has one more element around the string: [note 20][n20], section 6. The decoder accepts only the primitive form | `mms::variable`, tests `decodes_each_form_of_an_address` and `a_tag_that_is_not_permitted_is_an_error` |
| The result of a successful access is the data value, with no element around it | `Confirmed` | The reference capture. The module of Wireshark: [note 02][n02], section 2.1 | `mms::variable`, test `an_access_result_is_a_failure_or_a_value` |
| The result of a failed access has the tag `80` and a code. The same applies to a failed write | `Unverified` | The module of Wireshark: [note 02][n02], section 2.1 | `mms::variable`, test `an_access_result_is_a_failure_or_a_value`, and `mms::read_write`, test `decodes_a_write_response_with_a_success_and_a_failure` |
| The codes of a failed access are 0 to 11, from `object-invalidated` to `object-value-invalid` | `Unverified` | The module of Wireshark: [note 01][n01], section 4.2. A document of Oracle also has names for the codes 0 to 11: [note 11][n11], D2. No note compares the two lists | `mms::variable`, test `names_each_data_access_error` |

### Read, write, and information report

| Fact | Status | Sources | Code |
|---|---|---|---|
| A read request has the variable access in the field `A1`. The response has the list of results in the field `A1` | `Confirmed` | The reference capture. The module of Wireshark: [note 02][n02], section 2.1 | `mms::read_write`, test `decodes_a_read_request_and_its_response` |
| With the field `80`, a read request asks for the variable access in the response. The default value is false, and the response has the access in the field `A0` | `Unverified` | The module of Wireshark: [note 02][n02], section 2.1 | `mms::read_write`, tests `specification_with_result_is_false_if_absent` and `decodes_and_encodes_each_form_of_a_service` |
| A write request has the variable access and then the list of values (`A0`). The response has one result for each variable, and `81 00` is a success | `Confirmed` | The reference capture. The module of Wireshark: [note 02][n02], section 2.1 | `mms::read_write`, tests `decodes_a_write_request_with_a_structure_of_12_members` and `decodes_a_write_response_with_a_success_and_a_failure` |
| An information report has the variable access and then the list of results (`A0`) | `Confirmed` | The reference capture. A capture in [note 16][n16], "AL-Q6". The module of Wireshark: [note 02][n02], section 2.1 | `mms::read_write`, test `decodes_a_report_with_two_variables` |
| A report names its variables in one of three forms. The first form is the name of a variable list, and the second form is a list of variables. The third form is a list with one variable, which has the name of the data set | `Confirmed` | The reference capture has 114 reports with the first form and one with the second. A capture in [note 16][n16], "A report that names its data set in two ways", shows the third | `mms::read_write`, tests `decodes_a_report_that_names_a_variable_list`, `decodes_a_report_with_two_variables`, and `decodes_a_report_with_one_variable_that_names_a_data_set` |
| A report with a list of variables can have only the changed members of its data set | `Confirmed` | One project reports this form from a real peer: [note 01][n01], section 3.7. A 1996 draft of the standard says that a report by exception lists the changed variables: [note 14][n14], "Behavior from the 1996 texts" | `mms::read_write`, documentation of `InformationReport`, and test `decodes_a_report_with_two_variables` |
| A report with the name of its data set can have fewer values than the data set has members | `Unverified` | An inference from the code of an archived stack, which is a low-trust source (decision Y11): [note 15][n15], entry 1 | `mms::read_write`, documentation of `InformationReport`, and test `a_report_with_fewer_values_than_variables_decodes` |

### Name lists, attributes, and variable lists

| Fact | Status | Sources | Code |
|---|---|---|---|
| A name list request has the class of the objects (`A0`) and their scope (`A1`) | `Confirmed` | The reference capture. The modules of Wireshark and Wildboar: [note 20][n20], section 9 | `mms::object_services`, test `decodes_a_name_list_request_for_each_scope` |
| A name list request can also have a name (`82`), and the client then asks for the names after it | `Conflicting` | The module of Wireshark has this form: [note 02][n02], section 2.4. The module of Wildboar has one more element around the name: [note 20][n20], "M03 caveat". The reference capture has no such name. The decoder accepts only the primitive form | `mms::object_services`, tests `decodes_a_name_list_request_that_continues_after_a_name` and `a_service_or_a_field_in_the_other_form_is_an_error` |
| A basic class has the tag `80`. For example, 0 is a variable, 2 is a named list of variables, and 9 is a domain | `Confirmed` | The reference capture has the class 2. The modules of Wireshark and Wildboar: [note 20][n20], section 9 | `mms::object_services`, test `decodes_a_name_list_request_for_each_scope` |
| A class of a second set has the tag `81`: 0 is a list of event conditions, and 1 is a unit control | `Unverified` | One source: [note 20][n20], section 9 | `mms::object_services`, test `decodes_a_name_list_request_for_each_scope` |
| The scope is the VMD (`80`), a domain with its name (`81`), or the application association (`82`) | `Confirmed` | The reference capture has the scope of a domain, with the name as one primitive string. The modules of Wireshark and Wildboar have the other two scopes: [note 20][n20], section 9 | `mms::object_services`, test `decodes_a_name_list_request_for_each_scope` |
| A name list response has a list (`A0`) of identifiers with the universal tag `1A`. The boolean `81` is true for a list that continues, and its default value is true | `Confirmed` | The reference capture has the boolean with the value false. The modules of Wireshark and Wildboar: [note 20][n20], section 9. One project reports a peer that omits the boolean: [note 01][n01], section 6 | `mms::object_services`, tests `a_name_list_without_more_follows_has_more` and `writes_more_follows_only_for_false` |
| An Identify response has the vendor (`80`), the model (`81`), and the revision (`82`), each as one primitive string | `Confirmed` | The reference capture has seven responses with this form, and that ends the conflict of the sources. The module of Wireshark has the same form. The module of Wildboar has one more element around each string: [note 20][n20], section 9. The decoder accepts only the primitive form | `mms::object_services`, tests `decodes_an_identify_response` and `a_service_or_a_field_in_the_other_form_is_an_error` |
| An Identify response can have a list of abstract syntaxes (`A3`) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 9 | `mms::object_services`, test `decodes_an_identify_response` |
| A request for the attributes of a variable has the name (`A0`) or the address (`A1`) of the variable. In the response, the boolean `80` is true for a variable that a client can delete. The response also has an optional address (`A1`) and the type (`A2`) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 9 | `mms::object_services`, test `decodes_the_attributes_of_a_variable` |
| The attributes of a variable can have two later fields, with the tag numbers 3 and 4. The attributes of a variable list can have one, with the number 2 | `Unverified` | One source: [note 20][n20], section 9. If the fields come last and in this order, the decoder skips them with no report | `mms::object_services`, test `skips_the_later_fields_of_the_attribute_responses` |
| A request that defines a variable list has the name of the list and then its variables (`A0`) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 9 | `mms::object_services`, test `defines_reads_and_deletes_a_named_variable_list` |
| A request for the attributes of a variable list has the name of the list. In the response, the boolean `80` is true for a list that a client can delete, and `A1` has the variables | `Confirmed` | The reference capture. The modules of Wireshark and Wildboar: [note 20][n20], section 9 | `mms::object_services`, test `defines_reads_and_deletes_a_named_variable_list` |
| A delete request has a scope (`80`) and an optional list of names (`A1`). The scope 0 is the lists with these names, 1 is the lists of the association, 2 of a domain, and 3 of the VMD. With no scope, the value is 0 | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 9 | `mms::object_services`, tests `a_delete_request_without_a_scope_has_the_scope_zero` and `a_delete_request_with_a_scope_needs_no_names` |
| A delete request can have the name of a domain as one primitive string (`82`) | `Conflicting` | The module of Wireshark has this form: [note 02][n02], section 2.1. The modules of Wildboar and iec61850bean have one more element around the name: [note 20][n20], "M03 caveat" and section 9. The reference capture has no delete request. The decoder accepts only the primitive form | `mms::object_services`, tests `a_delete_request_with_a_scope_needs_no_names` and `a_service_or_a_field_in_the_other_form_is_an_error` |
| A delete response has the number of lists that match (`80`) and the number of deleted lists (`81`) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 9 | `mms::object_services`, test `defines_reads_and_deletes_a_named_variable_list` |
| The server of libiec61850 does not answer a delete request with no scope | `Unverified` | Its source code: [note 20][n20], section 11. The encoder always writes the scope | `mms::object_services`, test `a_delete_request_without_a_scope_has_the_scope_zero` |

### Event notification

| Fact | Status | Sources | Code |
|---|---|---|---|
| An event notification has four required fields: the enrollment name (`A0`), the condition name (`A1`), the severity (`82`), and the time (`A4`). The current state (`83`) can come before the time. After the time, `86` is a flag for a lost notification, and `87` is a rule for the acknowledgment. The last field is the action result (`A8`), and these three are also optional | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 2 | `mms::object_services`, tests `decodes_and_encodes_each_form_of_a_service` and `the_optional_fields_of_an_event_are_independent` |
| The current state is 0 for disabled, 1 for idle, and 2 for active. The rule is 0 for none, 1 for simple, 2 for ack-active, and 3 for ack-all. With no flag, no notification is lost | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 2 | `mms::object_services`, documentation of `EventNotification` |
| The field of the event condition holds an object name | `Conflicting` | The module of Wildboar and cB-Sigma have this layout. In the module of Wireshark, the field holds the name inside a second element (`A0`), or no name (`81`): [note 20][n20], section 2. The decoder accepts both layouts, and the encoder writes the one that the caller selects | `mms::object_services`, test `decodes_both_layouts_of_an_event_notification` |
| The time of an event is a binary time (`80`) or a sequence number (`81`) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 2 | `mms::object_services`, test `decodes_each_form_of_an_event_time` |
| An event can have no time, with the empty element `82` in the place of the time | `Unverified` | The module of Wildboar: [note 20][n20], section 2 | `mms::object_services`, test `decodes_each_form_of_an_event_time` |
| The action result has the name of the action, and then a success (`A0`) or a failure (`A1`) | `Conflicting` | The sources agree on these parts, but not on the content of the success and the failure: [note 20][n20], section 2. The code follows no reading, and it gives the octets of the field | `mms::object_services`, test `a_part_that_is_not_decoded_must_be_complete` |

### Errors and rejects

| Fact | Status | Sources | Code |
|---|---|---|---|
| A service error has an error class (`A0`). Three optional fields can follow: an additional code (`81`), a description (`82`), and information that depends on the service (`A3`). The tag of the element inside `A0` gives the class, and its integer is the code | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 4 | `mms::error`, test `decodes_a_service_error_with_each_field` |
| The class of a service error has a context tag | `Conflicting` | The modules of Wireshark and Wildboar, and the generated code of libiec61850: [note 20][n20], section 4. The hand-written server code of libiec61850 writes the class `initiate` of an initiate error with the universal tag `08`, and not with `88`: [note 20][n20], section 3. The encoder and the strict mode follow the first reading | `mms::error`, `MmsErrorClassNotContext` |
| In the class `service`, the code 3 is `pdu-size`. In the class `initiate`, the code 1 is `version-incompatible`, and the code 2 is `max-segment-insufficient` | `Conflicting` | The module of Wireshark and the generated code of libiec61850 have these names, and iec61850bean has the first one. The module of Wildboar has the three codes as reserved: [note 20][n20], section 4. The function `code_name` follows the module of Wireshark | `mms::error`, test `names_each_class_code_and_reject_reason` |
| The 13 error classes have the tag numbers 0 to 12. The classes and their codes have names, for example `access` (7) with the code `object-non-existent` (2) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 4. The row above has the three codes on which they disagree | `mms::error`, test `names_each_class_code_and_reject_reason` |
| A reject has an optional invoke ID (`80`) and one reason. The tag number of the reason is the category, from 1 to 11 | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 5 | `mms::error`, tests `decodes_a_reject_with_and_without_an_invoke_id` and `a_reject_has_exactly_one_reason` |
| The categories of a reject and their codes have names, for example `confirmed-requestPDU` (1) with the code `unrecognized-service` (1) | `Confirmed` | The modules of Wireshark and Wildboar: [note 20][n20], section 5 | `mms::error`, test `names_each_class_code_and_reject_reason` |
| The reason of a reject is an integer in the categories 6 to 8, which are about a cancel PDU | `Conflicting` | The module of Wireshark and iec61850bean have an integer. The generated code of libiec61850 has a null, and the module of Wildboar lists both: [note 20][n20], section 5. The decoder accepts only an integer | `mms::error`, test `rejects_wrong_values` |

[n01]: research/01-tase2-application-layer.md
[n02]: research/02-osi-mms-stack-and-security.md
[n09]: research/09-traffic-captures.md
[n10]: research/10-literature-academic.md
[n11]: research/11-literature-industry.md
[n12]: research/12-literature-community.md
[n13]: research/13-more-academic-sources.md
[n14]: research/14-more-industry-sources.md
[n15]: research/15-more-implementations-and-community-sources.md
[n16]: research/16-blog-posts.md
[n17]: research/17-more-implementations-and-forums.md
[n19]: research/19-icsnpp-iccp-review.md
[n20]: research/20-mms-service-encodings.md
