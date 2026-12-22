# icsnpp-iccp code review

This note records what the ICCP parser of Idaho National Laboratory fixes about the protocol, as read from its source.

- Repository: <https://github.com/idaholab/icsnpp-iccp>
- Commit reviewed: `f27644b` (2026-12-03). Nothing was built or run.
- License: BSD-3-Clause (`LICENSE`).
- Size: about 32,000 lines of Spicy and Zeek code, with five documents in `docs/`.
- The Malcolm traffic analysis suite includes this parser in its [list of Zeek packages](https://github.com/cisagov/Malcolm/blob/16e70459629ea93368bd9f09c40dd9f86444c526/zeek/zeek-packages.list).

File references use the form `path:line` at commit `f27644b`. `P` stands for `scripts/iccp_processing.zeek`.

## Summary

The project is a passive parser for the Zeek network monitor. It is not a peer, so it never sends a PDU.

Its authors state the editions that they reviewed: IEC 60870-6-503:2014, IEC 60870-6-802:2014, and ISO 9506-1 and -2 of 2003 (`docs/STANDARDS_TRACEABILITY.md:6-17`). The repository holds no copy of those texts.

The authors did not review IEC 60870-6-702 or the OSI base standards (`docs/STANDARDS_TRACEABILITY.md:96-100`). They claim a bounded subset and no conformance.

The parser handles version 2000-08 only. It requires a transfer set of 13 fields, and it accepts one application context name, `1.0.9506.2.3` (`analyzer/acse.spicy:24`).

The authors tested it with 61 captures that they do not distribute (`docs/COVERAGE.md:151-163`). The documents do not say which products made those captures.

## Coverage

Covered (`docs/COVERAGE.md:255-273`):

- Association setup and the first reads of an association
- The DS Transfer Set, data sets, and transfer reports
- Information messages
- 20 data value types
- Device control with select, operate, and tags

Not covered (`docs/COVERAGE.md:275-285`):

- The content of block data, and the pairing of an acknowledgment with its report
- Protection events and device outage objects
- Accounts, time series, and programs
- The configuration objects of indication points and control points

## Lower layers

One analyzer handles every layer above TCP (`analyzer/iccp.evt:24-25`).

- COTP is strict class 0. Connection PDUs carry no user data (`analyzer/cotp.spicy:242`).
- The presentation layer accepts the abstract syntaxes of ACSE and MMS with BER as the transfer syntax (`analyzer/presentation.spicy:25-27`). It fixes no context identifier numbers.
- MMS decodes these services (`analyzer/mms.spicy:4678-5169`): GetNameList, Identify, Read, Write, GetVariableAccessAttributes, the three services for named variable lists, InformationReport, and EventNotification.

## Data value types

The type signatures are at `P:2919-3045`. "Flags" is a bit string of 8 bits.

| Form | Real and discrete | State |
|---|---|---|
| Plain | The value | One bit string of 8 bits |
| With quality | Value, flags | A state bit string, then a flags bit string |
| With quality and time tag | Value, time, flags | Time, one bit string |
| Extended | Value, time, flags, counter | Time, one bit string, counter |
| With quality and extended time tag | Value, a structure of seconds and milliseconds, flags | A structure of seconds and milliseconds, one bit string |

Component types:

- A real value is the MMS floating-point type with 32 bits and an exponent width of 8. It has 5 content octets.
- A discrete value is a 32-bit integer.
- A time is a 32-bit integer of seconds. The milliseconds are a 16-bit integer from 0 to 999.
- The change counter is an unsigned 16-bit integer.

The parser defines no time-tagged form without quality.

## Flags

The first bit of the bit string is the most significant bit of the octet (`P:6112-6135`).

| Bits | Mask | Meaning | Values |
|---|---|---|---|
| 0 and 1 | `0xC0` | State, in the forms that merge state and quality | 0 to 3 |
| 2 and 3 | `0x30` | Validity | 0 valid, 1 held, 2 suspect, 3 not valid |
| 4 and 5 | `0x0C` | Source | 0 telemetered, 1 calculated, 2 entered, 3 estimated |
| 6 | `0x02` | Normal value | Boolean |
| 7 | `0x01` | Time stamp quality | Boolean |

The state with quality type is a structure of two bit strings (`P:6468-6481`). The other state forms use one bit string for state and quality.

The supplemental state octet uses `0xC0` for the state, `0x30` for the tag, and `0x0C` for the expected state.

## DS Transfer Set

The structure has 13 fields (`P:3019-3040`):

| Field | Type |
|---|---|
| 1. Data set name | A structure of an unsigned 8-bit scope (0 or 1), a domain name, and an object name |
| 2. Start time | 32-bit integer. Zero means an immediate start |
| 3. Interval | 32-bit integer |
| 4. TLE | 32-bit integer |
| 5. Buffer time | 32-bit integer |
| 6. `IntegrityCheck` | 32-bit integer |
| 7. Conditions | Bit string of 5 bits |
| 8. Block data | Boolean |
| 9. Critical | Boolean |
| 10. RBE | Boolean |
| 11. All changes reported | Boolean |
| 12. Status | Boolean. True starts the transfer, and false stops it |
| 13. Event code requested | 16-bit integer |

The conditions, from the first bit: interval timeout, integrity timeout, object change, operator request, and other external event (`P:6096-6110`).

The parser rejects each other field count (`P:4666-4905`). It has no form with 12 fields.

`Next_DSTransfer_Set` and `Transfer_Set_Name` hold a structure of an unsigned value of 1, a domain name, and a name (`P:4600-4625`). `Transfer_Set_Time_Stamp` is an integer of 4 content octets.

## Transfer reports

The parser expects no fixed order of the special variables. It matches a report to a started transfer set by the named list or by the members of the data set (`P:3378-3445`).

The special members have domain scope: `Transfer_Set_Name`, `DSConditions_Detected`, `Event_Code_Detected`, and `Transfer_Set_Time_Stamp` (`P:2336-2339`).

A block data report has exactly one octet string besides the special members. Its first octet is a rule number from 0 to 2 (`P:3263-3375`). The parser does not decode the remaining octets.

The parser knows the names `Transfer_Report_ACK` and `Transfer_Report_NACK`. It does not implement the layout of an acknowledgment (`docs/STANDARDS_TRACEABILITY.md:41`).

## Special variables

| Name | Scope | Type |
|---|---|---|
| `TASE.2_Version` | VMD | Two integers. The parser requires 2000 and 8 |
| `Supported_Features` | VMD | Bit string of up to 12 bits |
| `Bilateral_Table_ID` | Domain | Visible string of 1 to 32 characters |
| `Info_Mess_Header` | VMD or domain | See "Information messages" |
| `IM_Transfer_Set` | Association | One Boolean |

The parser accepts only the spelling `TASE.2_Version` (`analyzer/mms.spicy:76-100`). Note 01 records that deployed peers use `TASE2_Version`.

`Supported_Features` bits (`P:6026-6097`): bit 0 is Block 1, bit 1 is Block 2, bit 3 is Block 4, and bit 4 is Block 5. The parser labels bit 2 as reserved.

## Device control

- Select is a read of a name that ends in `_SBO`. A success returns an integer of 1 or 2 octets (`P:1576-1578`).
- Operate is one write. A command and a discrete setpoint are 16-bit integers, and a real setpoint is a 5-octet floating-point value.
- A tag has a name that ends in `_TAG`. It is a structure of a bit string of 3 bits and a text reason of up to 255 characters.
- The device reports an action with the MMS EventNotification service (`P:760-870`). The condition name has VMD scope and ends in `_time`, `_reset`, `_success`, or `_fail`.

The parser gives no names for the command values or the tag values.

## Information messages

A message report has exactly two results (`P:3826-3960`):

1. `Info_Mess_Header`, a structure of four integers: the information reference, the local reference, the message ID, and the size.
2. `Info_Buff_<N>`, an octet string of exactly `N` octets, in the same scope.

## Limits

The parser applies these limits (`docs/RESOURCE_LIMITS.md`). They suggest defaults for a decoder.

| Item | Limit |
|---|---|
| BER nesting depth | 32 |
| BER elements in one PDU | 4,096 |
| MMS data nesting depth | 16 |
| MMS data value | 1 MiB |
| TPKT length | 65,535 |
| COTP reassembled data | 16 MiB in up to 256 fragments |
| Presentation contexts | 64 |
| Pending confirmed requests | 128 |
| Identifier | 1 to 32 characters of letters, digits, `$`, and `_`, with no leading digit |

## Disagreements inside the code

- The state with quality type has two bit strings, and every other state form has one.
- The parser handles block data, but it labels the Block 3 bit of `Supported_Features` as reserved.
- An information buffer can declare 16 MiB, but one MMS data value is limited to 1 MiB.

## Comparison with other sources

| Fact | This parser | Other sources |
|---|---|---|
| Validity and source values | Held is 1, calculated is 1 | `rusty-iccp` and the Transpower table of note 11 agree. `telcon-tase2` differs |
| Data set name in the transfer set | Scope, domain, name | `rusty-iccp` and FreeTase2 agree. `telcon-tase2` has no scope |
| Order with a time tag | Value, time, flags | Note 01 gives the same order from the preview of the standard. `telcon-tase2` puts the flags first |
| Version variable | `TASE.2_Version` | Deployed peers use `TASE2_Version` (note 01) |

## Facts that bear on use as a test decoder

- The parser decodes version 2000-08 with the application context `1.0.9506.2.3` only. The reference capture of this project uses version 1996-08 and another context name.
- The parser decodes point values for the first result of an InformationReport only (`docs/COVERAGE.md:183-186`).
- A separate inspection of its test traces reports one `01 00` session header in data PDUs, where other stacks send two.
- The parser is evidence for layouts of the 2014 edition. It is not evidence for what a real product sends.
