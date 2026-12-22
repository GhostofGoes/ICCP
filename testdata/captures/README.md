# Reference captures

This folder holds packet captures that the tests use as reference input. Each capture has a record of its source, its checksum, and its license.

Tests assert on protocol structure: PDU types, field counts, and layouts.

## `wireshark-wiki/mms.pcap.gz`

| Field | Value |
| --- | --- |
| Source | <https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/mms.pcap.gz> |
| Listed on | <https://wiki.wireshark.org/SampleCaptures>, as Manufacturing Message Specification traffic |
| Retrieved | 2026-12-22 |
| SHA-256, compressed file | `52b32c696bdb3f6b50cf70375aef072116f4d5cede75adc161ff772b32904b68` |
| SHA-256, unpacked file | `9a84e82e438a599d51d3651f188999a2f1f141ee6edb51c3b507558bf4992410` |
| Size | 12,049 bytes compressed, 54,287 bytes as a pcap file |
| Packets | 498, from 2005-07-29 18:23:59 to 18:26:43 UTC |
| License | GNU GPL, with no version stated. See <https://wiki.wireshark.org/License> |

The file is the unchanged download.

The unpacked file also appears in two other places. A [post of 2005-09-12](https://lists.wireshark.org/archives/ethereal-dev/200509/msg00182.html) on the Ethereal developer list carries it. [Wireshark issue 1229](https://gitlab.com/wireshark/wireshark/-/work_items/1229) has it as the attachment `OID_1.0.9506.1.1.cap`.

The capture shows one ICCP association on TCP port 102:

- Both ends identify as AREVA T&D `e-terracomm` 2.3.1.
- `TASE2_Version` is 1996-08.
- The exchange has association setup, Identify, reads, data set directory requests, 4 transfer set writes, and 115 transfer reports.
- The exchange has no data set definition, no report acknowledgment, no device control, no information message, no association release, and no TLS.

The capture holds site names. The post names no product owner and no site. A forwarding line in the post names the organization of the sender.
