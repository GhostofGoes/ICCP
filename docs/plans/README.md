# Implementation plans

The [design](../design.md) defines seven milestones (decision N11). Each milestone has its own plan in this folder, because each one ends with working, tested software.

When a milestone is complete, the plan for the next one is written. The interfaces of a later milestone depend on what the earlier one settled, so a plan that is written too early becomes wrong. A milestone can have parts. Each part then has its own plan. When the part before it is complete, that plan is written.

| Milestone | Scope | Sources | Plan |
|---|---|---|---|
| 1 | The BER codec and the five lower layers at the codec level. They decode the reference capture up to the MMS PDU. Fuzzing, the CI guard rules, and the `decode` command start here | Design: "Codec and decoder modes", "Lower layers", "Testing". Notes 02, 04, and 19 | Complete: [milestone-1-codec-and-lower-layers.md](milestone-1-codec-and-lower-layers.md) |
| 2 | MMS, the association state machine, and the driver (`net` feature). Peer tests against libiec61850, `rusty-iccp`, and `telcon-tase2` | Design: "Core contract", "MMS", "Driver", "Testing". Notes 02, 04, 07, 08, 20, and 21 | Part A, the MMS codec, is complete: [milestone-2a-mms-codec.md](milestone-2a-mms-codec.md). Part B, the state machines, the driver, and the peer tests: not written |
| 3 | Block 1 as client and server in both protocol versions, with a minimal simulator. The first Python and Go bindings, with batch delivery and the codec level. The jobs that build and publish the packages arrive here. The documentation site starts here | Design: "TASE.2", "Server point database", "Bindings", "Simulator", "Documentation", "Packaging and release". Notes 01, 05, and 14 | Not written |
| 4 | Block 2, both roles on one association, the asyncio API, and the M1 benchmarks. The file format of the simulator gets the protocol version. The first public release follows this milestone, and the documentation site is published with it | Design: "TASE.2", "Bindings", "Testing", "Packaging and release", "Documentation". Decisions B1, M1, and N1 | Not written |
| 5 | TLS (`tls` feature) | Design: "Driver", "Testing". Note 02, section 5. Decision L1 | Not written |
| 6 | Block 5, then Block 4, then Block 3 | Design: "TASE.2". Notes 01, 11, 12, and 14 | Not written |
| 7 | Blocks 6 to 9, each marked as unverified | Design: "TASE.2", "MMS", "Testing". Notes 01 and 11. Decisions S2 and Q1 | Not written |

Each milestone after milestone 3 adds its features to the simulator (design, "Milestones"). The documentation site (design, "Documentation", and decision Z31) is a part of each milestone from milestone 3. Zensical builds it.

## Open work

Milestone 1 left two items open, and no milestone has them yet. Notes 12 and 14 record that part 702 of IEC 60870-6 asks the presentation layer for both.

- Default context negotiation. The crate decodes the default context name of a CP, and it does not negotiate it. To reject a default context, a CPR also needs the default context result, which the type `Cpr` does not hold.
- The simple encoding of user data. The presentation decoders reject it.

## Rules for each plan

- Each task names its source: a section of the design, a decision ID, or a section of a research note.
- A value in a test comes from a source that the task names. A value from a capture is structure only: a PDU type, a count, a length, or a protocol parameter.
- Each task ends with passing tests and one commit.
- Each milestone ends with updated documentation and a new or changed entry in `docs/evidence.md` for each wire fact that it implements.
- From milestone 3, each milestone also ends with updated pages of the documentation site, and the site builds in strict mode.
