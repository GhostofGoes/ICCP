# tase2

`tase2` is an open-source Rust implementation of ICCP, the Inter-Control Center Communications Protocol (IEC 60870-6, also known as TASE.2). Electric utilities use this protocol to exchange real-time data between control centers.

> [!NOTE]
> [Milestone 1 of 7](docs/plans/README.md) is complete. The crate decodes and encodes the layers below MMS: TPKT, COTP, ISO Session, ISO Presentation, and ACSE. It also decodes and encodes the MMS PDUs with the services that TASE.2 Blocks 1 to 5 use. The `decode` command prints the PDUs of a capture file. The project has no association and no network I/O yet.

## Goals

The first purpose of the project is emulation and security research. In a cyber range, for example, emulated control centers can exchange realistic ICCP traffic. Formal certification is not a goal.

The planned scope is:

- A client and a server.
- All nine TASE.2 conformance blocks, as a long-term goal.
- An independent implementation of each protocol layer in Rust: TPKT, COTP, ISO Session, ISO Presentation, ACSE, MMS, and TASE.2.
- Bindings for Go and Python that install without a Rust toolchain.
- Support for Linux (x86_64 and aarch64, with glibc or musl), macOS (arm64), and Windows (x86_64).

## Decode a capture

The `decode` command reads a pcap or pcapng file. It prints one line for each PDU from COTP to MMS. The presentation PDU of a data transfer has no line of its own. This example uses the [reference capture](testdata/captures/README.md) of the repository:

```bash
cargo run -p tase2 --features cli -- decode testdata/captures/wireshark-wiki/mms.pcap.gz
```

These are the first lines of the output:

```text
5 192.0.2.1:1089 > 192.0.2.2:102 COTP CR src-ref=0xb001 dst-ref=0x0000 tpdu-size=1024 calling-tsel=0001 called-tsel=0002
8 192.0.2.2:102 > 192.0.2.1:1089 COTP CC src-ref=0x1802 dst-ref=0xb001 tpdu-size=1024
11 192.0.2.1:1089 > 192.0.2.2:102 COTP DT eot=1 len=190
11 192.0.2.1:1089 > 192.0.2.2:102 SES CONNECT version=2 calling-ssel=0001 called-ssel=0002 user-data=166
11 192.0.2.1:1089 > 192.0.2.2:102 PRES CP calling-psel=00000001 called-psel=00000002 contexts=1:2.2.1.0.1,3:1.0.9506.2.1
11 192.0.2.1:1089 > 192.0.2.2:102 ACSE AARQ context=1.0.9506.1.1 called=1.1.2/2 calling=1.1.1/1
11 192.0.2.1:1089 > 192.0.2.2:102 MMS initiate-request pdu-size=32000 outstanding=20/20 nesting=4
```

The example shows the documentation addresses `192.0.2.1` and `192.0.2.2` in place of the two addresses of the capture.

The command uses only TCP packets over IPv4 or IPv6 with the link type Ethernet. For a cut file, a damaged record, or packets with another link type, it first prints the lines that it can. It then writes a message to the standard error stream, and the exit code is 2. It skips an IP fragment and a packet whose TCP header is not complete, with no message. A file that is cut exactly between two packets has no sign of the cut, so the command does not report it.

To see the flags and the exit codes, add `--help` after `decode`.

## Crate features

The `tase2` crate has one feature, and it is off by default:

| Feature | Content |
|---|---|
| No feature | The BER codec, the five layers below MMS, the MMS codec, and the dissector that joins them. This part is `no_std` and needs `alloc` |
| `cli` | The program `tase2` with the command `decode`. This part uses the standard library |

The minimum Rust version is 1.100. It rises only in a minor release. The protocol crate forbids `unsafe` code.

## Documentation

The documentation is in [`docs/`](docs/). [`docs/design.md`](docs/design.md) describes the design, [`docs/decisions.md`](docs/decisions.md) records the decisions behind it, and [`docs/research/`](docs/research/) holds the research with its sources. [`docs/evidence.md`](docs/evidence.md) gives the status and the sources of each wire fact.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) to set up a development environment and to submit a change. To report a security problem, see [SECURITY.md](.github/SECURITY.md).

## License

Copyright (C) 2026 Christopher Goes

This project is licensed under the GNU General Public License, version 3 or (at your option) any later version. See [LICENSE](LICENSE) for the full text.

If you distribute a program that links the library or one of its bindings, that program must have GPL-compatible terms.
