# tase2

`tase2` is an open-source Rust implementation of ICCP, the Inter-Control Center Communications Protocol (IEC 60870-6, also known as TASE.2). Electric utilities use this protocol to exchange real-time data between control centers.

> [!NOTE]
> This project is in the design phase. It has no working code yet.

## Goals

The first purpose of the project is emulation and security research. In a cyber range, for example, emulated control centers can exchange realistic ICCP traffic. Formal certification is not a goal.

The planned scope is:

- A client and a server.
- All nine TASE.2 conformance blocks, as a long-term goal.
- An independent implementation of each protocol layer in Rust: TPKT, COTP, ISO Session, ISO Presentation, ACSE, MMS, and TASE.2.
- Bindings for Go and Python that install without a Rust toolchain.
- Support for Linux (x86_64 and aarch64, with glibc or musl), macOS (arm64), and Windows (x86_64).

## Documentation

The documentation is in [`docs/`](docs/). [`docs/design.md`](docs/design.md) describes the design, [`docs/decisions.md`](docs/decisions.md) records the decisions behind it, and [`docs/research/`](docs/research/) holds the research with its sources.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) to set up a development environment and to submit a change. To report a security problem, see [SECURITY.md](.github/SECURITY.md).

## License

Copyright (C) 2026 Christopher Goes

This project is licensed under the GNU General Public License, version 3 or (at your option) any later version. See [LICENSE](LICENSE) for the full text.

If you distribute a program that links the library or one of its bindings, that program must have GPL-compatible terms.
