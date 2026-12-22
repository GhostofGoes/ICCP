# Rust building blocks and engineering practice for a TASE.2 library

This note covers the Rust components and practices for a pure-Rust TASE.2 (ICCP, IEC 60870-6) library. The library implements TPKT, COTP class 0, ISO Session, ISO Presentation, ACSE, and MMS (ISO 9506, ASN.1 BER). It works as client and server, and it has Go and Python bindings. It is licensed under GPLv3.

Versions and dates are as of 2026-12-22. The current stable Rust release is [1.100.1](https://github.com/rust-lang/rust/releases/tag/1.100.1) (2026-11-27). The repository pins its development toolchain in [`rust-toolchain.toml`](../../rust-toolchain.toml).

"Unconfirmed" marks a statement that no source establishes. "Inference" marks a conclusion drawn from the sources that no source states.

## 0. Existing Rust work

Several Rust projects implement parts of this stack (see section 4 of the [prior art note](03-prior-art-and-test-assets.md)). These two are the most relevant to sections 1 to 3.

| Project | What it has | State |
|---|---|---|
| [janfietz/telcon-tase2](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/README.md) | A sans-I/O MMS and OSI stack (`mms-proto`) with a hand-written BER codec, and a TASE.2 layer for Blocks 1, 2, and 5. It also has a `tokio` client and server, `rustls` TLS, and fuzz targets. MIT OR Apache-2.0. | Version 0.1.0-dev, last commit 2026-06-11. `mms-proto` returned 404 on the crates.io API, so it is apparently unpublished (inference). Interoperability with vendor peers is unconfirmed. |
| [gazzasaur/rusty-iccp](https://github.com/gazzasaur/rusty-iccp/blob/57f131529bbba2c7674067bf28f15f847f36dc84/README.md) | Async crates for TPKT, COTP, Session, Presentation, ACSE, and MMS, built on `der-parser`, and a partial TASE.2 client (`rusty-iccp`, see [note 07](07-rusty-iccp-review.md)). MIT OR Apache-2.0. | [`rusty-mms`](https://crates.io/crates/rusty-mms) 0.9.3 (2026-11-07). The README roadmap marks Session as complete, but its Session conformance section still says that it is being implemented. |

## 1. ASN.1 BER

### 1.1 What the MMS module needs

The [MMS module shipped with Wireshark](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn) is a modified copy of the ISO 9506-2 ASN.1. It shows these needs:

- The module header [`DEFINITIONS ::=`](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L13) names no tag default. X.680 [reads an empty tag default as EXPLICIT](https://github.com/librasn/compiler/issues/231), and many fields then say `IMPLICIT` one by one.
- [`Data`](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L1484) is a recursive CHOICE with context tags and one extension marker.
- [`TypeSpecification`](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L1166) is also recursive.
- Service choices use tag numbers above 30, for example `[70]` and `[71]`, so the codec needs the high-tag-number form.

### 1.2 Crate comparison

| Crate | Current version (date) | License | BER from real peers | Schema support | Borrowing and allocation | `no_std` | Fuzzing and advisories |
|---|---|---|---|---|---|---|---|
| [`rasn`](https://crates.io/crates/rasn) | 0.30.0 (2026-11-02) | MIT OR Apache-2.0 | Indefinite length and constructed strings ([parser](https://github.com/librasn/rasn/blob/49a43dc3de343a39942792309d3c51ffee65bb2f/src/ber/de/parser.rs#L193)), default depth limit [128](https://github.com/librasn/rasn/blob/49a43dc3de343a39942792309d3c51ffee65bb2f/src/ber/de/config.rs#L17), and long-form lengths are read without a minimality check in that parser | Derive macros and a compiler | Owned types. `OctetString` [copies a borrowed slice](https://github.com/librasn/rasn/blob/49a43dc3de343a39942792309d3c51ffee65bb2f/src/types/strings/octet.rs#L80) into `Bytes` | [Yes, with `alloc`](https://github.com/librasn/rasn/blob/49a43dc3de343a39942792309d3c51ffee65bb2f/README.md) | [AFL++](https://github.com/librasn/rasn/blob/49a43dc3de343a39942792309d3c51ffee65bb2f/README.md), [no RustSec entry](https://github.com/rustsec/advisory-db/tree/main/crates) |
| [`asn1-rs`](https://crates.io/crates/asn1-rs) | 0.7.2 (2026-05-18), 0.8.0-beta.2 | MIT OR Apache-2.0 | BER and DER parsers with a [recursion limit of 50](https://github.com/rusticata/asn1-rs/blob/6c5e39d04263ddd7efe1e8c31d4f79d4dd5af636/src/ber/parser.rs#L8), and constructed strings are [reassembled into owned values](https://github.com/rusticata/asn1-rs/blob/6c5e39d04263ddd7efe1e8c31d4f79d4dd5af636/src/asn1_types/octetstring.rs) | [Derive macros](https://github.com/rusticata/asn1-rs/blob/6c5e39d04263ddd7efe1e8c31d4f79d4dd5af636/derive/src/lib.rs), including CHOICE, no `.asn` compiler found | [Extensive zero-copy](https://github.com/rusticata/asn1-rs/blob/6c5e39d04263ddd7efe1e8c31d4f79d4dd5af636/README.md) | Claimed, see conflicts | Has a `fuzz/` directory, [no RustSec entry](https://github.com/rustsec/advisory-db/tree/main/crates) |
| [`der`](https://crates.io/crates/der) | 0.8.3 (2026-10-25) | Apache-2.0 OR MIT | A [strict subset of BER](https://github.com/RustCrypto/formats/blob/5c1cd0e4565d18f5dec08143a086a9011a97f390/der/src/encoding_rules.rs#L9) behind a feature. It [rejects definite-length constructed strings](https://github.com/RustCrypto/formats/blob/5c1cd0e4565d18f5dec08143a086a9011a97f390/der/src/bytes.rs#L170) | [Derive macros](https://github.com/RustCrypto/formats/tree/5c1cd0e4565d18f5dec08143a086a9011a97f390/der_derive) for CHOICE, tagging, and extensibility | Borrowed and owned types, [heapless core](https://docs.rs/der/latest/der/) | Yes, without `alloc` | 0.8.3 [fixed a stack overflow on nested BER indefinite lengths](https://github.com/RustCrypto/formats/blob/5c1cd0e4565d18f5dec08143a086a9011a97f390/der/CHANGELOG.md) |
| [`bcder`](https://crates.io/crates/bcder) | 0.7.7 (2026-06-08) | BSD-3-Clause | [BER, CER, DER](https://github.com/NLnetLabs/bcder/blob/fd1db96648ec38594f3344e649c8f4b5582a30b4/src/mode.rs) with indefinite length and [constructed octet strings](https://github.com/NLnetLabs/bcder/blob/fd1db96648ec38594f3344e649c8f4b5582a30b4/src/string/octet.rs) | Hand-written code, no compiler found | Built on [`bytes`](https://github.com/NLnetLabs/bcder/blob/fd1db96648ec38594f3344e649c8f4b5582a30b4/Cargo.toml) | No `no_std` attribute in [`lib.rs`](https://github.com/NLnetLabs/bcder/blob/fd1db96648ec38594f3344e649c8f4b5582a30b4/src/lib.rs) | Fuzz targets, [RUSTSEC-2023-0062](https://rustsec.org/advisories/RUSTSEC-2023-0062.html) (panics, fixed in 0.7.3) |
| [`yasna`](https://crates.io/crates/yasna) | 0.6.0 (2026-03-14) | MIT OR Apache-2.0 | BER with indefinite length, [depth limit 100](https://github.com/qnighy/yasna.rs/blob/3c7f2ba61cfb59c478137051a7e79ad8af0e2247/src/reader/mod.rs#L129). The README says the library [is at an early stage](https://github.com/qnighy/yasna.rs/blob/3c7f2ba61cfb59c478137051a7e79ad8af0e2247/README.md) | Hand-written code | Byte strings are [returned as `Vec`](https://github.com/qnighy/yasna.rs/blob/3c7f2ba61cfb59c478137051a7e79ad8af0e2247/src/reader/mod.rs) | [Yes, with `alloc`](https://github.com/qnighy/yasna.rs/blob/3c7f2ba61cfb59c478137051a7e79ad8af0e2247/CHANGELOG.md) | Fuzz targets, [no RustSec entry](https://github.com/rustsec/advisory-db/tree/main/crates) |
| [`asn1_der`](https://crates.io/crates/asn1_der) | 0.7.7 (2026-02-18) | BSD-2-Clause OR MIT | [DER only](https://github.com/KizzyCode/asn1_der-rust/blob/88f260a7dcafd87c62e51ee4d9626365ae333091/README.md) | No `.asn` compiler found | Zero-copy views | Yes | [RUSTSEC-2019-0007](https://rustsec.org/advisories/RUSTSEC-2019-0007.html) (allocation abort) |
| [`synta`](https://crates.io/crates/synta) | 0.5.2 (2026-12-06) | MIT OR Apache-2.0 | [States BER, DER, CER](https://docs.rs/synta/latest/synta/), indefinite length and constructed strings unconfirmed | [`synta-codegen`](https://docs.rs/synta-codegen/latest/synta_codegen/) compiles modules | Zero-copy where possible | With `alloc` | Unconfirmed |

Other options do not fit. [`asn1`](https://crates.io/crates/asn1) (0.25.1, 2026-11-30, BSD-3-Clause) is not in the table because its BER support is unconfirmed. [`asn1-codecs`](https://crates.io/crates/asn1-codecs) (0.7.2, 2025-08-26) lists [BER as planned work](https://docs.rs/crate/asn1-codecs/latest/source/README.md) in its README.

The MIT, BSD, and ISC licenses are [compatible with the GPL](https://www.gnu.org/licenses/license-list.html), and Apache-2.0 is compatible with GPLv3. All crates in the table therefore fit a GPLv3 project.

### 1.3 Code generation with `rasn-compiler`

[`rasn-compiler`](https://crates.io/crates/rasn-compiler) 0.16.0 (2025-12-31, MIT/Apache-2.0, MSRV 1.82) [generates `rasn` types from `.asn` files](https://github.com/librasn/compiler/blob/1f2630c740aee1b9228d031b394f2fb3ad7d4d63/README.md), in `build.rs` or ahead of time. The README says it is not a validating tool. The [repository](https://github.com/librasn/compiler) had no push after 2026-01-19. `rasn` itself can express explicit tags, CHOICE, and extension additions in derive attributes, as the examples in the issues below show. These open issues affect MMS:

- [compiler#231](https://github.com/librasn/compiler/issues/231): an empty tag default is not treated as EXPLICIT. This matches the MMS module header, so generated tags can be wrong unless the header is changed to `EXPLICIT TAGS`.
- [compiler#229](https://github.com/librasn/compiler/issues/229): whitespace before a comma breaks parsing of extension markers.
- [rasn#593](https://github.com/librasn/rasn/issues/593): the BER decoder fails on unknown extension additions in extensible SEQUENCE and SET types.

Recursive types had bugs that are now closed ([compiler#95](https://github.com/librasn/compiler/issues/95)). Whether 0.16.0 compiles the whole MMS module without manual edits is unconfirmed.

### 1.4 Hand-written BER

A hand-written codec is a realistic size. In telcon-tase2, the [BER module](https://github.com/janfietz/telcon-tase2/tree/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/ber) has a borrowed reader, indefinite-length scanning without recursion, and a [depth cap of 32](https://github.com/janfietz/telcon-tase2/blob/c84e119564d80d2b5484fbb211ff0565945104c5/crates/mms-proto/src/ber/reader.rs#L21) in roughly 2,000 lines. The cost is that the project owns every parsing defect.

### 1.5 Benchmarks

`rasn` has [Criterion and iai benchmarks](https://github.com/librasn/rasn/tree/49a43dc3de343a39942792309d3c51ffee65bb2f/benches), and [0.29.0 changed BER performance](https://github.com/librasn/rasn/blob/49a43dc3de343a39942792309d3c51ffee65bb2f/CHANGELOG.md) (custom parser in place of `nom`, single output buffer). Published BER figures that compare these crates are unconfirmed.

### 1.6 Recommendation

Use a hand-written BER and MMS codec for the data path. Decode into borrowed views. Encode with definite lengths into a caller-provided buffer. Accept indefinite and non-minimal lengths and constructed strings. Enforce depth, element-count, and size limits.

Reasons:

- Owned `rasn` types allocate for each string and each `SEQUENCE OF`. A telemetry report then costs several allocations for each point (inference).
- The open issues in 1.3 hit features that MMS uses.
- The protocol subset is small compared with a general ASN.1 framework.

Runner-up: `rasn` with `rasn-compiler`. If development speed matters more than per-point cost, use it. Even with a hand-written codec, `rasn` is useful as a test-only differential oracle. Another path is to start from `mms-proto` of telcon-tase2, after a code review and interoperability tests.

## 2. Protocol core architecture

### 2.1 The sans-I/O pattern

A sans-I/O implementation [contains no network I/O](https://sans-io.readthedocs.io/how-to-sans-io.html). The caller passes bytes in and takes bytes and events out.

- [`quinn-proto`](https://docs.rs/quinn-proto/latest/quinn_proto/) is a deterministic QUIC state machine with no networking code and no timestamps from the operating system.
- [`str0m`](https://docs.rs/str0m/latest/str0m/) has no threads and no async tasks. Its output is events, network data, and the next timeout.
- The [Firezone design note](https://www.firezone.dev/blog/sans-io) (2024) gives the usual API: `handle_input`, `poll_transmit`, `handle_timeout`, `poll_timeout`, with `Instant` passed in as an argument.
- [`rustls`](https://docs.rs/rustls/latest/rustls/) 0.23 does no I/O: the caller moves TLS bytes with `read_tls` and `write_tls`.
- [`h2`](https://docs.rs/h2/latest/h2/client/fn.handshake.html) is not sans-I/O. It is async-first and generic over `AsyncRead + AsyncWrite`. It is [independent of TCP and TLS](https://docs.rs/h2/latest/h2/), which is a different property.

In 2026, the `rustls` project [removed its unbuffered API](https://github.com/rustls/rustls/pull/2905) on the 0.24 development branch. The purpose is a replacement API that shares more code with the high-level one. Plan the transport layer so that a `rustls` 0.24 upgrade stays local.

### 2.2 Trade-offs

| Topic | Sans-I/O core | Async-first on `tokio` |
|---|---|---|
| Testing | Bytes in, bytes out, [no mocks](https://sans-io.readthedocs.io/how-to-sans-io.html), and time is an argument | Needs a runtime and in-memory streams |
| Fuzzing | The whole state machine can be a fuzz target, and [telcon-tase2 does this](https://github.com/janfietz/telcon-tase2/tree/c84e119564d80d2b5484fbb211ff0565945104c5/fuzz/fuzz_targets) | Harder to drive deterministically (inference) |
| Cancellation | Core calls are synchronous, so only the driver faces cancellation | Each `.await` is a [cancellation point](https://docs.rs/tokio/latest/tokio/macro.select.html) |
| Code | [Sequential flows need more code](https://www.firezone.dev/blog/sans-io), and timer mistakes can busy-loop | Multi-step exchanges read top to bottom |
| FFI | A C ABI can wrap the core directly, or a driver with its own thread (inference) | The FFI layer must own a runtime (section 3) |
| Python asyncio | A pure asyncio driver is possible (inference) | [`pyo3-async-runtimes`](https://docs.rs/pyo3-async-runtimes/latest/pyo3_async_runtimes/) converts Rust futures to Python awaitables |

An ICCP server sends reports on timers and state changes while it serves requests. The core therefore needs an explicit timer interface and an outbound queue with a bound.

### 2.3 Recommendation

Use a sans-I/O core for COTP, Session, Presentation, ACSE, MMS, and TASE.2, with a thin `tokio` driver crate above it. It gives one protocol implementation for blocking, async, and test use, and it isolates the parser for fuzzing.

Runner-up: an async-first design that is generic over `AsyncRead + AsyncWrite`, as `h2` is. It is simpler to write and ties every user and binding to a runtime.

## 3. Async runtime and I/O

### 3.1 Async and blocking APIs

The [Tokio bridging guide](https://tokio.rs/tokio/topics/bridging) gives three patterns:

1. A `current_thread` runtime owned by a wrapper, driven with `block_on`. Spawned tasks run only during `block_on`.
2. A `multi_thread` runtime with `spawn`, so background work continues between calls.
3. A runtime on its own thread that receives work through channels. The guide calls it the most flexible.

[`block_on` panics inside an async context](https://docs.rs/tokio/latest/tokio/runtime/struct.Runtime.html). [`reqwest::blocking`](https://docs.rs/reqwest/latest/reqwest/blocking/index.html) has the same rule and documents it. An ICCP association needs background work (reports, keepalive, inbound requests), so pattern 1 alone does not fit.

### 3.2 Cancellation, timeouts, and shutdown

- The [Tokio `select` documentation](https://docs.rs/tokio/latest/tokio/macro.select.html) lists `read`, `write`, and `mpsc::Receiver::recv` as cancel safe. It lists `read_exact` and `write_all` as not cancel safe. Keep partial-frame state in the codec, not in a future.
- [`tokio::time::timeout` cancels by dropping the future](https://docs.rs/tokio/latest/tokio/time/fn.timeout.html), and a future that never yields can exceed it.
- A dropped request future does not tell the MMS peer anything. The driver must still match or discard the late response by invoke ID (inference).
- [`CancellationToken` and `TaskTracker`](https://tokio.rs/tokio/topics/shutdown) are the documented tools for shutdown.
- [Dropping a runtime blocks](https://docs.rs/tokio/latest/tokio/runtime/struct.Runtime.html). `shutdown_timeout` bounds the wait and leaks what did not stop.

### 3.3 A runtime behind FFI

- An [`extern "C"` function aborts the process on a panic](https://doc.rust-lang.org/reference/items/functions.html#unwinding). To return an error code, [catch the unwind](https://doc.rust-lang.org/std/panic/fn.catch_unwind.html) first. This does not work with `panic = "abort"`.
- In Go, C code [must not keep an unpinned Go pointer](https://pkg.go.dev/cmd/cgo) after a call returns. Pass callback state through [`cgo.Handle` and a C gateway function](https://go.dev/wiki/cgo).
- In Python, [release the interpreter with `Python::detach`](https://pyo3.rs/latest/parallelism.html) around blocking calls.
- PyO3 0.30 [assumes modules are safe for free-threaded Python](https://pyo3.rs/latest/free-threading.html), so shared state needs real locks.
- PyO3 [`async fn` support](https://pyo3.rs/latest/async-await.html) is still in development. When the asyncio future is cancelled, [`pyo3-async-runtimes`](https://crates.io/crates/pyo3-async-runtimes) 0.30.0 (2026-10-15, Apache-2.0) [cancels the Rust future](https://github.com/PyO3/pyo3-async-runtimes/blob/137f180df167987b27537c4ded024c1c68b65175/src/generic.rs#L502) too. The crate can also [use a runtime](https://docs.rs/pyo3-async-runtimes/latest/pyo3_async_runtimes/tokio/fn.init_with_runtime.html) that the library supplies.

Current versions: [`tokio`](https://crates.io/crates/tokio) 1.55.0 (2026-12-20, MIT, MSRV 1.85), with [LTS lines 1.51 and 1.53](https://github.com/tokio-rs/tokio/blob/5215cd5653846f36a767c8a8e3da9801a5fc750a/README.md) (MSRV 1.71). Do not allow 1.54.0: [RUSTSEC-2026-0384](https://rustsec.org/advisories/RUSTSEC-2026-0384.html) is a race in `Interval`. [`pyo3`](https://crates.io/crates/pyo3) is 0.30.1 (2026-10-14).

### 3.4 Recommendation

Let the FFI crate own one `multi_thread` runtime with a small fixed thread count, created on first use, with an explicit shutdown call. Run one task for each association and talk to it through bounded channels. For Go, export blocking calls that return batches, so that Go pulls events and C does not call into Go. For Python, offer blocking calls that detach and asyncio calls through `pyo3-async-runtimes`. Report the queue overflow policy (block, drop oldest, or close) as part of the API.

Runner-up: callbacks from Rust threads into Go and Python. It gives lower latency and brings re-entrancy, thread attachment, and lifetime problems.

## 4. TLS

### 4.1 Requirements from IEC 62351-3

[IEC 62351-3:2023](https://webstore.iec.ch/en/publication/68410) (edition 2.0, 2023-06-06) profiles TLS 1.2 and 1.3 for TCP protocols. The clause text is paywalled. The next items come from a [third-party Go implementation](https://pkg.go.dev/github.com/cB-Sigma/iec62351/tlsprofile), are second-hand, and are unconfirmed against the standard:

- Both sides authenticate with certificates.
- TLS 1.2 uses renegotiation and resumption at set intervals. TLS 1.3 uses KeyUpdate.
- Certificates are checked for revocation again on open connections.
- [`TLS_RSA_WITH_AES_128_CBC_SHA256` is mandatory](https://github.com/cB-Sigma/iec62351/blob/5d6f6808855d2aafd70016d81864ee0d006bd1e5/tlsprofile/settings.go#L301), with `encrypt_then_mac`.

The same author reports that [Go `crypto/tls` needs a fork](https://github.com/cB-Sigma/iec62351/blob/5d6f6808855d2aafd70016d81864ee0d006bd1e5/README.md) to meet the profile.

### 4.2 Library comparison

| | [`rustls`](https://crates.io/crates/rustls) | [`openssl`](https://crates.io/crates/openssl) | [`native-tls`](https://crates.io/crates/native-tls) |
|---|---|---|---|
| Version (date) | 0.23.49 (2026-12-11), 0.24.0-dev.4 | 0.10.83 (2026-12-19) | 0.2.18 (2026-02-18) |
| License of the crate | Apache-2.0 OR ISC OR MIT | Apache-2.0 | MIT OR Apache-2.0 |
| TLS 1.2 and 1.3 | [Yes](https://docs.rs/rustls/latest/rustls/) | [OpenSSL 1.0.2 to 4.x, LibreSSL](https://docs.rs/openssl/latest/openssl/) | Backend per platform. On macOS, [TLS 1.3 falls back to 1.2](https://github.com/rust-native-tls/rust-native-tls/blob/ea5426e0847652ca3dd780b69a351b06de91dfd6/src/imp/security_framework.rs#L379) |
| TLS 1.2 renegotiation | [Not supported](https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html) | The C library supports it. The crate has options and alerts for it, and [no binding to start one was found](https://github.com/rust-openssl/rust-openssl/blob/9c5f0774d476db2e4278259fa5688e6651752d1e/openssl/src/ssl/mod.rs) | Unconfirmed |
| Non-forward-secret and MAC-then-encrypt suites | [Not supported](https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html) | Unconfirmed | Unconfirmed |
| TLS 1.3 KeyUpdate | [`refresh_traffic_keys`](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/rustls/src/conn/mod.rs#L181) | No binding found | Unconfirmed |
| CRLs | [`with_crls` on both verifiers](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/rustls/src/webpki/client_verifier.rs#L104) | Unconfirmed | Unconfirmed |

[`tokio-rustls`](https://crates.io/crates/tokio-rustls) is 0.26.6 (2026-09-28).

Require `rustls` 0.23.46 or later: [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html), [-0346](https://rustsec.org/advisories/RUSTSEC-2026-0346.html), [-0348](https://rustsec.org/advisories/RUSTSEC-2026-0348.html), and [-0349](https://rustsec.org/advisories/RUSTSEC-2026-0349.html) are fixed by then.

### 4.3 Crypto provider

`ring` is on its way out of `rustls`. [0.23.48 deprecated the `ring` default provider](https://github.com/rustls/rustls/releases/tag/v%2F0.23.48) because `ring` has no post-quantum algorithms, and the 0.24 branch [dropped the provider](https://github.com/rustls/rustls/pull/3499) on 2026-12-07. From 0.24 the [application must pass a provider explicitly](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/README.md).

| | [`aws-lc-rs`](https://crates.io/crates/aws-lc-rs) 1.20.0 (2026-12-12) | [`ring`](https://crates.io/crates/ring) 0.17.14 (2025-03-11) |
|---|---|---|
| Linux glibc and musl (x86_64, aarch64) | [C/C++ compiler only](https://github.com/aws/aws-lc-rs/blob/47a19dfde1c111db7d5ee7dcbe06b5d1b420d4f7/book/src/requirements/linux.md), no CMake or bindgen | [C compiler, plus a target sysroot to cross-compile](https://github.com/briansmith/ring/blob/2fe4f13d6e5139b946982759e9fe29644f0b67ef/BUILDING.md) |
| macOS | [C compiler](https://github.com/aws/aws-lc-rs/blob/47a19dfde1c111db7d5ee7dcbe06b5d1b420d4f7/book/src/requirements/apple.md) | C compiler |
| Windows | [C compiler and NASM, or prebuilt NASM objects](https://github.com/aws/aws-lc-rs/blob/47a19dfde1c111db7d5ee7dcbe06b5d1b420d4f7/book/src/requirements/windows.md) | [Visual Studio Build Tools](https://github.com/briansmith/ring/blob/2fe4f13d6e5139b946982759e9fe29644f0b67ef/BUILDING.md), and ARM64 also needs clang |
| FIPS | [Optional, and needs CMake and Go](https://github.com/aws/aws-lc-rs/blob/47a19dfde1c111db7d5ee7dcbe06b5d1b420d4f7/book/src/platform_support.md) | None |

License point for GPLv3: `aws-lc-sys` 0.38.0 and earlier declare [`... AND OpenSSL`](https://crates.io/crates/aws-lc-sys/versions) in their license expression. The original OpenSSL license is [incompatible](https://www.gnu.org/licenses/license-list.html) with the GPL. Versions 0.39.0 (2026-03-19) and later do not declare it, because the [AWS-LC license](https://github.com/aws/aws-lc/blob/6cdb0f2009619db419eb7ad5c1892622e4d62a97/LICENSE#L45) states that OpenSSL-derived code is now Apache-2.0. Require `aws-lc-sys` 0.39.0 or later and keep `OpenSSL` out of the license allow list.

### 4.4 Recommendation

Use `rustls` with `aws-lc-rs` as the default, behind a transport interface that the sans-I/O core does not see. It is memory safe and builds on all four targets with a C compiler.

State plainly that the project does not claim full IEC 62351-3 conformance. TLS 1.2 renegotiation is missing. The CBC suite above is also missing, and a second-hand source calls it mandatory (unconfirmed).

Runner-up: an optional OpenSSL backend. If conformance with TLS 1.2 peers is a requirement, add it. It needs a C dependency, and starting a renegotiation probably needs a small `unsafe` binding (inference). OpenSSL 3 is [Apache-2.0 and so compatible with GPLv3](https://www.gnu.org/licenses/license-list.html). `native-tls` is not recommended because of the macOS limit.

## 5. Testing and robustness

| Tool | Version (date) | Use | Limits |
|---|---|---|---|
| [`cargo-fuzz`](https://crates.io/crates/cargo-fuzz) | 0.13.2 (2026-06-09) | libFuzzer targets for each decoder and for the state machine | [Nightly, x86-64 or AArch64, Unix only](https://github.com/rust-fuzz/cargo-fuzz/blob/987039d068af5c1ec2631fb1946e9ac834a2bf91/README.md) |
| [`afl`](https://crates.io/crates/afl) | 0.19.2 (2026-12-05) | Second engine on the same targets, [`rasn` uses it](https://github.com/librasn/rasn/blob/49a43dc3de343a39942792309d3c51ffee65bb2f/fuzzing/Cargo.toml) | Separate build setup |
| [`arbitrary`](https://crates.io/crates/arbitrary) | 1.5.0 (2026-10-06) | Structured inputs: PDU trees and event sequences | |
| [`proptest`](https://crates.io/crates/proptest) | 1.12.0 (2026-10-10), MSRV 1.88 | Round-trip and state-machine properties on stable Rust | |
| [`bolero`](https://crates.io/crates/bolero) | 0.13.7 (2026-10-03) | [One test target for several engines](https://github.com/camshaft/bolero/blob/968b6b3510acbc22123e035278b1665e671a4c21/book/src/features/unified-interface.md) | An extra layer to learn |
| [`cargo-mutants`](https://crates.io/crates/cargo-mutants) | 27.1.0 (2026-06-02), MSRV 1.88 | [Finds code that tests do not check](https://github.com/sourcefrog/cargo-mutants/blob/a7a932249b050727a9b38b39ec747474d2e28371/README.md) | Needs tests that are not flaky |
| [Miri](https://github.com/rust-lang/miri) | toolchain component | Finds undefined behavior in `unsafe` code | [No networking, little FFI support, one execution per run](https://github.com/rust-lang/miri/blob/4df06ab4aa5d520159192dc754a2c916e0862135/README.md) |
| [Sanitizers](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html) | `-Zsanitizer`, unstable | ASan, LSan, TSan, MSan on the FFI boundary | Nightly, and support differs by target |

The OSS-Fuzz [acceptance criteria](https://google.github.io/oss-fuzz/getting-started/accepting-new-projects/) ask for a significant user base or critical importance to global infrastructure. That page states no license condition beyond open source, so GPLv3 is apparently acceptable (inference). A new project is unlikely to meet the user-base test at first. The [OSS-Fuzz Rust guide](https://google.github.io/oss-fuzz/getting-started/new-project-guide/rust-lang/) states that Rust projects on OSS-Fuzz use only `cargo fuzz` with libFuzzer and AddressSanitizer. [ClusterFuzzLite](https://google.github.io/clusterfuzzlite/) runs Rust fuzzing in GitHub Actions or GitLab CI without acceptance.

Test cases that the protocol needs, from the crate advisories and changelogs above: deep nesting in both length forms, huge declared lengths, truncation at each byte, constructed strings, and unknown extension additions.

### Recommendation

Use these tools:

- `proptest` in normal CI.
- `cargo-fuzz` targets for TPKT, COTP, Session, Presentation, ACSE, MMS, and the state machine.
- Short fuzz runs on each pull request through ClusterFuzzLite.
- Scheduled `cargo-mutants`.
- Miri plus AddressSanitizer on the FFI crate.

Keep a committed corpus of captured frames. Differential tests against another implementation catch errors that fuzzing cannot.

Runner-up: `bolero` as the single front end. It reduces duplicate test targets and adds a dependency between the project and the engines.

## 6. Workspace and code policy

### 6.1 Layout

Mature protocol projects split the protocol from the I/O: [quinn](https://github.com/quinn-rs/quinn/blob/72f03d46210409be84d57368461779e8e5e80e9a/Cargo.toml) has `quinn-proto`, `quinn-udp`, and `quinn`. [rustls](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/Cargo.toml) separates the core, providers, test support, and benchmarks. A layout for this project (names are placeholders):

| Crate | Content | `unsafe` |
|---|---|---|
| `mms-proto` | BER, TPKT, COTP, Session, Presentation, ACSE, MMS, all sans-I/O | forbidden |
| `tase2-proto` | TASE.2 objects, transfer sets, bilateral tables, all sans-I/O | forbidden |
| `tase2` | `tokio` driver, TLS, blocking API | forbidden |
| `tase2-ffi` | C ABI | allowed |
| `tase2-python` | PyO3 module | allowed |

### 6.2 MSRV

`rust-version` states the [supported toolchain](https://doc.rust-lang.org/cargo/reference/rust-version.html). [Resolver 3](https://doc.rust-lang.org/cargo/reference/resolver.html), the default for edition 2024, prefers dependency versions that match it. Published policies differ:

- [rustls](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/SECURITY.md): no more recent than 9 releases back, about 12 months. The current value is 1.85.
- [tokio](https://github.com/tokio-rs/tokio/blob/5215cd5653846f36a767c8a8e3da9801a5fc750a/README.md): at least 6 months old, and raised only in a minor release.
- [quinn](https://github.com/quinn-rs/quinn/blob/72f03d46210409be84d57368461779e8e5e80e9a/README.md): at least 6 months old at release time. The current value is 1.88.

### 6.3 `unsafe`

`rustls` puts [`#![forbid(unsafe_code)]`](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/rustls/src/lib.rs#L295) in its core. In edition 2024, [`no_mangle` must be written `#[unsafe(no_mangle)]`](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-attributes.html), so a crate that exports C symbols cannot forbid unsafe code.

### 6.4 Errors

The [API guidelines](https://rust-lang.github.io/api-guidelines/interoperability.html) ask for `Error + Send + Sync`, never `()`, and short lowercase messages. [`thiserror`](https://docs.rs/thiserror/latest/thiserror/) 2.0.21 does not appear in the public API. Across the C ABI, map errors to stable numeric codes plus a message (opinion).

### 6.5 Logging across FFI

- A library [must not call `set_global_default`](https://docs.rs/tracing/latest/tracing/). [`tracing`](https://crates.io/crates/tracing) 0.1.45 has a `log` feature for users of the `log` crate.
- [`pyo3-log`](https://docs.rs/pyo3-log/latest/pyo3_log/) 0.13.5 forwards `log` records to Python `logging`. It takes the interpreter lock and caches levels. If the caller does not detach, it can deadlock.
- For C and Go, offer a registered log sink or a pollable queue with a level filter in Rust (inference).
- Never log key material. `rustls` had to fix [`Debug` implementations that included session secrets](https://rustsec.org/advisories/RUSTSEC-2026-0346.html).

### 6.6 Features

Cargo [unifies features](https://doc.rust-lang.org/cargo/reference/features.html), so features must be additive. Avoid mutually exclusive features. Removing a feature is a breaking change. For TLS, use features such as `tls` and `tls-openssl` that can both be on, and select the backend at run time.

### 6.7 Binding artifacts

The [Rust Reference](https://doc.rust-lang.org/reference/linkage.html) says that a `cdylib` is for loading from another language. It also says that a `staticlib` bundles all Rust dependencies. `x86_64-unknown-linux-musl` links the C runtime statically by default, so a shared library there needs `-C target-feature=-crt-static` (inference). Generators: [`cbindgen`](https://crates.io/crates/cbindgen) 0.29.4 (MPL-2.0) for C headers, and [`uniffi`](https://crates.io/crates/uniffi) 0.33.0 (MPL-2.0). According to [its README](https://github.com/NordSecurity/uniffi-bindgen-go/blob/0b7fb4ceef12021bd7f790cc516fa9133e001813/README.md), the Go generator for UniFFI targets uniffi 0.31.0. For Python wheels, the [PyO3 guide](https://pyo3.rs/latest/building-and-distribution.html) says that free-threaded CPython cannot load `abi3` wheels, and that `abi3t` covers it from Python 3.15. Free-threaded 3.14 needs a `cp314t` wheel ([note 05](05-language-bindings.md), section 1.2).

### Recommendation

Use the five-crate layout, `forbid(unsafe_code)` in the protocol and driver crates, `thiserror`, `tracing` with no subscriber in libraries, additive features, and `rust-version = "1.88"`. 1.88 is older than the pinned development toolchain, matches quinn, and covers the library and test dependencies listed here. Tools such as `cargo-deny` need a newer toolchain in CI. Raise it only in a minor release.

Runner-up: two published crates (protocol and everything else) and MSRV 1.95. It is less release work and supports fewer distributions.

The owner chose a layout of two crates ([decision M13](../decisions.md)) and kept the minimum Rust version at 1.88 (decision V1). Decision K22 later raised the minimum to 1.100.

## 7. Release and supply chain

### 7.1 Licenses

[`cargo-deny`](https://crates.io/crates/cargo-deny) 0.22.3 (2026-12-03, MSRV 1.95) [denies every license](https://github.com/EmbarkStudios/cargo-deny/blob/20320c6fdfe3ca25572a6bdd67509079f6df5150/docs/src/checks/licenses/cfg.md) that is not in `allow`. It treats GNU identifiers strictly, so write `GPL-3.0-only` or `GPL-3.0-or-later` exactly.

From the [FSF license list](https://www.gnu.org/licenses/license-list.html):

| Compatible with GPLv3 | Not compatible |
|---|---|
| MIT (Expat), BSD-2-Clause, BSD-3-Clause, ISC, Apache-2.0, Zlib, Unicode-3.0, CC0-1.0, MPL-2.0 (through its section 3.3) | Original OpenSSL license, 4-clause BSD, CDDL-1.0, MPL-1.1 without a GPL option, EPL-2.0 without a secondary-license designation |

[`webpki-roots`](https://crates.io/crates/webpki-roots) is CDLA-Permissive-2.0. Its GPL compatibility is unconfirmed. ICCP links usually use a private PKI, so the crate is probably not needed (inference). Apache-2.0 compatibility with GPLv3 [goes in one direction](https://www.apache.org/licenses/GPL-compatibility.html) only.

### 7.2 Compatibility and release tools

- [`cargo-semver-checks`](https://crates.io/crates/cargo-semver-checks) 0.52.0 (2026-12-02) [does not catch every SemVer break](https://github.com/obi1kenobi/cargo-semver-checks/blob/b343916fbf914a0029b1d0978ec043d0b38d62c0/README.md). It checks the Rust API. Check the C ABI separately, for example with a diff of the generated header (opinion).
- [`release-plz`](https://crates.io/crates/release-plz) 0.5.0 (2026-12-03) [keeps a release pull request, writes the changelog, runs `cargo semver-checks`, and publishes](https://github.com/release-plz/release-plz/blob/0daa0a154c7e78ad8388c53be3e95db8419664b7/README.md).
- [`dist` (`cargo-dist`)](https://crates.io/crates/cargo-dist) 0.34.0 (2026-11-02) [distributes application binaries](https://github.com/axodotdev/cargo-dist/blob/96b686daf95ec7cefa58e1a4a83d3772ccbe4f91/README.md). It is not the tool for publishing library crates (inference).

### 7.3 Trusted publishing

crates.io [Trusted Publishing](https://crates.io/docs/trusted-publishing) exchanges a CI OIDC token for a token that expires after 30 minutes. It supports GitHub Actions, and GitLab CI in public beta. The [first release of each crate still needs an API token](https://github.com/rust-lang/crates.io/blob/902c2ab84e947d6f9c0973ef07f7852cc80b6308/svelte/src/routes/docs/trusted-publishing/+page.svelte). In GitHub Actions, use [`rust-lang/crates-io-auth-action`](https://github.com/rust-lang/crates-io-auth-action) with `id-token: write`.

### Recommendation

Run `cargo-deny` (licenses, advisories, bans, sources) and `cargo-semver-checks` in CI, and release with `release-plz` and Trusted Publishing. It needs no long-lived registry secret. Build Python wheels and C libraries in separate jobs.

[Decision M21](../decisions.md) chose Releasaurus in place of `release-plz` for the release pull request, the changelog, and the tag.

Runner-up: a hand-written tag workflow with `crates-io-auth-action`. It is easier to audit and more manual.

## 8. Performance at high point counts

- [`Bytes`](https://docs.rs/bytes/latest/bytes/struct.Bytes.html) 1.x clones and slices by reference count. A small slice keeps the whole receive buffer alive (inference from the shared-storage design), so copy values that outlive the PDU. [`bytes`](https://crates.io/crates/bytes) is 1.12.2 (2026-11-17). Require 1.11.1 or later because of [RUSTSEC-2026-0007](https://rustsec.org/advisories/RUSTSEC-2026-0007.html).
- MMS values are a [recursive CHOICE](https://github.com/wireshark/wireshark/blob/9872f11a5ec86ee5cf8c97757ca7c36f00be48da/epan/dissectors/asn1/mms/mms.asn#L1484). An owned tree costs an allocation for each structure and string. A borrowed iterator over the report buffer can visit points without one (inference).
- Encode into a reused buffer. `rasn` offers [`encode_buf`](https://docs.rs/rasn/latest/rasn/ber/index.html) for this.
- Cross the FFI boundary in batches. Go 1.26 [cut baseline cgo overhead by about 30%](https://go.dev/doc/go1.26), and each call still has a fixed cost. A third-party benchmark reports [28.55 ns falling to 19.02 ns](https://saraikin.com/posts/go-1-26-features/) on one machine (second-hand).
- PyO3 can accept [`bytes` as a borrowed `&[u8]`](https://pyo3.rs/latest/conversions/tables.html) slice. Converting Rust library types to Python objects has a cost, so one Python object for each point is the expensive shape.
- Bound every queue. A slow consumer of reports must not grow memory without limit.

### Recommendation

Keep names and types resolved once, at dataset definition time, and give each point an integer index. Deliver a report as a batch of parallel arrays (index, value, quality, timestamp) that the binding reuses. Offer the convenient per-point object API above the batch API. Measure allocations per report in a benchmark from the first version.

Runner-up: a callback for each point, which is simple and pays the FFI cost per point. When callers need the full structure, a slab or arena for the decoded tree is another option.

## Conflicts between sources

- `ring` provider: the [`rustls` README on the main branch](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/README.md) still lists `rustls-ring` as a first-party provider. [PR 3499](https://github.com/rustls/rustls/pull/3499), titled "Drop the ring crypto provider", merged on 2026-12-07, before that README revision, and the [workspace members](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/Cargo.toml) do not include it. The README is probably stale.
- `ring` maintenance: [RUSTSEC-2025-0007](https://rustsec.org/advisories/RUSTSEC-2025-0007.html) called `ring` unmaintained and was withdrawn two days later.
- `asn1-rs` `no_std`: the [README](https://github.com/rusticata/asn1-rs/blob/6c5e39d04263ddd7efe1e8c31d4f79d4dd5af636/README.md) claims it, and the [manifest on the same commit](https://github.com/rusticata/asn1-rs/blob/6c5e39d04263ddd7efe1e8c31d4f79d4dd5af636/Cargo.toml) enables the `std` feature of `nom` unconditionally.

## Not retrieved

| URL | Reason |
|---|---|
| <https://cdn.standards.iteh.ai/samples/105100/b7a344cdd98f47e4a67e4a94e9df50b5/IEC-62351-3-2023.pdf> | Publisher sample, and text extraction failed |
| <https://bencher.dev/perf/rasn/plots> | HTTP 403 |
| <https://github.com/aklira/igs-iec104/issues/4> | Repository not resolvable, and it reportedly lists `rustls` gaps against IEC 62351-3 |

## Open questions

1. Is IEC 62351-3 conformance a release requirement, or is strong TLS with mutual authentication enough?
2. Which peers must interoperate, and do they need TLS 1.2 renegotiation or CBC suites?
3. Build the MMS stack from new code, or start from or contribute to `telcon-tase2`? Settled by [decisions D1, R1, and U1](../decisions.md): the project stays independent.
4. `GPL-3.0-only` or `GPL-3.0-or-later`? Is GPL acceptable for Go and Python programs that link the library? Decision I1 settles the identifier: `GPL-3.0-or-later`.
5. Can the repository carry the ISO 9506 ASN.1 module or a copy from another project? Its redistribution terms are unconfirmed, and Wireshark is a GPL project with its own notices. Settled by decision D11: no `.asn` file enters the repository.
6. Are captures from real peers available for the fuzz corpus and differential tests, and can they be published?
7. Which targets must the bindings ship: musl, Windows, ARM64? Settled by decision F11: Linux x86_64 and aarch64 (glibc and musl), macOS arm64, and Windows x86_64.
8. What point count and report rate define "high rate"? A benchmark needs a number. Settled by decision M1: 250,000 points in one process, and 100,000 updates each second for each binding.
9. Do IEC 62351-4 (MMS application security) requirements apply?

## Sources

| Title | Publisher | Year | URL |
|---|---|---|---|
| Crate pages and version data. ASN.1: rasn, rasn-compiler, asn1-rs, asn1, der, bcder, yasna, asn1_der, synta, asn1-codecs. Protocol and runtime: rusty-mms, tokio, tokio-rustls. TLS and crypto: rustls, rustls-ring, openssl, native-tls, aws-lc-rs, aws-lc-sys, ring. Bindings: pyo3, pyo3-async-runtimes, pyo3-log, cbindgen, uniffi. Utility: bytes, tracing, thiserror, webpki-roots. Testing: cargo-fuzz, afl, arbitrary, proptest, bolero, cargo-mutants. Release: cargo-deny, cargo-semver-checks, release-plz, cargo-dist. | crates.io | 2026 | <https://crates.io/crates/rasn> (and `https://crates.io/crates/<name>`) |
| rasn source, changelog, and issue 593 | librasn | 2026 | <https://github.com/librasn/rasn> |
| rasn-compiler source and issues 95, 229, 231 | librasn | 2026 | <https://github.com/librasn/compiler> |
| rasn BER module documentation | docs.rs | 2026 | <https://docs.rs/rasn/latest/rasn/ber/index.html> |
| asn1-rs source | Rusticata | 2026 | <https://github.com/rusticata/asn1-rs> |
| RustCrypto formats (der) | RustCrypto | 2026 | <https://github.com/RustCrypto/formats> |
| der documentation | docs.rs | 2026 | <https://docs.rs/der/latest/der/> |
| bcder source | NLnet Labs | 2026 | <https://github.com/NLnetLabs/bcder> |
| yasna.rs source | qnighy | 2026 | <https://github.com/qnighy/yasna.rs> |
| asn1_der source | KizzyCode | 2026 | <https://github.com/KizzyCode/asn1_der-rust> |
| synta and synta-codegen documentation | docs.rs | 2026 | <https://docs.rs/synta/latest/synta/> |
| asn1-codecs README | docs.rs | 2025 | <https://docs.rs/crate/asn1-codecs/latest/source/README.md> |
| MMS ASN.1 module | Wireshark | 2026 | <https://github.com/wireshark/wireshark/tree/master/epan/dissectors/asn1/mms> |
| telcon-tase2 | Jan Fietz | 2026 | <https://github.com/janfietz/telcon-tase2> |
| rusty-iccp | Graeme Farquharson | 2026 | <https://github.com/gazzasaur/rusty-iccp> |
| RustSec advisory database | RustSec | 2026 | <https://rustsec.org/> |
| Writing I/O-free protocol implementations | sans-io.readthedocs.io | undated | <https://sans-io.readthedocs.io/how-to-sans-io.html> |
| sans-IO: The secret to effective Rust for network services | Firezone | 2024 | <https://www.firezone.dev/blog/sans-io> |
| quinn-proto, str0m, h2, rustls, reqwest documentation | docs.rs | 2026 | <https://docs.rs/quinn-proto/latest/quinn_proto/> |
| quinn repository | quinn-rs | 2026 | <https://github.com/quinn-rs/quinn> |
| Tokio tutorials (bridging, shutdown) and API docs | Tokio | 2026 | <https://tokio.rs/tokio/topics/bridging> |
| tokio README | tokio-rs | 2026 | <https://github.com/tokio-rs/tokio> |
| PyO3 guide | PyO3 | 2026 | <https://pyo3.rs/latest/> |
| pyo3-async-runtimes source | PyO3 | 2026 | <https://github.com/PyO3/pyo3-async-runtimes> |
| cgo command documentation and wiki | Go project | 2026 | <https://pkg.go.dev/cmd/cgo> |
| Go 1.26 release notes | Go project | 2026 | <https://go.dev/doc/go1.26> |
| Go 1.26 features (benchmark) | saraikin.com | 2026 | <https://saraikin.com/posts/go-1-26-features/> |
| Rust Reference, std, Edition Guide, Cargo Book, Unstable Book | Rust project | 2026 | <https://doc.rust-lang.org/> |
| Rust API Guidelines | Rust project | undated | <https://rust-lang.github.io/api-guidelines/> |
| IEC 62351-3:2023 catalog page | IEC | 2023 | <https://webstore.iec.ch/en/publication/68410> |
| iec62351 Go implementation | cB-Sigma | 2026 | <https://github.com/cB-Sigma/iec62351> |
| rustls source, release notes, pull requests 2905, 3487, 3499 | rustls | 2026 | <https://github.com/rustls/rustls> |
| rust-openssl source | rust-openssl | 2026 | <https://github.com/rust-openssl/rust-openssl> |
| rust-native-tls source | rust-native-tls | 2026 | <https://github.com/rust-native-tls/rust-native-tls> |
| aws-lc-rs book | AWS | 2026 | <https://github.com/aws/aws-lc-rs> |
| AWS-LC license | AWS | 2026 | <https://github.com/aws/aws-lc/blob/main/LICENSE> |
| ring build notes | Brian Smith | 2026 | <https://github.com/briansmith/ring> |
| cargo-fuzz, Miri, bolero, cargo-mutants documentation | rust-fuzz, rust-lang, camshaft, sourcefrog | 2026 | <https://github.com/rust-fuzz/cargo-fuzz> |
| OSS-Fuzz and ClusterFuzzLite documentation | Google | 2026 | <https://google.github.io/oss-fuzz/> |
| Various Licenses and Comments about Them | FSF | 2026 | <https://www.gnu.org/licenses/license-list.html> |
| Apache License v2.0 and GPL Compatibility | Apache Software Foundation | undated | <https://www.apache.org/licenses/GPL-compatibility.html> |
| cargo-deny, cargo-semver-checks, release-plz, dist documentation | their maintainers | 2026 | <https://github.com/EmbarkStudios/cargo-deny> |
| Trusted Publishing documentation and auth action | crates.io, Rust project | 2026 | <https://crates.io/docs/trusted-publishing> |
