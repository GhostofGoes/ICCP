# Milestone 1: codec and lower layers

> For agentic workers: REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

Goal: The `tase2` crate decodes and encodes each PDU of TPKT, COTP, session, presentation, and ACSE. It also decodes the reference capture up to the MMS PDU.

Architecture: A hand-written BER codec reads borrowed views and writes backward into a buffer of the caller. Each lower layer is one module with a codec level API and no I/O. A dissector joins the layers for one TCP connection, and the `decode` command prints its events.

Tech stack: Rust 1.100, `no_std` with `alloc`, `thiserror`, `proptest`, `cargo-fuzz`. Only the `cli` feature adds `std`, `clap`, `pcap-file`, `etherparse`, and `flate2`.

Scope: the codec level of each layer. The machine level of each layer, MMS decoding, and the driver are milestone 2.

Spec: [`docs/design.md`](../design.md), with the decisions in [`docs/decisions.md`](../decisions.md) and the notes in [`docs/research/`](../research/). Read the design sections "Architecture", "Evidence", and "Testing" before the first task.

## Global constraints

- License: each source file starts with `// SPDX-License-Identifier: GPL-3.0-or-later` (I1). A hook fails a file without this line.
- No text from the IEC or ISO standards or their drafts, and no code from another project, enters the repository (D1, G2, A21).
- A test value from a capture is structure only: a PDU type, a count, a length, or a protocol parameter. No site name and no point value from a capture appears in code, tests, or documents (Z1, X11).
- The minimum Rust version is 1.100 (K22). `unsafe` is forbidden in `crates/tase2`.
- A protocol module reads no clock, opens no socket, and starts no task (design, "Core contract"). Only `crates/tase2/src/cli/` reads files.
- Decoding borrows from the input buffer (D11). A decoder allocates nothing for each PDU, except the COTP reassembly buffer, which is reused.
- No input makes a decoder panic or use memory without a limit (design, "Anti-goals"). Library code uses no `unwrap`, `expect`, slice index, or `panic!`: the workspace lints deny them.
- Limits, with these defaults (design, "Codec and decoder modes", and note 19, "Limits"): TPKT length 65,535. BER depth 32. BER elements in one PDU 32,768. Reassembled data 16,777,216 octets in at most 256 fragments. Presentation contexts 64.
- Each decoder has a strict mode and a tolerant mode (J1). The tolerant mode reports each deviation as an event.
- Each decoder module of Tasks 6 to 12 has two property tests, in both modes (design, "Testing"). `no_input_makes_the_decoder_panic` gives 512 random octets to the decoder. `no_change_to_a_capture_vector_makes_the_decoder_panic` gives it each truncation and each change of one octet of the capture vectors of the module. Commit each `proptest-regressions` file.
- The crate is `no_std` with `alloc`. Only the `cli` feature uses `std`, and no `std` type is in the public API outside that feature. The compiler then enforces the rule that a protocol module does no I/O.
- Each public enum that can grow has `#[non_exhaustive]`: `Layer`, `DecodeErrorKind`, `EncodeError`, `Deviation`, `Event`, `Tpdu`, `Spdu`, `Apdu`, and `AppContext`. Each closed enum has `#[expect(clippy::exhaustive_enums, reason = "...")]`.
- `Limits`, `DecodeCtx`, and each PDU struct with public fields have `#[non_exhaustive]`. Each one has `Default`, or a `new` function that takes its required fields, so that a user can build it. Code inside the crate can use a struct literal.
- Each public value type derives `Debug`, `Clone`, `PartialEq`, `Eq`, and `Hash`. Small values and borrowed views also derive `Copy`. The three error types implement `core::error::Error`. `Layer` and `Deviation` implement `Display`.
- No code uses a slice or `Vec` method that can panic: `split_at`, `split_at_mut`, `copy_from_slice`, `chunks`, `Vec::drain`, `Vec::remove`, and `Vec::split_off`. Task 1 bans them with a lint, and the lint also applies to tests.
- A new dependency must pass `cargo deny check`, and its version must be at least 14 days old.
- Each lint exception has a reason: `#[expect(clippy::name, reason = "...")]`.
- Commits follow Conventional Commits and go directly to `main`. Do not push.
- Run `make all` before each commit. It must pass.

## Review focus

These inputs follow from the design, and a simple test set does not cover them. Each one has a test in the task that owns the code.

1. A TCP stream that arrives one octet at a time gives the same events as whole frames (Task 12).
2. A TSDU that is split between two DT TPDUs inside a length field decodes after reassembly. Note 02, section 1.8, records a split of 24 and 135 octets (Tasks 8 and 12).
3. A declared length that is larger than the remaining input gives an error at each layer. The decoder makes no large allocation for it (Tasks 3, 6, 7, and 9).
4. Ten thousand nested constructed elements with indefinite lengths give `DepthExceeded` and no stack overflow (Task 3).
5. A capture can start in the middle of an association, hold a second connection, or end in the middle of a packet. None of these stops the `decode` command with a panic (Tasks 12, 13, and 14).

## File structure

| Path | Responsibility |
|---|---|
| `crates/tase2/Cargo.toml` | The crate manifest, with the feature `cli` |
| `crates/tase2/src/lib.rs` | Crate documentation and the module list |
| `crates/tase2/src/error.rs` | `DecodeError`, `DecodeErrorKind`, `EncodeError`, `Layer` |
| `crates/tase2/src/limits.rs` | `Limits` |
| `crates/tase2/src/dialect.rs` | `Mode`, `Deviation`, `DeviationSink`, `DecodeCtx` |
| `crates/tase2/src/ber/{mod,tag,length,reader,value,writer}.rs` | The BER codec |
| `crates/tase2/src/tpkt.rs` | TPKT framing |
| `crates/tase2/src/cotp.rs` | COTP class 0 TPDUs and the reassembler |
| `crates/tase2/src/session.rs` | Session SPDUs |
| `crates/tase2/src/presentation.rs` | Presentation PPDUs |
| `crates/tase2/src/acse.rs` | ACSE APDUs |
| `crates/tase2/src/dissect.rs` | The dissector that joins the layers for one connection |
| `crates/tase2/src/testdata.rs` | Test vectors, compiled only for tests |
| `crates/tase2/src/cli/{mod,capture,decode}.rs` | Capture reading and the `decode` command (`cli` feature) |
| `crates/tase2/src/bin/tase2.rs` | The program (`cli` feature) |
| `crates/tase2/tests/capture_replay.rs` | Replay of the reference capture |
| `fuzz/` | The `cargo-fuzz` project, outside the workspace |
| `docs/evidence.md` | The register of wire facts |

---

### Task 1: Crate skeleton, shared types, and guard rules

Source: design, "Workspace", "Guard rules", and "Codec and decoder modes". Note 19, "Limits".

Files:

- Create: `crates/tase2/Cargo.toml`, `crates/tase2/src/{lib,error,limits,dialect,testdata}.rs`, `crates/tase2/LICENSE` (a symbolic link to `../../LICENSE`)
- Delete: `crates/placeholder/`
- Modify: `Cargo.toml` (add `exclude = ["fuzz"]` to `[workspace]`), `releasaurus.toml` (remove the `sub_packages` key)
- Modify: `clippy.toml`, `.cargo/config.toml`, `Makefile`, `.github/workflows/ci.yml`, `CONTRIBUTING.md`
- Modify: `AGENTS.md` (remove the two placeholder sentences in "Status")

Interfaces:

- Produces:

```rust
// error.rs
pub enum Layer { Ber, Tpkt, Cotp, Session, Presentation, Acse }
pub enum DecodeErrorKind {
    Truncated, InvalidTag, InvalidLength, InvalidValue, UnknownPdu,
    DepthExceeded, ElementLimit, SizeLimit, FragmentLimit,
    Rejected(Deviation), // the strict mode found a deviation
}
pub struct DecodeError { pub kind: DecodeErrorKind, pub layer: Layer, pub offset: usize }
pub enum EncodeError { BufferFull, ValueTooLarge, InvalidMark }

// limits.rs
pub struct Limits {
    pub max_tpkt_len: u16, pub max_ber_depth: u8, pub max_ber_elements: u32,
    pub max_tsdu_len: u32, pub max_tsdu_fragments: u16, pub max_presentation_contexts: u8,
}
impl Default for Limits { /* the defaults of "Global constraints" */ }
impl Limits {
    pub const fn with_pdu_size(self, pdu_size: u32) -> Self; // max_ber_elements = pdu_size / 2
    // One setter for each field, for example:
    pub const fn with_max_ber_depth(self, value: u8) -> Self;
}

// dialect.rs
pub enum Mode { Strict, Tolerant }
pub enum Deviation {
    TpktReservedNonZero,
    CotpTpduSizeNotClass0 { exponent: u8 },
    CotpUserDataInConnect,
    CotpDataSequenceNonZero,
    SessionUnknownParameter { code: u8 },
    SessionParameterOrder,
    SessionUserDataOver512,
    UnknownField { layer: Layer, tag: u32 },
    PresentationContextAssumed { id: i64 },
}
pub trait DeviationSink { fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize); }
impl DeviationSink for Vec<Deviation> {} // keeps the deviation only
pub struct Discard; // a sink that drops each event
pub struct DecodeCtx<'c> { pub mode: Mode, pub limits: &'c Limits, pub sink: &'c mut dyn DeviationSink }
impl<'c> DecodeCtx<'c> {
    pub fn new(mode: Mode, limits: &'c Limits, sink: &'c mut dyn DeviationSink) -> Self;
    /// Tolerant: reports the deviation and returns `Ok`. Strict: returns `Rejected(deviation)`.
    pub fn tolerate(&mut self, deviation: Deviation, layer: Layer, offset: usize) -> Result<(), DecodeError>;
}
```

- `testdata.rs` holds these constants, compiled with `#[cfg(test)]`. They are the handshake of the reference capture (note 02, section 1.6, and frames 5, 8, 11, 14, and 17 of the capture):

```rust
/// COTP CR, without the TPKT header.
pub(crate) const CR: &[u8] = &hex!("11e00000b00100c0010ac1020001c2020002");
/// COTP CC.
pub(crate) const CC: &[u8] = &hex!("09d0b001180200c0010a");
/// Session CONNECT with CP, AARQ, and the MMS initiate request.
pub(crate) const CONNECT: &[u8] = &hex!("0dbc0506130100160102140200023302000134020002c1a63181a3a003800101a2819b80020780810400000001820400000002a423300f0201010604520100013004060251013010020103060528ca220201300406025101880206006160305e020101a059605780020780a107060528ca220101a20406022902a303020102a60406022901a703020101be32283006025101020103a027a82580027d00810114820114830104a416800101810305fb00820c036e1d000000000064000198");
/// Session ACCEPT with CPA, AARE, and the MMS initiate response.
pub(crate) const ACCEPT: &[u8] = &hex!("0e95050613010016010214020002c187318184a003800101a27d80020780830400000002a512300780010081025101300780010081025101615d305b020101a056615480020780a107060528ca220101a203020100a305a103020100a40406022902a503020102be2e282c020103a027a92580027d00810114820114830104a416800101810305fb00820c036e1d000000000064000198");
/// Session data with one presentation PDV that holds an MMS confirmed request.
pub(crate) const DATA: &[u8] = &hex!("01000100610f300d020103a008a0060202114f8200");
/// The MMS PDU inside `DATA`.
pub(crate) const DATA_MMS: &[u8] = &hex!("a0060202114f8200");
```

`hex!` is a small `const fn` macro in the same file that turns a hex string into a byte array. Do not add a dependency for it. The file starts with `#![expect(clippy::arithmetic_side_effects, reason = "test data, evaluated at compile time")]`, because that lint has no exemption for tests.

- [ ] Step 1: Write the failing tests in `limits.rs` and `dialect.rs`

```rust
#[test]
fn defaults_match_the_design() {
    let l = Limits::default();
    assert_eq!((l.max_tpkt_len, l.max_ber_depth, l.max_ber_elements), (65_535, 32, 32_768));
    assert_eq!((l.max_tsdu_len, l.max_tsdu_fragments, l.max_presentation_contexts), (16_777_216, 256, 64));
    assert_eq!(Limits::default().with_pdu_size(8_000).max_ber_elements, 4_000);
}

#[test]
fn tolerate_reports_or_rejects() {
    let limits = Limits::default();
    let mut seen = Vec::new();
    let mut ctx = DecodeCtx::new(Mode::Tolerant, &limits, &mut seen);
    assert!(ctx.tolerate(Deviation::TpktReservedNonZero, Layer::Tpkt, 1).is_ok());
    assert_eq!(seen, vec![Deviation::TpktReservedNonZero]);
    let mut none = Discard;
    let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut none);
    let err = ctx.tolerate(Deviation::TpktReservedNonZero, Layer::Tpkt, 1).unwrap_err();
    assert_eq!(err.kind, DecodeErrorKind::Rejected(Deviation::TpktReservedNonZero));
    assert_eq!((err.layer, err.offset), (Layer::Tpkt, 1));
}
```

- [ ] Step 2: Run `cargo test -p tase2`. Expected: the build fails, because the crate does not exist.
- [ ] Step 3: Create the crate. `Cargo.toml` has `name = "tase2"`, a `description`, the workspace keys that `crates/placeholder/Cargo.toml` has, and `[lints] workspace = true`. It also has the lines of the next block. `lib.rs` starts with `#![cfg_attr(not(test), no_std)]`, `#![forbid(unsafe_code)]`, and `extern crate alloc;`, and it declares the modules. Each error type derives the traits of "Global constraints" and `thiserror::Error`, with short lowercase messages and no final period. `DecodeCtx` has a manual `Debug`, because it holds a `dyn` sink.

```toml
readme = "../../README.md"
keywords = ["iccp", "tase2", "mms", "scada", "iec60870"]
categories = ["network-programming", "parser-implementations", "encoding"]
include = ["/src/**/*.rs", "/LICENSE", "/README.md"]

[package.metadata.docs.rs]
all-features = true

[dependencies]
thiserror = { version = "2", default-features = false }

[features]
default = []
cli = []
```

- [ ] Step 4: Delete `crates/placeholder`, and make the listed changes to `Cargo.toml`, `releasaurus.toml`, and `AGENTS.md`.
- [ ] Step 5: Add the guard rules. In `clippy.toml`, add `disallowed-methods` for `std::time::Instant::now` and `std::time::SystemTime::now`, and `disallowed-types` for `std::net::TcpStream`, `std::net::TcpListener`, and `std::net::UdpSocket`. Give each entry the reason "the protocol modules do no I/O (docs/design.md, Guard rules)". Also add `disallowed-methods` for the seven panicking methods of "Global constraints", each with its safe replacement as the reason, for example `split_at_checked`. Write one line of test code for each new entry, run `cargo lint`, and make sure that each entry fires. Then remove the test code. In `CONTRIBUTING.md`, correct the sentence that says no lint reports `split_at` and `copy_from_slice`.
- [ ] Step 6: In `.cargo/config.toml`, add the alias `lint-core = "clippy --config build.warnings='deny' -p tase2 --no-default-features --locked -- --deny warnings"`. In the `test` job of `ci.yml`, add a step "Lint the protocol crate with no features" that runs `cargo lint-core`. Make the `clippy` target of the `Makefile` run both aliases.
- [ ] Step 7: Add the package test. The `Makefile` gets a target `package` that runs `cargo package -p tase2 --locked`, and then `cargo package -p tase2 --locked --list | grep -qx LICENSE`. `ci.yml` gets a job `package` that runs `make package`, and `ci-ok` gets that job in its `needs` list. Add `package` to the `all` target.
- [ ] Step 8: Run `cargo test -p tase2`, `cargo lint-core`, and `make all`. Expected: each one passes.
- [ ] Step 9: Commit with `git commit -m "feat: add the tase2 crate with limits, errors, and decoder modes"`.

### Task 2: BER tags and lengths

Source: design, "Codec and decoder modes". Note 04, sections 1.1 and 1.6.

Files:

- Create: `crates/tase2/src/ber/{mod,tag,length}.rs`

Interfaces:

- Produces:

```rust
pub enum Class { Universal, Application, Context, Private }
pub struct Tag { pub class: Class, pub constructed: bool, pub number: u32 }
impl Tag {
    /// Each of the three gives a primitive tag.
    pub const fn universal(number: u32) -> Self;
    pub const fn application(number: u32) -> Self;
    pub const fn context(number: u32) -> Self;
    /// The same tag in its constructed form.
    pub const fn constructed(self) -> Self;
    /// Returns the tag and the count of octets that it used.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), DecodeErrorKind>;
    pub fn encoded_len(&self) -> usize;
}
pub enum Length { Definite(usize), Indefinite }
impl Length { pub fn decode(input: &[u8]) -> Result<(Self, usize), DecodeErrorKind>; }
```

- [ ] Step 1: Write the failing tests

```rust
#[test]
fn decodes_low_and_high_tag_numbers() {
    assert_eq!(Tag::decode(&[0xA0]).unwrap(), (Tag::context(0).constructed(), 1));
    assert_eq!(Tag::decode(&[0x60]).unwrap(), (Tag::application(0).constructed(), 1));
    assert_eq!(Tag::decode(&[0x02]).unwrap(), (Tag::universal(2), 1));
    // MMS uses context tags above 30, for example [70].
    assert_eq!(Tag::decode(&[0xBF, 0x46]).unwrap(), (Tag::context(70).constructed(), 2));
    assert_eq!(Tag::decode(&[0x9F, 0x81, 0x00]).unwrap(), (Tag::context(128), 3));
}

#[test]
fn rejects_tags_that_ber_forbids() {
    assert_eq!(Tag::decode(&[]), Err(DecodeErrorKind::Truncated));
    assert_eq!(Tag::decode(&[0x1F]), Err(DecodeErrorKind::Truncated));
    assert_eq!(Tag::decode(&[0x1F, 0x80, 0x01]), Err(DecodeErrorKind::InvalidTag)); // leading zero
    assert_eq!(Tag::decode(&[0x1F, 0x1E]), Err(DecodeErrorKind::InvalidTag)); // number below 31
    assert_eq!(Tag::decode(&[0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]), Err(DecodeErrorKind::InvalidTag)); // above u32
}

#[test]
fn decodes_each_length_form() {
    assert_eq!(Length::decode(&[0x7F]).unwrap(), (Length::Definite(127), 1));
    assert_eq!(Length::decode(&[0x81, 0xA3]).unwrap(), (Length::Definite(163), 2));
    assert_eq!(Length::decode(&[0x82, 0x01, 0x00]).unwrap(), (Length::Definite(256), 3));
    assert_eq!(Length::decode(&[0x83, 0x00, 0x00, 0x05]).unwrap(), (Length::Definite(5), 4)); // not minimal, legal in BER
    assert_eq!(Length::decode(&[0x80]).unwrap(), (Length::Indefinite, 1));
    assert_eq!(Length::decode(&[0x85, 1, 2, 3, 4, 5]), Err(DecodeErrorKind::InvalidLength)); // more than 4 octets
    assert_eq!(Length::decode(&[0xFF]), Err(DecodeErrorKind::InvalidLength)); // reserved
    assert_eq!(Length::decode(&[0x82, 0x01]), Err(DecodeErrorKind::Truncated));
}
```

- [ ] Step 2: Run `cargo test -p tase2 ber::`. Expected: the build fails.
- [ ] Step 3: Implement `Tag` and `Length` with the signatures above.
- [ ] Step 4: Run `cargo test -p tase2 ber::` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(ber): decode tags and lengths"`.

### Task 3: BER reader with limits

Source: design, "Codec and decoder modes" and "Anti-goals". Note 04, section 5 (the list of test cases). Note 19, "Limits".

Files:

- Create: `crates/tase2/src/ber/reader.rs`
- Modify: `crates/tase2/Cargo.toml` (dev-dependency `proptest = "1.12"`)

Interfaces:

- Consumes: `Tag`, `Length`, `Limits`, `DecodeError`.
- Produces:

```rust
/// `offset` is the position of the first tag octet, from the start of the input of the top reader.
pub struct Tlv<'a> { pub tag: Tag, pub content: &'a [u8], pub indefinite: bool, pub offset: usize }
/// Counts depth and elements for one PDU. Nested readers share it.
pub struct Budget { /* private, with interior mutability */ }
impl Budget { pub fn new(limits: &Limits) -> Self; }
pub struct Reader<'a, 'b> { /* private */ }
impl<'a, 'b> Reader<'a, 'b> {
    pub fn new(input: &'a [u8], budget: &'b Budget) -> Self;
    pub fn is_empty(&self) -> bool;
    /// The offset of the next octet, from the start of the input of the top reader.
    pub fn offset(&self) -> usize;
    pub fn peek_tag(&self) -> Result<Option<Tag>, DecodeError>;
    /// Reads the next element. For an indefinite length, `content` ends before the end-of-contents octets.
    pub fn read(&mut self) -> Result<Tlv<'a>, DecodeError>;
    /// A reader for the content of a constructed element, one level deeper.
    pub fn enter(&self, tlv: &Tlv<'a>) -> Result<Reader<'a, 'b>, DecodeError>;
}
```

The reader finds the end of an indefinite length with a loop and a depth counter, not with recursion. A primitive element with an indefinite length is `InvalidLength`. Each error has the layer `Layer::Ber`.

- [ ] Step 1: Write the failing tests

```rust
fn read_all(input: &[u8], limits: &Limits) -> Result<usize, DecodeError>; // test helper: walks each element at each depth, returns the count

#[test]
fn reads_definite_and_indefinite_content() {
    let budget = Budget::new(&Limits::default());
    let mut r = Reader::new(&[0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0x04, 0x00], &budget);
    let seq = r.read().unwrap();
    assert_eq!((seq.tag, seq.content, seq.indefinite), (Tag::universal(16).constructed(), &[0x02, 0x01, 0x05][..], true));
    assert_eq!((seq.offset, r.offset()), (0, 7));
    assert_eq!(r.read().unwrap().content, &[] as &[u8]);
    assert!(r.is_empty());
}

#[test]
fn length_larger_than_input_is_truncated() {
    let err = read_all(&[0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00], &Limits::default()).unwrap_err();
    assert_eq!((err.kind, err.layer), (DecodeErrorKind::Truncated, Layer::Ber));
}

#[test]
fn deep_nesting_is_refused_in_both_length_forms() {
    let indefinite: Vec<u8> = [0x30, 0x80].repeat(10_000);
    assert_eq!(read_all(&indefinite, &Limits::default()).unwrap_err().kind, DecodeErrorKind::DepthExceeded);
    let mut definite = vec![0x05, 0x00];
    for _ in 0..40 { let mut outer = vec![0x30, u8::try_from(definite.len()).unwrap()]; outer.extend(&definite); definite = outer; }
    assert_eq!(read_all(&definite, &Limits::default()).unwrap_err().kind, DecodeErrorKind::DepthExceeded);
}

#[test]
fn element_limit_applies_to_the_whole_pdu() {
    let limits = Limits { max_ber_elements: 3, ..Limits::default() };
    assert_eq!(read_all(&[0x05, 0x00].repeat(4), &limits).unwrap_err().kind, DecodeErrorKind::ElementLimit);
}

#[test]
fn primitive_with_indefinite_length_is_invalid() {
    assert_eq!(read_all(&[0x04, 0x80, 0x00, 0x00], &Limits::default()).unwrap_err().kind, DecodeErrorKind::InvalidLength);
}

proptest! {
    #[test]
    fn no_input_makes_the_reader_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = read_all(&bytes, &Limits::default());
    }
    #[test]
    fn each_prefix_of_a_valid_pdu_is_an_error(cut in 0usize..crate::testdata::CONNECT.len() - 2) {
        // The CP inside CONNECT starts at offset 24.
        let cp = &crate::testdata::CONNECT[24..];
        prop_assume!(cut < cp.len());
        prop_assert!(read_all(&cp[..cut], &Limits::default()).is_err() || cut == 0);
    }
}
```

- [ ] Step 2: Run `cargo test -p tase2 ber::reader`. Expected: the build fails.
- [ ] Step 3: Implement `Budget` and `Reader`.
- [ ] Step 4: Run `cargo test -p tase2 ber::reader` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(ber): add a borrowed reader with depth and element limits"`.

### Task 4: BER values

Source: note 02, section 1.4 (the table of object identifiers). Note 04, section 1.6.

Files:

- Create: `crates/tase2/src/ber/value.rs`

Interfaces:

- Consumes: `Tlv`, `Reader`, `Budget`.
- Produces:

```rust
pub fn decode_integer(content: &[u8]) -> Result<i64, DecodeErrorKind>; // 1 to 8 octets
pub fn decode_bool(content: &[u8]) -> Result<bool, DecodeErrorKind>;
pub struct Oid<'a> { /* the content octets */ }
impl<'a> Oid<'a> {
    pub fn from_content(content: &'a [u8]) -> Result<Self, DecodeErrorKind>;
    pub fn as_bytes(&self) -> &'a [u8];
    pub fn arcs(&self) -> impl Iterator<Item = u64> + 'a;
}
impl core::fmt::Display for Oid<'_> { /* dotted form, for example "1.0.9506.2.3" */ }
pub struct BitString<'a> { pub unused_bits: u8, pub bytes: &'a [u8] }
impl<'a> BitString<'a> { pub fn from_content(content: &'a [u8]) -> Result<Self, DecodeErrorKind>; pub fn bit(&self, index: usize) -> bool; }
/// The parts of a string value. A primitive string has one part. A constructed string has one part for each nested string.
pub fn string_parts<'a, 'b>(tlv: &Tlv<'a>, reader: &Reader<'a, 'b>) -> Result<impl Iterator<Item = Result<&'a [u8], DecodeError>>, DecodeError>;
```

- [ ] Step 1: Write the failing tests

```rust
#[test]
fn decodes_the_object_identifiers_of_the_stack() {
    let cases: [(&[u8], &str); 5] = [
        (&[0x52, 0x01, 0x00, 0x01], "2.2.1.0.1"),      // ACSE abstract syntax
        (&[0x28, 0xCA, 0x22, 0x02, 0x01], "1.0.9506.2.1"), // MMS abstract syntax
        (&[0x51, 0x01], "2.1.1"),                       // BER transfer syntax
        (&[0x28, 0xCA, 0x22, 0x02, 0x03], "1.0.9506.2.3"), // MMS application context
        (&[0x28, 0xCA, 0x22, 0x01, 0x01], "1.0.9506.1.1"), // the context name in the reference capture
    ];
    for (bytes, text) in cases { assert_eq!(Oid::from_content(bytes).unwrap().to_string(), text); }
    assert_eq!(Oid::from_content(&[]), Err(DecodeErrorKind::InvalidValue));
    assert_eq!(Oid::from_content(&[0x28, 0xCA]), Err(DecodeErrorKind::InvalidValue)); // an arc that does not end
}

#[test]
fn decodes_integers_and_bit_strings() {
    assert_eq!(decode_integer(&[0x00]), Ok(0));
    assert_eq!(decode_integer(&[0x7D, 0x00]), Ok(32_000));
    assert_eq!(decode_integer(&[0xFF]), Ok(-1));
    assert_eq!(decode_integer(&[0x00, 0x80]), Ok(128));
    assert_eq!(decode_integer(&[]), Err(DecodeErrorKind::InvalidValue));
    assert_eq!(decode_integer(&[0; 9]), Err(DecodeErrorKind::InvalidValue));
    let version = BitString::from_content(&[0x07, 0x80]).unwrap();
    assert_eq!((version.unused_bits, version.bit(0), version.bit(1)), (7, true, false));
    assert_eq!(BitString::from_content(&[0x08, 0x00]).unwrap_err(), DecodeErrorKind::InvalidValue);
}

#[test]
fn a_constructed_string_gives_each_part() {
    // OCTET STRING, constructed: two primitive parts "ab" and "c".
    let input = [0x24, 0x07, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c'];
    let budget = Budget::new(&Limits::default());
    let mut r = Reader::new(&input, &budget);
    let tlv = r.read().unwrap();
    let parts: Vec<&[u8]> = string_parts(&tlv, &r).unwrap().map(Result::unwrap).collect();
    assert_eq!(parts, vec![&b"ab"[..], &b"c"[..]]);
}
```

- [ ] Step 2: Run `cargo test -p tase2 ber::value`. Expected: the build fails.
- [ ] Step 3: Implement the functions and types.
- [ ] Step 4: Run `cargo test -p tase2 ber::value` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(ber): decode integers, object identifiers, and strings"`.

### Task 5: BER writer

Source: note 04, section 1.6 ("Encode with definite lengths into a caller-provided buffer"). Design, "Core contract".

Files:

- Create: `crates/tase2/src/ber/writer.rs`

Interfaces:

- Produces:

```rust
/// Writes from the end of a buffer toward its start. Each layer prepends its header to the bytes of the layer above.
pub struct Writer<'b> { /* private */ }
/// A position in a `Writer`.
pub struct Mark(usize);
impl<'b> Writer<'b> {
    pub fn new(buf: &'b mut [u8]) -> Self;
    /// The count of octets written.
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn as_bytes(&self) -> &[u8];
    pub fn prepend(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
    /// The current position, for a later call of `wrap`.
    pub fn mark(&self) -> Mark;
    /// Wraps the octets that were written after `mark` in an element: prepends the shortest definite length, then the tag.
    /// A mark that is larger than `len()` gives `EncodeError::InvalidMark`.
    pub fn wrap(&mut self, tag: Tag, mark: Mark) -> Result<(), EncodeError>;
    pub fn integer(&mut self, tag: Tag, value: i64) -> Result<(), EncodeError>; // shortest form
    pub fn octets(&mut self, tag: Tag, value: &[u8]) -> Result<(), EncodeError>;
    pub fn oid(&mut self, tag: Tag, arcs: &[u64]) -> Result<(), EncodeError>;
}
```

- [ ] Step 1: Write the failing tests

```rust
#[test]
fn wraps_with_the_shortest_length() {
    for (len, header) in [(0usize, vec![0x30, 0x00]), (127, vec![0x30, 0x7F]), (128, vec![0x30, 0x81, 0x80]), (256, vec![0x30, 0x82, 0x01, 0x00])] {
        let mut buf = vec![0u8; len + 8];
        let mut w = Writer::new(&mut buf);
        let mark = w.mark();
        w.prepend(&vec![0xAA; len]).unwrap();
        w.wrap(Tag::universal(16).constructed(), mark).unwrap();
        assert_eq!(&w.as_bytes()[..header.len()], &header[..]);
        assert_eq!(w.len(), header.len() + len);
    }
}

#[test]
fn writes_the_values_of_the_handshake() {
    let mut buf = [0u8; 32];
    let mut w = Writer::new(&mut buf);
    w.oid(Tag::universal(6), &[1, 0, 9506, 2, 3]).unwrap();
    assert_eq!(w.as_bytes(), &[0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x03]);
    let mut w = Writer::new(&mut buf);
    w.integer(Tag::context(0), 32_000).unwrap();
    assert_eq!(w.as_bytes(), &[0x80, 0x02, 0x7D, 0x00]);
    let mut w = Writer::new(&mut buf);
    w.integer(Tag::universal(2), 128).unwrap();
    assert_eq!(w.as_bytes(), &[0x02, 0x02, 0x00, 0x80]);
}

#[test]
fn a_full_buffer_is_an_error() {
    let mut buf = [0u8; 2];
    let mut w = Writer::new(&mut buf);
    assert_eq!(w.prepend(&[1, 2, 3]), Err(EncodeError::BufferFull));
    assert!(w.is_empty());
}

proptest! {
    #[test]
    fn an_encoded_tree_decodes_to_the_same_tree(tree in arb_tree(4)) { // arb_tree: a test strategy for nested elements
        let mut buf = vec![0u8; 8192];
        let mut w = Writer::new(&mut buf);
        encode_tree(&tree, &mut w).unwrap();
        prop_assert_eq!(decode_tree(w.as_bytes()).unwrap(), tree);
    }
}
```

- [ ] Step 2: Run `cargo test -p tase2 ber::writer`. Expected: the build fails.
- [ ] Step 3: Implement `Writer`. Write the test helpers `arb_tree`, `encode_tree`, and `decode_tree` in the test module.
- [ ] Step 4: Run `cargo test -p tase2 ber::` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(ber): add a writer that fills a buffer from its end"`.

### Task 6: TPKT

Source: note 02, section 1.1.

Files:

- Create: `crates/tase2/src/tpkt.rs`

Interfaces:

- Consumes: `DecodeCtx`, `Writer`.
- Produces:

```rust
pub const HEADER_LEN: usize = 4;
pub enum Frame<'a> {
    Complete { payload: &'a [u8], consumed: usize },
    /// The input holds a part of a frame. `needed` is the count of octets that are missing.
    Incomplete { needed: usize },
}
pub fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Frame<'a>, DecodeError>;
/// Prepends the header for the octets that the writer holds.
pub fn wrap(w: &mut Writer<'_>) -> Result<(), EncodeError>;
```

Rules: a version other than 3 is `InvalidValue`. A length below 7 or above `limits.max_tpkt_len` is `InvalidLength`. A reserved octet that is not zero is the deviation `TpktReservedNonZero`.

- [ ] Step 1: Write the failing tests

```rust
fn frame(payload: &[u8]) -> Vec<u8>; // test helper: the TPKT header plus the payload

#[test]
fn decodes_a_frame_and_reports_the_rest() {
    let mut input = frame(crate::testdata::CR); // 03 00 00 16 ...
    input.extend_from_slice(&[0x03, 0x00]);
    let (limits, mut sink) = (Limits::default(), Discard);
    let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
    assert_eq!(decode(&input, &mut ctx).unwrap(), Frame::Complete { payload: crate::testdata::CR, consumed: 22 });
    assert_eq!(decode(&input[22..], &mut ctx).unwrap(), Frame::Incomplete { needed: 2 });
    assert_eq!(decode(&input[..10], &mut ctx).unwrap(), Frame::Incomplete { needed: 12 });
}

#[test]
fn rejects_a_bad_header() {
    // strict(input) and tolerant(input) are test helpers that return (result, deviations).
    assert_eq!(strict(&[0x02, 0x00, 0x00, 0x07, 1, 2, 3]).0.unwrap_err().kind, DecodeErrorKind::InvalidValue);
    assert_eq!(strict(&[0x03, 0x00, 0x00, 0x06, 1, 2]).0.unwrap_err().kind, DecodeErrorKind::InvalidLength);
    assert_eq!(strict(&[0x03, 0x01, 0x00, 0x07, 2, 0xF0, 0x80]).0.unwrap_err().kind, DecodeErrorKind::Rejected(Deviation::TpktReservedNonZero));
    let (result, deviations) = tolerant(&[0x03, 0x01, 0x00, 0x07, 2, 0xF0, 0x80]);
    assert!(matches!(result.unwrap(), Frame::Complete { consumed: 7, .. }));
    assert_eq!(deviations, vec![Deviation::TpktReservedNonZero]);
}

#[test]
fn wrap_prepends_the_header() {
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.prepend(crate::testdata::CR).unwrap();
    wrap(&mut w).unwrap();
    assert_eq!(&w.as_bytes()[..4], &[0x03, 0x00, 0x00, 0x16]);
}
```

- [ ] Step 2: Run `cargo test -p tase2 tpkt`. Expected: the build fails.
- [ ] Step 3: Implement `decode` and `wrap`. `wrap` returns `ValueTooLarge` above 65,531 octets of payload.
- [ ] Step 4: Run `cargo test -p tase2 tpkt` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(tpkt): decode and encode TPKT frames"`.

### Task 7: COTP TPDUs

Source: note 02, sections 1.2, 1.6, and 1.8.

Files:

- Create: `crates/tase2/src/cotp.rs`

Interfaces:

- Produces:

```rust
pub enum Tpdu<'a> { ConnectRequest(Connect<'a>), ConnectConfirm(Connect<'a>), Data(Data<'a>), DisconnectRequest(Disconnect) }
pub struct Connect<'a> {
    pub dst_ref: u16, pub src_ref: u16, pub class_options: u8,
    pub tpdu_size: Option<TpduSize>, pub preferred_max_tpdu_size: Option<u32>, // parameter F0, in octets
    pub calling_tsel: Option<&'a [u8]>, pub called_tsel: Option<&'a [u8]>,
    pub user_data: &'a [u8],
}
pub struct TpduSize(u8); // the exponent, 7 to 13
impl TpduSize { pub fn from_exponent(exponent: u8) -> Option<Self>; pub fn exponent(self) -> u8; pub fn octets(self) -> u32; }
pub struct Data<'a> { pub eot: bool, pub sequence: u8, pub payload: &'a [u8] }
pub struct Disconnect { pub dst_ref: u16, pub src_ref: u16, pub reason: u8 }
pub fn decode<'a>(tpkt_payload: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Tpdu<'a>, DecodeError>;
impl Tpdu<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
/// Prepends a DT header to the octets that the writer holds.
pub fn wrap_data(w: &mut Writer<'_>, eot: bool) -> Result<(), EncodeError>;
```

Rules: a code other than `E0`, `D0`, `F0`, and `80` is `UnknownPdu`. A length indicator that passes the end of the input is `Truncated`. The decoder skips a parameter code that it does not know, in both modes, because X.224 tells a receiver to ignore it. A size exponent below 7 or above 13 is `InvalidValue`.

Deviations:

- `CotpTpduSizeNotClass0`: a size exponent of 12 or 13.
- `CotpUserDataInConnect`: user data in CR or CC.
- `CotpDataSequenceNonZero`: a DT sequence number that is not zero.
- [ ] Step 1: Write the failing tests

```rust
#[test]
fn decodes_the_connect_exchange_of_the_capture() {
    let Tpdu::ConnectRequest(cr) = strict(crate::testdata::CR).0.unwrap() else { panic!("not a CR") };
    assert_eq!((cr.dst_ref, cr.src_ref, cr.class_options), (0, 0xB001, 0));
    assert_eq!(cr.tpdu_size.map(TpduSize::octets), Some(1024));
    assert_eq!((cr.calling_tsel, cr.called_tsel), (Some(&[0x00, 0x01][..]), Some(&[0x00, 0x02][..])));
    let Tpdu::ConnectConfirm(cc) = strict(crate::testdata::CC).0.unwrap() else { panic!("not a CC") };
    assert_eq!((cc.dst_ref, cc.src_ref, cc.tpdu_size.map(TpduSize::exponent)), (0xB001, 0x1802, Some(0x0A)));
    assert_eq!((cc.calling_tsel, cc.called_tsel), (None, None));
}

#[test]
fn decodes_data_and_disconnect() {
    assert_eq!(strict(&[0x02, 0xF0, 0x80, 0xAA, 0xBB]).0.unwrap(), Tpdu::Data(Data { eot: true, sequence: 0, payload: &[0xAA, 0xBB] }));
    assert_eq!(strict(&[0x02, 0xF0, 0x00, 0xAA]).0.unwrap(), Tpdu::Data(Data { eot: false, sequence: 0, payload: &[0xAA] }));
    assert_eq!(strict(&[0x06, 0x80, 0x00, 0x01, 0x00, 0x02, 0x03]).0.unwrap(), Tpdu::DisconnectRequest(Disconnect { dst_ref: 1, src_ref: 2, reason: 3 }));
}

#[test]
fn applies_the_two_modes() {
    let with_user_data = [0x06, 0xD0, 0, 1, 0, 2, 0, 0xAA]; // one octet after the header
    assert_eq!(strict(&with_user_data).0.unwrap_err().kind, DecodeErrorKind::Rejected(Deviation::CotpUserDataInConnect));
    assert_eq!(strict(&[0x09, 0xD0, 0, 1, 0, 2, 0, 0xC0, 0x01]).0.unwrap_err().kind, DecodeErrorKind::Truncated); // LI passes the end
    let cc_8192 = [0x09, 0xD0, 0, 1, 0, 2, 0, 0xC0, 0x01, 0x0D];
    assert_eq!(strict(&cc_8192).0.unwrap_err().kind, DecodeErrorKind::Rejected(Deviation::CotpTpduSizeNotClass0 { exponent: 13 }));
    let (result, deviations) = tolerant(&cc_8192);
    assert!(result.is_ok());
    assert_eq!(deviations, vec![Deviation::CotpTpduSizeNotClass0 { exponent: 13 }]);
    assert_eq!(strict(&[0x09, 0xD0, 0, 1, 0, 2, 0, 0xC0, 0x01, 0x0E]).0.unwrap_err().kind, DecodeErrorKind::InvalidValue);
    assert!(strict(&[0x09, 0xD0, 0, 1, 0, 2, 0, 0x99, 0x01, 0x00]).0.is_ok()); // unknown parameter, skipped
    assert_eq!(strict(&[0x02, 0x70, 0x80]).0.unwrap_err().kind, DecodeErrorKind::UnknownPdu);
    assert_eq!(strict(&[0xFF, 0xE0, 0x00]).0.unwrap_err().kind, DecodeErrorKind::Truncated);
    assert_eq!(strict(&[]).0.unwrap_err().kind, DecodeErrorKind::Truncated);
}

#[test]
fn encoding_gives_the_bytes_of_the_capture() {
    for vector in [crate::testdata::CR, crate::testdata::CC] {
        let tpdu = strict(vector).0.unwrap();
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        tpdu.encode(&mut w).unwrap();
        assert_eq!(w.as_bytes(), vector);
    }
}
```

- [ ] Step 2: Run `cargo test -p tase2 cotp`. Expected: the build fails.
- [ ] Step 3: Implement the types, `decode`, `encode`, and `wrap_data`. `encode` writes the parameters in the order size, calling selector, called selector, preferred size.
- [ ] Step 4: Run `cargo test -p tase2 cotp` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(cotp): decode and encode class 0 TPDUs"`.

### Task 8: COTP reassembly

Source: note 02, sections 1.2 and 1.8. Design, "Lower layers" ("Reassembly therefore applies to every PDU type"). Note 19, "Limits".

Files:

- Modify: `crates/tase2/src/cotp.rs`

Interfaces:

- Produces:

```rust
pub struct Reassembler { /* a buffer that is reused, and a fragment count */ }
impl Reassembler {
    pub fn new() -> Self;
    /// Adds one DT TPDU. Returns the complete TSDU after a TPDU with the EOT mark.
    /// A TSDU in one TPDU is returned with no copy.
    pub fn push<'s>(&'s mut self, data: &Data<'s>, limits: &Limits) -> Result<Option<&'s [u8]>, DecodeError>;
    pub fn is_idle(&self) -> bool;
    pub fn reset(&mut self);
}
```

- [ ] Step 1: Write the failing tests

```rust
#[test]
fn a_single_tpdu_is_returned_with_no_copy() {
    let mut r = Reassembler::new();
    let payload = [1u8, 2, 3];
    let out = r.push(&Data { eot: true, sequence: 0, payload: &payload }, &Limits::default()).unwrap().unwrap();
    assert!(core::ptr::eq(out.as_ptr(), payload.as_ptr()));
    assert!(r.is_idle());
}

#[test]
fn joins_an_accept_that_is_split_at_24_octets() {
    let accept = crate::testdata::ACCEPT;
    let (first, second) = (&accept[..24], &accept[24..]);
    let mut r = Reassembler::new();
    assert_eq!(r.push(&Data { eot: false, sequence: 0, payload: first }, &Limits::default()).unwrap(), None);
    assert!(!r.is_idle());
    assert_eq!(r.push(&Data { eot: true, sequence: 0, payload: second }, &Limits::default()).unwrap(), Some(accept));
    assert!(r.is_idle());
}

#[test]
fn enforces_the_two_limits() {
    let limits = Limits { max_tsdu_len: 4, max_tsdu_fragments: 2, ..Limits::default() };
    let mut r = Reassembler::new();
    let part = Data { eot: false, sequence: 0, payload: &[0u8; 3] };
    assert!(r.push(&part, &limits).is_ok());
    assert_eq!(r.push(&part, &limits).unwrap_err().kind, DecodeErrorKind::SizeLimit);
    r.reset();
    let small = Data { eot: false, sequence: 0, payload: &[0u8; 1] };
    assert!(r.push(&small, &limits).is_ok());
    assert!(r.push(&small, &limits).is_ok());
    assert_eq!(r.push(&small, &limits).unwrap_err().kind, DecodeErrorKind::FragmentLimit);
}
```

- [ ] Step 2: Run `cargo test -p tase2 cotp`. Expected: the build fails.
- [ ] Step 3: Implement `Reassembler`. After an error it is idle, and its buffer keeps its capacity.
- [ ] Step 4: Run `cargo test -p tase2 cotp` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(cotp): reassemble segmented data with size and fragment limits"`.

### Task 9: Session SPDUs

Source: note 02, section 1.3.

Files:

- Create: `crates/tase2/src/session.rs`

Interfaces:

- Produces:

```rust
pub const DATA_HEADER: [u8; 4] = [0x01, 0x00, 0x01, 0x00]; // GIVE TOKENS, then DATA TRANSFER
pub enum Spdu<'a> {
    Connect(ConnectAccept<'a>), Accept(ConnectAccept<'a>), Refuse(Refuse<'a>),
    Finish(Release<'a>), Disconnect(Release<'a>), NotFinished(Release<'a>),
    Abort(Release<'a>), AbortAccept, Data(&'a [u8]),
}
pub struct ConnectAccept<'a> {
    pub protocol_options: Option<u8>, pub version: Option<u8>, pub user_requirements: Option<u16>,
    pub calling_ssel: Option<&'a [u8]>, pub called_ssel: Option<&'a [u8]>,
    pub user_data: &'a [u8], pub extended_user_data: bool, // parameter 194 in place of 193
}
pub struct Refuse<'a> { pub transport_disconnect: Option<u8>, pub reason: Option<u8>, pub reason_data: &'a [u8] }
pub struct Release<'a> { pub transport_disconnect: Option<u8>, pub user_data: &'a [u8] }
pub fn decode<'a>(tsdu: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Spdu<'a>, DecodeError>;
impl Spdu<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
/// Prepends `DATA_HEADER` to the octets that the writer holds.
pub fn wrap_data(w: &mut Writer<'_>) -> Result<(), EncodeError>;
```

Rules: the identifiers are those of the table in note 02, section 1.3. A length of 255 or more uses `FF` and two octets. An identifier that the table does not list is `UnknownPdu`.

Deviations:

- `SessionUnknownParameter`: a parameter code that the layer does not know.
- `SessionParameterOrder`: parameters that are not in ascending order.
- `SessionUserDataOver512`: more than 512 octets in parameter 193 of CONNECT.
- [ ] Step 1: Write the failing tests

```rust
#[test]
fn decodes_connect_and_accept_of_the_capture() {
    let Spdu::Connect(cn) = strict(crate::testdata::CONNECT).0.unwrap() else { panic!("not CONNECT") };
    assert_eq!((cn.protocol_options, cn.version, cn.user_requirements), (Some(0), Some(2), Some(0x0002)));
    assert_eq!((cn.calling_ssel, cn.called_ssel), (Some(&[0x00, 0x01][..]), Some(&[0x00, 0x02][..])));
    assert_eq!((cn.user_data.len(), &cn.user_data[..3], cn.extended_user_data), (166, &[0x31, 0x81, 0xA3][..], false));
    let Spdu::Accept(ac) = strict(crate::testdata::ACCEPT).0.unwrap() else { panic!("not ACCEPT") };
    assert_eq!((ac.calling_ssel, ac.called_ssel, ac.user_data.len()), (None, None, 135));
}

#[test]
fn decodes_data_release_and_abort() {
    assert_eq!(strict(crate::testdata::DATA).0.unwrap(), Spdu::Data(&crate::testdata::DATA[4..]));
    assert_eq!(strict(&[0x09, 0x04, 0xC1, 0x02, 0xAA, 0xBB]).0.unwrap(), Spdu::Finish(Release { transport_disconnect: None, user_data: &[0xAA, 0xBB] }));
    assert_eq!(strict(&[0x19, 0x05, 0x11, 0x01, 0x0B, 0xC1, 0x00]).0.unwrap(), Spdu::Abort(Release { transport_disconnect: Some(0x0B), user_data: &[] }));
    assert_eq!(strict(&[0x1A, 0x00]).0.unwrap(), Spdu::AbortAccept);
}

#[test]
fn reads_a_three_octet_length() {
    let mut spdu = vec![0x0A, 0xFF, 0x01, 0x04, 0xC1, 0xFF, 0x01, 0x00];
    spdu.extend(vec![0x55; 256]);
    let Spdu::Disconnect(dn) = strict(&spdu).0.unwrap() else { panic!("not DISCONNECT") };
    assert_eq!(dn.user_data.len(), 256);
}

#[test]
fn applies_the_two_modes() {
    let unknown = [0x0A, 0x03, 0x7B, 0x01, 0x00];
    assert_eq!(strict(&unknown).0.unwrap_err().kind, DecodeErrorKind::Rejected(Deviation::SessionUnknownParameter { code: 0x7B }));
    assert_eq!(tolerant(&unknown).1, vec![Deviation::SessionUnknownParameter { code: 0x7B }]);
    assert_eq!(strict(&[0x63, 0x00]).0.unwrap_err().kind, DecodeErrorKind::UnknownPdu);
    assert_eq!(strict(&[0x0D, 0xFF, 0xFF, 0xFF]).0.unwrap_err().kind, DecodeErrorKind::Truncated);
    assert_eq!(strict(&[0x01, 0x00, 0x02, 0x00]).0.unwrap_err().kind, DecodeErrorKind::UnknownPdu); // GIVE TOKENS with no DATA TRANSFER
}

#[test]
fn encoding_gives_the_bytes_of_the_capture() {
    for vector in [crate::testdata::CONNECT, crate::testdata::ACCEPT, crate::testdata::DATA] {
        let spdu = strict(vector).0.unwrap();
        let mut buf = [0u8; 512];
        let mut w = Writer::new(&mut buf);
        spdu.encode(&mut w).unwrap();
        assert_eq!(w.as_bytes(), vector);
    }
}
```

- [ ] Step 2: Run `cargo test -p tase2 session`. Expected: the build fails.
- [ ] Step 3: Implement the types, `decode`, `encode`, and `wrap_data`. `encode` writes the Connect/Accept Item (5), then 20, 51, 52, and the user data, as in note 02.
- [ ] Step 4: Run `cargo test -p tase2 session` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(session): decode and encode session SPDUs"`.

### Task 10: Presentation PPDUs

Source: note 02, section 1.4. Note 19, "Limits" (64 contexts).

Files:

- Create: `crates/tase2/src/presentation.rs`

Interfaces:

- Consumes: `Reader`, `Budget`, `Oid`, `BitString`, `Writer`.
- Produces:

```rust
pub struct ContextDef<'a> { pub id: i64, pub abstract_syntax: Oid<'a>, pub transfer_syntaxes: &'a [u8] } // the raw content of the list
pub struct ContextResult<'a> { pub result: i64, pub transfer_syntax: Option<Oid<'a>>, pub provider_reason: Option<i64> }
pub struct Cp<'a> {
    pub protocol_version: Option<BitString<'a>>, pub calling_psel: Option<&'a [u8]>, pub called_psel: Option<&'a [u8]>,
    pub requirements: Option<BitString<'a>>, pub user_data: Option<&'a [u8]>, /* private: the context list */
}
impl<'a> Cp<'a> { pub fn contexts(&self) -> impl Iterator<Item = ContextDef<'a>> + '_; }
pub struct Cpa<'a> {
    pub protocol_version: Option<BitString<'a>>, pub responding_psel: Option<&'a [u8]>,
    pub requirements: Option<BitString<'a>>, pub user_data: Option<&'a [u8]>, /* private: the result list */
}
impl<'a> Cpa<'a> { pub fn results(&self) -> impl Iterator<Item = ContextResult<'a>> + '_; }
pub struct Cpr<'a> { pub responding_psel: Option<&'a [u8]>, pub provider_reason: Option<i64>, pub user_data: Option<&'a [u8]> }
pub enum Abort<'a> { User { user_data: Option<&'a [u8]> }, Provider { reason: Option<i64>, event: Option<i64> } }
pub enum PdvValue<'a> { SingleAsn1(&'a [u8]), OctetAligned(&'a [u8]), Arbitrary(BitString<'a>) }
pub struct Pdv<'a> { pub transfer_syntax: Option<Oid<'a>>, pub context_id: i64, pub value: PdvValue<'a> }
pub fn decode_cp<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Cp<'a>, DecodeError>;
pub fn decode_cpa<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Cpa<'a>, DecodeError>;
pub fn decode_cpr<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Cpr<'a>, DecodeError>;
pub fn decode_abort<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Abort<'a>, DecodeError>;
/// `user_data` is a whole `61` element. Calls `each` for each PDV in it.
pub fn decode_user_data<'a>(user_data: &'a [u8], ctx: &mut DecodeCtx<'_>, each: &mut dyn FnMut(Pdv<'a>)) -> Result<(), DecodeError>;
/// Wraps the octets that the writer holds as one PDV with a single ASN.1 value: `61 { 30 { 02 id, A0 { ... } } }`.
pub fn wrap_user_data(w: &mut Writer<'_>, context_id: i64) -> Result<(), EncodeError>;
pub struct CpParams<'p> {
    pub protocol_version: bool, pub calling_psel: &'p [u8], pub called_psel: &'p [u8],
    pub contexts: &'p [(i64, &'p [u64])], // identifier and abstract syntax. The transfer syntax is BER (2.1.1)
    pub requirements: Option<&'p [u8]>,   // the content of the bit string
}
/// Wraps the octets that the writer holds (a whole `61` element) in a CP.
pub fn wrap_cp(w: &mut Writer<'_>, params: &CpParams<'_>) -> Result<(), EncodeError>;
pub struct CpaParams<'p> { pub protocol_version: bool, pub responding_psel: &'p [u8], pub results: &'p [i64], pub requirements: Option<&'p [u8]> }
/// Wraps the octets that the writer holds in a CPA. Each accepted context gets the BER transfer syntax.
pub fn wrap_cpa(w: &mut Writer<'_>, params: &CpaParams<'_>) -> Result<(), EncodeError>;
/// Each `encode` writes the fields as they were decoded. `Cp` and `Cpa` write their context list unchanged.
impl Cp<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
impl Cpa<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
impl Cpr<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
impl Abort<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
```

The `user_data` fields hold the whole `61` element. A CP and a CPA have the same outer tag, so the caller selects the function from the session SPDU. Rules: a mode selector other than 1 (normal mode) is `InvalidValue`. More than 64 contexts or results is `SizeLimit`. A field with a tag that the layer does not know is the deviation `UnknownField`.

- [ ] Step 1: Write the failing tests

```rust
fn cp_of_the_capture() -> &'static [u8] { &crate::testdata::CONNECT[24..] } // the user data of CONNECT
fn cpa_of_the_capture() -> &'static [u8] { &crate::testdata::ACCEPT[16..] }

#[test]
fn decodes_the_cp_of_the_capture() {
    let cp = decode_cp(cp_of_the_capture(), &mut strict_ctx()).unwrap(); // strict_ctx: test helper
    assert_eq!(cp.protocol_version.map(|v| v.bit(0)), Some(true));
    assert_eq!((cp.calling_psel, cp.called_psel), (Some(&[0, 0, 0, 1][..]), Some(&[0, 0, 0, 2][..])));
    let contexts: Vec<(i64, String)> = cp.contexts().map(|c| (c.id, c.abstract_syntax.to_string())).collect();
    assert_eq!(contexts, vec![(1, "2.2.1.0.1".to_string()), (3, "1.0.9506.2.1".to_string())]);
    assert!(cp.requirements.is_some());
    assert_eq!(cp.user_data.map(|u| (u[0], u.len())), Some((0x61, 98)));
}

#[test]
fn decodes_the_cpa_of_the_capture() {
    let cpa = decode_cpa(cpa_of_the_capture(), &mut strict_ctx()).unwrap();
    assert_eq!(cpa.responding_psel, Some(&[0, 0, 0, 2][..]));
    let results: Vec<(i64, Option<String>)> = cpa.results().map(|r| (r.result, r.transfer_syntax.map(|o| o.to_string()))).collect();
    assert_eq!(results, vec![(0, Some("2.1.1".to_string())), (0, Some("2.1.1".to_string()))]);
    assert!(cpa.requirements.is_none());
}

#[test]
fn decodes_the_pdv_of_a_data_ppdu() {
    let mut seen = Vec::new();
    decode_user_data(&crate::testdata::DATA[4..], &mut strict_ctx(), &mut |pdv| seen.push((pdv.context_id, pdv.value))).unwrap();
    assert_eq!(seen, vec![(3, PdvValue::SingleAsn1(crate::testdata::DATA_MMS))]);
}

#[test]
fn applies_limits_and_modes() {
    // One context definition is 30 0B 02 01 01 06 01 28 30 03 06 01 51. many_contexts(n): test helper that builds a CP with n of them.
    assert_eq!(decode_cp(&many_contexts(65), &mut strict_ctx()).unwrap_err().kind, DecodeErrorKind::SizeLimit);
    assert!(decode_cp(&many_contexts(64), &mut strict_ctx()).is_ok());
    let not_normal = [0x31, 0x05, 0xA0, 0x03, 0x80, 0x01, 0x00];
    assert_eq!(decode_cp(&not_normal, &mut strict_ctx()).unwrap_err().kind, DecodeErrorKind::InvalidValue);
    let unknown_field = [0x31, 0x0A, 0xA0, 0x03, 0x80, 0x01, 0x01, 0xA2, 0x03, 0x9F, 0x1F, 0x00]; // field [31] in the parameters
    assert!(matches!(decode_cp(&unknown_field, &mut strict_ctx()).unwrap_err().kind, DecodeErrorKind::Rejected(Deviation::UnknownField { .. })));
}

#[test]
fn encoding_gives_the_bytes_of_the_capture() {
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.prepend(crate::testdata::DATA_MMS).unwrap();
    wrap_user_data(&mut w, 3).unwrap();
    assert_eq!(w.as_bytes(), &crate::testdata::DATA[4..]);

    let mut buf = [0u8; 256];
    let mut w = Writer::new(&mut buf);
    w.prepend(&cp_of_the_capture()[68..]).unwrap(); // the user data of the CP, 98 octets
    wrap_cp(&mut w, &CpParams {
        protocol_version: true, calling_psel: &[0, 0, 0, 1], called_psel: &[0, 0, 0, 2],
        contexts: &[(1, &[2, 2, 1, 0, 1]), (3, &[1, 0, 9506, 2, 1])], requirements: Some(&[0x06, 0x00]),
    }).unwrap();
    assert_eq!(w.as_bytes(), cp_of_the_capture());

    let mut w = Writer::new(&mut buf);
    w.prepend(&cpa_of_the_capture()[40..]).unwrap(); // the user data of the CPA, 95 octets
    wrap_cpa(&mut w, &CpaParams { protocol_version: true, responding_psel: &[0, 0, 0, 2], results: &[0, 0], requirements: None }).unwrap();
    assert_eq!(w.as_bytes(), cpa_of_the_capture());
}

#[test]
fn a_decoded_cp_and_cpa_encode_to_the_same_bytes() {
    let mut buf = [0u8; 256];
    let mut w = Writer::new(&mut buf);
    decode_cp(cp_of_the_capture(), &mut strict_ctx()).unwrap().encode(&mut w).unwrap();
    assert_eq!(w.as_bytes(), cp_of_the_capture());
    let mut w = Writer::new(&mut buf);
    decode_cpa(cpa_of_the_capture(), &mut strict_ctx()).unwrap().encode(&mut w).unwrap();
    assert_eq!(w.as_bytes(), cpa_of_the_capture());
}

#[test]
fn reject_and_abort_decode_again() {
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    Cpr { responding_psel: None, provider_reason: Some(1), user_data: None }.encode(&mut w).unwrap();
    assert_eq!(decode_cpr(w.as_bytes(), &mut strict_ctx()).unwrap().provider_reason, Some(1));
    let mut w = Writer::new(&mut buf);
    Abort::Provider { reason: Some(2), event: None }.encode(&mut w).unwrap();
    assert_eq!(decode_abort(w.as_bytes(), &mut strict_ctx()).unwrap(), Abort::Provider { reason: Some(2), event: None });
}
```

- [ ] Step 2: Run `cargo test -p tase2 presentation`. Expected: the build fails.
- [ ] Step 3: Implement the types and functions. `wrap_cp` and `wrap_cpa` write the fields in the order of the layout in note 02, section 1.4.
- [ ] Step 4: Run `cargo test -p tase2 presentation` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(presentation): decode and encode presentation PPDUs"`.

### Task 11: ACSE APDUs

Source: note 02, sections 1.5 and 1.8. Design, "Lower layers" (the two context names).

Files:

- Create: `crates/tase2/src/acse.rs`

Interfaces:

- Produces:

```rust
pub enum Apdu<'a> { Aarq(Aarq<'a>), Aare(Aare<'a>), Rlrq(Release<'a>), Rlre(Release<'a>), Abrt(Abort<'a>) }
pub enum ApTitle<'a> { Form1(&'a [u8]), Form2(Oid<'a>) }      // Form1 holds the raw directory name
pub enum AeQualifier<'a> { Form1(&'a [u8]), Form2(i64) }
pub struct External<'a> { pub direct_reference: Option<Oid<'a>>, pub indirect_reference: Option<i64>, pub single_asn1: &'a [u8] }
pub struct Aarq<'a> {
    pub protocol_version: Option<BitString<'a>>, pub context_name: Oid<'a>,
    pub called_ap_title: Option<ApTitle<'a>>, pub called_ae_qualifier: Option<AeQualifier<'a>>,
    pub calling_ap_title: Option<ApTitle<'a>>, pub calling_ae_qualifier: Option<AeQualifier<'a>>,
    pub authentication: Option<&'a [u8]>, // the raw fields 8A, 8B, and AC, from the first one to the last one
    pub user_information: Option<External<'a>>,
}
pub enum Diagnostic { ServiceUser(i64), ServiceProvider(i64) }
pub struct Aare<'a> {
    pub protocol_version: Option<BitString<'a>>, pub context_name: Oid<'a>, pub result: i64,
    pub diagnostic: Option<Diagnostic>,
    pub responding_ap_title: Option<ApTitle<'a>>, pub responding_ae_qualifier: Option<AeQualifier<'a>>,
    pub user_information: Option<External<'a>>,
}
pub struct Release<'a> { pub reason: Option<i64>, pub user_information: Option<External<'a>> }
pub struct Abort<'a> { pub source: i64, pub diagnostic: Option<i64>, pub user_information: Option<External<'a>> }
pub enum AppContext { Mms2_3, Mms1_1, Other }
impl AppContext { pub fn of(name: &Oid<'_>) -> Self; pub const fn arcs(self) -> Option<&'static [u64]>; }
pub fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Apdu<'a>, DecodeError>;
impl Apdu<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
```

Rules: an outer tag other than `60` to `64` is `UnknownPdu`. The decoder accepts both context names in both modes, and it accepts a missing AP-title and AE-qualifier. A field with a tag that the layer does not know is the deviation `UnknownField`. The invocation identifiers (`A4`, `A5`, `A8`, `A9` in AARQ) are known fields that the decoder skips.

- [ ] Step 1: Write the failing tests

```rust
fn aarq_of_the_capture() -> &'static [u8] { &crate::testdata::CONNECT[101..] } // 60 57 ...
fn aare_of_the_capture() -> &'static [u8] { &crate::testdata::ACCEPT[65..] }   // 61 54 ...

#[test]
fn decodes_the_aarq_of_the_capture() {
    let Apdu::Aarq(aarq) = decode(aarq_of_the_capture(), &mut strict_ctx()).unwrap() else { panic!("not AARQ") };
    assert_eq!(aarq.context_name.to_string(), "1.0.9506.1.1");
    assert_eq!(AppContext::of(&aarq.context_name), AppContext::Mms1_1);
    assert!(matches!(aarq.called_ap_title, Some(ApTitle::Form2(ref o)) if o.to_string() == "1.1.2"));
    assert_eq!(aarq.called_ae_qualifier, Some(AeQualifier::Form2(2)));
    assert!(matches!(aarq.calling_ap_title, Some(ApTitle::Form2(ref o)) if o.to_string() == "1.1.1"));
    assert_eq!(aarq.calling_ae_qualifier, Some(AeQualifier::Form2(1)));
    let info = aarq.user_information.unwrap();
    assert_eq!((info.direct_reference.map(|o| o.to_string()), info.indirect_reference), (Some("2.1.1".to_string()), Some(3)));
    assert_eq!((info.single_asn1[0], info.single_asn1.len()), (0xA8, 39)); // the MMS initiate request
}

#[test]
fn decodes_the_aare_of_the_capture() {
    let Apdu::Aare(aare) = decode(aare_of_the_capture(), &mut strict_ctx()).unwrap() else { panic!("not AARE") };
    assert_eq!((aare.result, aare.diagnostic), (0, Some(Diagnostic::ServiceUser(0))));
    assert_eq!(aare.responding_ae_qualifier, Some(AeQualifier::Form2(2)));
    let info = aare.user_information.unwrap();
    assert_eq!((info.direct_reference.is_none(), info.indirect_reference, info.single_asn1[0]), (true, Some(3), 0xA9));
}

#[test]
fn decodes_release_and_abort() {
    assert_eq!(decode(&[0x62, 0x03, 0x80, 0x01, 0x00], &mut strict_ctx()).unwrap(), Apdu::Rlrq(Release { reason: Some(0), user_information: None }));
    assert_eq!(decode(&[0x63, 0x00], &mut strict_ctx()).unwrap(), Apdu::Rlre(Release { reason: None, user_information: None }));
    assert_eq!(decode(&[0x64, 0x03, 0x80, 0x01, 0x01], &mut strict_ctx()).unwrap(), Apdu::Abrt(Abort { source: 1, diagnostic: None, user_information: None }));
    assert_eq!(decode(&[0x65, 0x00], &mut strict_ctx()).unwrap_err().kind, DecodeErrorKind::UnknownPdu);
}

#[test]
fn accepts_an_aarq_with_no_titles_and_the_other_context_name() {
    let aarq = [0x60, 0x09, 0xA1, 0x07, 0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x03];
    let Apdu::Aarq(aarq) = decode(&aarq, &mut strict_ctx()).unwrap() else { panic!("not AARQ") };
    assert_eq!(AppContext::of(&aarq.context_name), AppContext::Mms2_3);
    assert!(aarq.called_ap_title.is_none() && aarq.user_information.is_none());
    assert_eq!(AppContext::Mms2_3.arcs(), Some(&[1, 0, 9506, 2, 3][..]));
}

#[test]
fn encoding_gives_the_bytes_of_the_capture() {
    for vector in [aarq_of_the_capture(), aare_of_the_capture()] {
        let apdu = decode(vector, &mut strict_ctx()).unwrap();
        let mut buf = [0u8; 256];
        let mut w = Writer::new(&mut buf);
        apdu.encode(&mut w).unwrap();
        assert_eq!(w.as_bytes(), vector);
    }
}
```

- [ ] Step 2: Run `cargo test -p tase2 acse`. Expected: the build fails.
- [ ] Step 3: Implement the types, `decode`, and `encode`. `encode` writes the fields in ascending tag order.
- [ ] Step 4: Run `cargo test -p tase2 acse` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(acse): decode and encode ACSE APDUs"`.

### Task 12: Dissector for one connection

Source: design, milestone 1 ("decode the reference capture up to the MMS PDU") and "Lower layers". Note 02, sections 1 and 1.8.

Files:

- Create: `crates/tase2/src/dissect.rs`

Interfaces:

- Consumes: the `decode` functions of Tasks 6 to 11, and `Reassembler`.
- Produces:

```rust
pub enum Side { Caller, Called } // the caller sends the first octets
pub enum Event<'a> {
    Tpdu(cotp::Tpdu<'a>), Spdu(session::Spdu<'a>),
    Cp(presentation::Cp<'a>), Cpa(presentation::Cpa<'a>), Cpr(presentation::Cpr<'a>), PresentationAbort(presentation::Abort<'a>),
    Acse(acse::Apdu<'a>),
    /// One MMS PDU. This milestone does not decode it.
    Mms(&'a [u8]),
}
pub struct Dissector { /* per side: unread octets and a Reassembler. Shared: the presentation contexts from the CP */ }
impl Dissector {
    pub fn new(mode: Mode, limits: Limits) -> Self;
    /// Adds octets from one side of the TCP connection, in order. Calls `each` for each event, lowest layer first.
    pub fn push(&mut self, side: Side, bytes: &[u8], sink: &mut dyn DeviationSink, each: &mut dyn FnMut(Event<'_>)) -> Result<(), DecodeError>;
    /// Drops the unread octets and the partial TSDU of one side, after a gap in the stream.
    pub fn resync(&mut self, side: Side);
}
```

Rules: the session SPDU selects the presentation decoder. CONNECT gives CP, ACCEPT gives CPA, REFUSE gives CPR, and ABORT gives an abort PPDU. The others give user data. The abstract syntax of the CP maps each context identifier to ACSE or MMS. With no CP, the tolerant mode takes 1 for ACSE and 3 for MMS and reports `PresentationContextAssumed`, and the strict mode rejects it. A DT TPDU without the EOT mark gives the `Tpdu` event only, until its TSDU is complete. After an error, `push` returns it and drops the frame that failed. It keeps the octets that follow that frame, and the next call continues with them.

- [ ] Step 1: Write the failing tests

```rust
fn tpkt_dt(tsdu: &[u8]) -> Vec<u8>;     // test helper: TPKT + "02 F0 80" + tsdu
fn names(events: &[String]) -> Vec<&str>; // each event is recorded as a short name, for example "cr", "connect", "cp", "aarq", "mms"

#[test]
fn decodes_the_handshake_and_the_first_request() {
    let mut d = Dissector::new(Mode::Strict, Limits::default());
    let mut seen = Vec::new(); // filled through `each` by the helper `feed`
    feed(&mut d, Side::Caller, &frame(crate::testdata::CR), &mut seen);
    feed(&mut d, Side::Called, &frame(crate::testdata::CC), &mut seen);
    feed(&mut d, Side::Caller, &tpkt_dt(crate::testdata::CONNECT), &mut seen);
    feed(&mut d, Side::Called, &tpkt_dt(crate::testdata::ACCEPT), &mut seen);
    feed(&mut d, Side::Caller, &tpkt_dt(crate::testdata::DATA), &mut seen);
    assert_eq!(names(&seen), ["cr", "cc", "dt", "connect", "cp", "aarq", "mms", "dt", "accept", "cpa", "aare", "mms", "dt", "data", "mms"]);
}

#[test]
fn one_octet_at_a_time_gives_the_same_events() {
    let stream: Vec<u8> = [frame(crate::testdata::CR), tpkt_dt(crate::testdata::CONNECT), tpkt_dt(crate::testdata::DATA)].concat();
    let whole = events_of(&[&stream[..]]);                                         // one push
    let single: Vec<&[u8]> = stream.iter().map(core::slice::from_ref).collect();
    assert_eq!(events_of(&single), whole);
}

#[test]
fn a_tsdu_that_is_split_inside_a_length_decodes() {
    // ACCEPT in two DT TPDUs. Octet 18 is the second length octet of the CPA, so the split is inside a length.
    let (first, second) = (&crate::testdata::ACCEPT[..18], &crate::testdata::ACCEPT[18..]);
    let mut d = Dissector::new(Mode::Strict, Limits::default());
    let mut seen = Vec::new();
    feed(&mut d, Side::Caller, &tpkt_dt(crate::testdata::CONNECT), &mut seen);
    seen.clear();
    feed(&mut d, Side::Called, &tpkt_dt_parts(&[first, second]), &mut seen); // the first DT has no EOT mark
    assert_eq!(names(&seen), ["dt", "dt", "accept", "cpa", "aare", "mms"]);
}

#[test]
fn a_stream_that_starts_after_the_handshake() {
    let mut d = Dissector::new(Mode::Tolerant, Limits::default());
    let (mut seen, mut deviations) = (Vec::new(), Vec::new());
    feed_with(&mut d, Side::Caller, &tpkt_dt(crate::testdata::DATA), &mut deviations, &mut seen);
    assert_eq!(names(&seen), ["dt", "data", "mms"]);
    assert_eq!(deviations, vec![Deviation::PresentationContextAssumed { id: 3 }]);
    let mut strict = Dissector::new(Mode::Strict, Limits::default());
    let err = strict.push(Side::Caller, &tpkt_dt(crate::testdata::DATA), &mut Discard, &mut |_| {}).unwrap_err();
    assert_eq!(err.kind, DecodeErrorKind::Rejected(Deviation::PresentationContextAssumed { id: 3 }));
}

#[test]
fn the_state_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<Dissector>();
    assert_send_sync::<cotp::Reassembler>();
    assert_send_sync::<DecodeError>();
    assert_send_sync::<EncodeError>();
}

#[test]
fn an_error_does_not_block_the_next_frame() {
    let mut d = Dissector::new(Mode::Tolerant, Limits::default());
    assert!(d.push(Side::Caller, &frame(&[0x02, 0x70, 0x80]), &mut Discard, &mut |_| {}).is_err());
    let mut seen = Vec::new();
    feed(&mut d, Side::Caller, &frame(crate::testdata::CR), &mut seen);
    assert_eq!(names(&seen), ["cr"]);
}
```

- [ ] Step 2: Run `cargo test -p tase2 dissect`. Expected: the build fails.
- [ ] Step 3: Implement `Dissector`.
- [ ] Step 4: Run `cargo test -p tase2 dissect` and `cargo lint`. Expected: both pass.
- [ ] Step 5: Commit with `git commit -m "feat(dissect): join the lower layers for one connection"`.

### Task 13: Capture reading and replay of the reference capture

Source: design, "Testing" ("Capture replay runs each reference capture through the tolerant decoder. Tests assert on structure only") and "Evidence" (B13). [`testdata/captures/README.md`](../../testdata/captures/README.md).

Files:

- Create: `crates/tase2/src/cli/{mod,capture}.rs`, `crates/tase2/tests/capture_replay.rs`
- Modify: `crates/tase2/Cargo.toml` (optional dependencies `pcap-file`, `etherparse`, and `flate2`), `crates/tase2/src/lib.rs` (the `cli` module, see the next paragraph)

Interfaces:

- Produces:

```rust
// cli/capture.rs
pub enum CaptureError { Io(std::io::Error), Format(String) }
pub struct Segment { pub packet: u32, pub side: Side, pub payload: Vec<u8>, pub gap: bool } // gap: octets are missing before this segment
pub struct Connection { pub caller: std::net::SocketAddr, pub called: std::net::SocketAddr, pub segments: Vec<Segment> }
/// Reads a pcap or pcapng stream, also with gzip compression, and returns each TCP connection that uses `port`.
/// The segments of a connection are in stream order: no octet is repeated, and a segment that arrives early waits for its turn.
pub fn read_connections(input: impl std::io::Read, port: u16) -> Result<Vec<Connection>, CaptureError>;
```

In `lib.rs`, the module is `#[cfg(feature = "cli")] #[doc(hidden)] pub mod cli;`, and `extern crate std;` has the same `cfg`. The module documentation says: "Not part of the public API, and with no SemVer guarantee."

The caller is the end that sends the SYN. If the capture has no SYN, the caller is the end that sends the first payload. A packet that is not TCP over IPv4 or IPv6 on Ethernet is skipped. A file that ends in the middle of a packet gives the connections up to that point.

- [ ] Step 1: Write the failing tests. Unit tests in `capture.rs` build small capture files in memory with `pcap-file`:

```rust
#[test] fn returns_segments_in_stream_order()      // segments sent as 1, 3, 2 come out as 1, 2, 3
#[test] fn drops_a_repeated_segment()              // a retransmission adds no octets
#[test] fn marks_a_gap()                           // a lost segment sets `gap` on the next one
#[test] fn separates_two_connections()             // two client ports give two `Connection` values
#[test] fn a_truncated_file_gives_what_it_holds()  // the last packet is cut: one connection, no error
#[test] fn a_file_that_is_not_a_capture_is_a_format_error()
```

`tests/capture_replay.rs` starts with a `//!` line that describes the file, and then `#![cfg(feature = "cli")]`. Its helpers are in `#[cfg(test)] mod helpers { ... }`, because the lint exemptions for tests cover only test code:

```rust
#[test]
fn the_reference_capture_decodes_in_tolerant_mode() {
    let file = std::fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/captures/wireshark-wiki/mms.pcap.gz")).unwrap();
    let connections = tase2::cli::capture::read_connections(file, 102).unwrap();
    assert_eq!(connections.len(), 1);
    let counts = replay(&connections[0], tase2::dialect::Mode::Tolerant); // test helper: a map from event name to count, plus the deviations
    assert_eq!(counts.errors, 0);
    assert_eq!((counts.of("cr"), counts.of("cc"), counts.of("dt"), counts.of("dr")), (1, 1, 163, 0));
    assert_eq!((counts.of("connect"), counts.of("accept"), counts.of("data")), (1, 1, 161));
    assert_eq!((counts.of("aarq"), counts.of("aare")), (1, 1));
    // MMS PDUs by their first octet: initiate request and response, confirmed request and response, unconfirmed.
    assert_eq!(counts.mms_by_tag, [(0xA0, 23), (0xA1, 23), (0xA3, 115), (0xA8, 1), (0xA9, 1)].into());
    assert!(counts.deviations.is_empty());
}

#[test]
fn the_reference_capture_also_decodes_in_strict_mode() {
    // The same replay with Mode::Strict: counts.errors == 0.
}
```

The counts come from `tshark` on the same file. They are structure, not content.

- [ ] Step 2: Run `cargo test -p tase2 --features cli capture`. Expected: the build fails.
- [ ] Step 3: Add the three dependencies with `cargo add --optional`. Delete the feature lines that `cargo add` writes. The only feature line for them is `cli = ["dep:etherparse", "dep:flate2", "dep:pcap-file"]`. Run `cargo deny check`. Expected: it passes.
- [ ] Step 4: Implement `read_connections`.
- [ ] Step 5: Run `cargo test-all` and `cargo lint`. Expected: both pass. If the strict replay reports an error, do not weaken the test: find the cause. A real peer deviation becomes a new `Deviation` variant, a tolerant rule, and an entry in `docs/evidence.md` (Task 16).
- [ ] Step 6: Commit with `git commit -m "feat(cli): read captures and replay the reference capture"`.

### Task 14: The `decode` command

Source: design, "Simulator" (the `decode` command) and milestone 1.

Files:

- Create: `crates/tase2/src/cli/decode.rs`, `crates/tase2/src/bin/tase2.rs`
- Modify: `crates/tase2/Cargo.toml` (optional dependency `clap` with the `derive` feature. The feature line becomes `cli = ["dep:clap", "dep:etherparse", "dep:flate2", "dep:pcap-file"]`. A `[[bin]]` entry `name = "tase2"`, `required-features = ["cli"]`), `README.md` (a short "Decode a capture" example), `Makefile` (`build` already builds each feature)

Interfaces:

- Consumes: `read_connections`, `Dissector`.
- Produces:

```rust
pub struct DecodeOptions { pub port: u16, pub mode: Mode }
/// Writes one line for each event, and returns the count of decode errors.
pub fn run(input: impl std::io::Read, options: &DecodeOptions, out: &mut dyn std::io::Write) -> Result<u32, CaptureError>;
```

The program is `tase2 decode [--port <PORT>] [--strict] <FILE>`. The default port is 102, and the default mode is tolerant. The exit code is 0 with no decode error and 1 with one or more decode errors. It is 2 for a file that the program cannot read.

Each line is `<packet> <source> > <destination> <LAYER> <summary>`, with these summaries:

| Event | Layer and summary |
|---|---|
| CR, CC | `COTP CR src-ref=0xb001 dst-ref=0x0000 tpdu-size=1024 calling-tsel=0001 called-tsel=0002`. A field that is absent is not printed |
| DT | `COTP DT eot=1 len=197` |
| DR | `COTP DR src-ref=0x0002 dst-ref=0x0001 reason=3` |
| SPDU | `SES CONNECT version=2 calling-ssel=0001 called-ssel=0002 user-data=166`. The names are CONNECT, ACCEPT, REFUSE, FINISH, DISCONNECT, NOT-FINISHED, ABORT, ABORT-ACCEPT, and DATA |
| CP, CPA | `PRES CP calling-psel=00000001 called-psel=00000002 contexts=1:2.2.1.0.1,3:1.0.9506.2.1` and `PRES CPA responding-psel=00000002 results=0,0` |
| ACSE | `ACSE AARQ context=1.0.9506.1.1 called=1.1.2/2 calling=1.1.1/1` and `ACSE AARE result=0 context=1.0.9506.1.1` |
| MMS | `MMS confirmed-request len=8`. The name comes from the first octet, as the next table shows. Another octet prints `unknown-0x..` |
| Deviation | `NOTE <layer> at offset <n>: <the Display text of the deviation>` |
| Error | `ERROR <layer> at offset <n>: <message>` |
| Gap | `GAP octets are missing in the stream` |

The names of an MMS PDU, by its first octet:

| Octet | Name | Octet | Name |
|---|---|---|---|
| `A0` | `confirmed-request` | `A7` | `cancel-error` |
| `A1` | `confirmed-response` | `A8` | `initiate-request` |
| `A2` | `confirmed-error` | `A9` | `initiate-response` |
| `A3` | `unconfirmed` | `AA` | `initiate-error` |
| `A4` | `reject` | `AB` | `conclude-request` |
| `A5` | `cancel-request` | `AC` | `conclude-response` |
| `A6` | `cancel-response` | `AD` | `conclude-error` |

- [ ] Step 1: Write the failing tests. The first one reads the reference capture, which is outside the package, so it goes in `tests/capture_replay.rs`. The second one goes in `decode.rs`.

```rust
#[test]
fn prints_the_handshake_of_the_reference_capture() {
    let mut out = Vec::new();
    let errors = run(reference_capture(), &DecodeOptions { port: 102, mode: Mode::Tolerant }, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(errors, 0);
    let summaries: Vec<&str> = text.lines().take(7).map(after_the_addresses).collect(); // test helper: the text from the layer name
    assert_eq!(summaries, [
        "COTP CR src-ref=0xb001 dst-ref=0x0000 tpdu-size=1024 calling-tsel=0001 called-tsel=0002",
        "COTP CC src-ref=0x1802 dst-ref=0xb001 tpdu-size=1024",
        "COTP DT eot=1 len=190",
        "SES CONNECT version=2 calling-ssel=0001 called-ssel=0002 user-data=166",
        "PRES CP calling-psel=00000001 called-psel=00000002 contexts=1:2.2.1.0.1,3:1.0.9506.2.1",
        "ACSE AARQ context=1.0.9506.1.1 called=1.1.2/2 calling=1.1.1/1",
        "MMS initiate-request len=39",
    ]);
    assert_eq!(text.lines().filter(|l| l.contains(" MMS unconfirmed ")).count(), 115);
}

#[test]
fn counts_errors_and_reports_a_bad_file() {
    // A capture with one valid CR and one frame "03 00 00 07 02 70 80": one ERROR line, the return value 1.
    // An input of 10 random octets: Err(CaptureError::Format(_)).
}
```

Add one test of the program itself in `crates/tase2/tests/capture_replay.rs`: run the binary from `env!("CARGO_BIN_EXE_tase2")` on the reference capture, and assert exit code 0 and 498 or fewer packet numbers in the output. Run it on `Cargo.toml`, and assert exit code 2.

- [ ] Step 2: Run `cargo test -p tase2 --features cli decode`. Expected: the build fails.
- [ ] Step 3: Implement `run` and the program. Write output with `writeln!` to the `out` argument, so that the `print_stdout` lint stays on.
- [ ] Step 4: Run `cargo test-all`, `cargo lint`, and `cargo run -p tase2 --features cli -- decode testdata/captures/wireshark-wiki/mms.pcap.gz`. Expected: the tests pass, and the program prints the lines and exits with 0.
- [ ] Step 5: Commit with `git commit -m "feat(cli): add the decode command"`.

### Task 15: Fuzz targets and their CI

Source: design, "Testing" ("Fuzz targets exist for each codec and each state machine from the first milestone"). Note 04, section 5. Design, "Left to the builder" (the run time of the fuzz jobs).

Files:

- Create: `fuzz/Cargo.toml`, `fuzz/rust-toolchain.toml`, `fuzz/fuzz_targets/{ber,tpkt,cotp,session,presentation,acse,dissect}.rs`, `fuzz/Cargo.lock`, `fuzz/seeds/<target>/*.bin` seed files, `.github/workflows/fuzz.yml`
- Modify: `Makefile` (target `fuzz`), `.gitignore` (add `fuzz/corpus/`), `CONTRIBUTING.md` (a short "Fuzzing" section)
- Modify: `.github/dependabot.yml` (the `cargo` and `rust-toolchain` entries get `directories: [/, /fuzz]`), `.github/workflows/actions.lock` (run `gh actions-lock`)

Interfaces:

- Consumes: each `decode` function, `Dissector`.

Each target reads the first octet of the input as the mode (even is strict, odd is tolerant) and gives the rest to the decoder. The `dissect` target reads the second octet as a chunk size. It pushes the rest in chunks of that size, and it changes the side after each chunk. A target asserts one property: a PDU that decodes also encodes, and the encoded octets decode to an equal value. The `ber` and `dissect` targets only decode.

- [ ] Step 1: Create the `cargo-fuzz` project by hand. `fuzz/Cargo.toml` has its own `[workspace]` table, `publish = false`, the license key, `[package.metadata] cargo-fuzz = true`, and the dependencies `libfuzzer-sys` and `tase2 = { path = "../crates/tase2" }`. It has one `[[bin]]` for each target, with `path`, `test = false`, `doc = false`, and `bench = false`. Commit `fuzz/Cargo.lock`. `fuzz/rust-toolchain.toml` pins one nightly toolchain by date, at least 14 days old.
- [ ] Step 2: Write the seven targets.
- [ ] Step 3: Write the seed files from `crates/tase2/src/testdata.rs` to `fuzz/seeds/<target>/`, with the extension `.bin`. Each file is one constant with the mode octet `01` in front, for each target that can read it. For `dissect`, the seed is the mode octet, the chunk octet `40`, and the five frames of the handshake. libFuzzer writes new inputs to `fuzz/corpus/`, which Git ignores.
- [ ] Step 4: Add the `fuzz` target to the `Makefile`. `make fuzz TARGET=<name> SECONDS=<n>` runs this in `fuzz/`: `mkdir -p corpus/<name> && cargo fuzz run <name> corpus/<name> seeds/<name> -- -max_total_time=<n>`. Do not write `+nightly`: that argument overrides the pin in `fuzz/rust-toolchain.toml`. The defaults are `dissect` and 60.
- [ ] Step 5: Run `make fuzz TARGET=<name> SECONDS=30` for each of the seven targets. Expected: no crash. Fix each crash in the decoder, with a unit test that holds the input, before you continue.
- [ ] Step 6: Write `.github/workflows/fuzz.yml` in the style of `ci.yml`: the Harden Runner step, the checkout with `persist-credentials: false`, and read-only permissions. One job with a matrix of the seven targets. It installs the nightly toolchain, installs `cargo-fuzz` 0.13.2 with `cargo install --locked`, and runs `make fuzz`. The run time is 60 seconds on a push to `main` and on a pull request, and 900 seconds on a weekly schedule. On a crash, the job uploads `fuzz/artifacts/` with `actions/upload-artifact`. The job also runs `cargo fmt --manifest-path fuzz/Cargo.toml --check`.
- [ ] Step 7: Run `gh actions-lock`, then `make all`. Expected: both pass.
- [ ] Step 8: Commit with `git commit -m "test(fuzz): add fuzz targets for each decoder and the dissector"`.

### Task 16: Evidence register and documentation

Source: design, "Evidence" (Q1) and "Milestones" ("Each milestone ends with passing tests and updated documentation").

Files:

- Create: `docs/evidence.md`
- Modify: `README.md` (status, features, minimum Rust version), `CONTRIBUTING.md`, `AGENTS.md` ("Status"), `docs/plans/README.md` (mark milestone 1 as complete), `crates/tase2/src/lib.rs`, the module documentation in `crates/tase2/src/{ber/mod,tpkt,cotp,session,presentation,acse,dissect}.rs`

`docs/evidence.md` starts with the four statuses of the design. It then has one table row for each wire fact that this milestone implements, with the columns Fact, Status, Sources, and Code. These are the first rows:

| Fact | Status | Sources |
|---|---|---|
| The application context name `1.0.9506.1.1` is in use, and so is `1.0.9506.2.3` | `Confirmed` | The reference capture. Note 02, section 1.8 |
| A real product negotiates a TPDU size of 1024 octets | `Confirmed` | The reference capture. Note 02, section 1.2 |
| A stack accepts the TPDU size exponents 12 and 13, which X.224 does not permit in class 0 | `Unverified` | libiec61850 only. Note 02, section 1.2 |
| A session ACCEPT can arrive in two DT TPDUs | `Unverified` | One capture that is a local reference. Note 02, section 1.8 |
| The session ACCEPT of a real product carries no selector | `Confirmed` | The reference capture. Note 02, section 1.3 |
| The user information of AARQ carries a direct reference, and that of AARE does not | `Confirmed` | The reference capture. Note 02, section 1.5 |
| The presentation context identifiers are 1 for ACSE and 3 for MMS | `Confirmed` | The reference capture and libiec61850. Note 02, section 1 |
| The session user data of a CONNECT can exceed 512 octets | `Unverified` | Derived, and second-hand for one stack. Note 02, section 1.3 |

- [ ] Step 1: Write `docs/evidence.md` with these rows, and add the Code column with the module and the `Deviation` variant or the test that covers each fact. Add a row for each deviation that Task 13 found.
- [ ] Step 2: In the module documentation of each layer, name the status of each tolerant rule, with a link to `docs/evidence.md`. Give each layer module one example that decodes or encodes a PDU. The `lib.rs` documentation has the layer list, a "Features" section, the minimum Rust version, one decode example, and one encode example. Each example uses `?` and runs as a doctest.
- [ ] Step 3: Update the status text in `README.md` and `AGENTS.md`: milestone 1 is complete, and the crate decodes the lower layers. Mark the milestone in `docs/plans/README.md`. Add a table of the features to `README.md`. Also add these sentences to it: "The minimum Rust version is 1.100. It rises only in a minor release. The protocol crate forbids `unsafe` code." Add the same rule for the minimum Rust version to `CONTRIBUTING.md`.
- [ ] Step 4: Run `make all`. Expected: it passes.
- [ ] Step 5: Commit with `git commit -m "docs: add the evidence register and the milestone 1 status"`.

## Changes during execution

The code differs from the task text above in the points of this table. The task text stays as it was. For a rule of a standard, [`docs/evidence.md`](../evidence.md) has the clause.

| Task | Difference | Reason |
|---|---|---|
| 1 | `make package` gives `--allow-dirty` to `cargo package` | `make all` runs before the commit, and `cargo package` rejects changed files without that flag |
| 1 | The hook `tombi-format` excludes `Cargo.lock` | Cargo writes that file with its own indentation, and it undoes the format |
| 1 | `Limits` has the constant function `new`, and `DecodeError` is `#[non_exhaustive]` | A constant can hold limits, and a new field is not a breaking change |
| 1 | `make lint` also runs `cargo lint-core` | `make all` then finds a warning in the build with no features |
| 3 | `Tlv` has a fifth public field, `content_offset` | A nested reader needs the start of the content, and a length that is not in its shortest form hides it |
| 3 | `Tlv` is `#[non_exhaustive]` | A new field is then not a breaking change |
| 3 | The universal tag 0 gives `InvalidTag`, except in the two octets that end an indefinite element | BER reserves this tag number, and the task text names no result for it |
| 3 | `enter` gives `InvalidTag` for a primitive element | A primitive element holds no other element |
| 3 | The search for the end of indefinite elements has its own limit for each PDU: `max_ber_elements` times `max_ber_depth` | Without it, one PDU of 16 MiB with 31 indefinite levels used 1.8 seconds |
| 3 | `proptest` has only the feature `std` | This adds fewer crates to `Cargo.lock` |
| 4 | `Oid::arcs` and `string_parts` name their captured lifetimes with `+ use<...>`. The iterators of `Cp` and `Cpa` (Task 10) do the same | The iterators otherwise also borrow the arguments of the functions |
| 4 | `string_parts` accepts one level of parts. A constructed part gives `InvalidTag` | No known peer nests constructed strings |
| 4 | `decode_integer` accepts an encoding that is not in its shortest form, with no deviation | A peer can send such an integer, and the function has no decoder context for a report |
| 5 | `EncodeError` has a fourth variant, `InvalidValue` | `ValueTooLarge` does not describe an object identifier with one arc |
| 5 | The writer gives `InvalidValue` for the universal tag 0 | The reader rejects an element with this tag |
| 7 to 11 | The encoder of each layer writes all of its octets or none | Each layer then has the contract of the BER writer |
| 7 | In a CC, a parameter that X.224 does not define for it is the new deviation `CotpUnknownParameter`. The strict mode rejects it, and the tolerant mode skips it and reports it. In a CR, both modes skip it with no report. The test `applies_the_two_modes` uses a CR for it | X.224 tells a receiver to ignore an undefined parameter in a CR only |
| 7 | A repeated parameter is the new deviation `CotpDuplicateParameter`, and the last value applies | X.224 tells a receiver to use the last value |
| 7 | A preferred maximum TPDU size of zero is `InvalidValue` | X.224 requires a count of 1 or more |
| 7 | A parameter that X.224 does not use in class 0 is the new deviation `CotpParameterNotClass0` in a CC with the class 0. The strict mode rejects it, and the tolerant mode skips it and reports it | X.224 permits no such parameter in that CC |
| 8 | After an error on a TPDU without the EOT mark, the reassembler is not idle. It drops each TPDU up to and including the next EOT mark | The rest of a dropped TSDU otherwise comes out as a full TSDU |
| 8 | The capacity of the buffer never goes above `max_tsdu_len` | A `Vec` doubles its capacity, so the buffer otherwise uses up to two times the limit |
| 8 and 12 | `Reassembler` has the new function `tpdu_lost` | The dissector can lose a TPDU before the reassembler gets it |
| 9 | `SessionUnknownParameter` is now `SessionParameterNotPermitted`, for a code that X.225 defines only for another SPDU or position. The decoder skips an undefined code in both modes. Two assertions of the test `applies_the_two_modes` changed | X.225 tells a receiver to ignore an undefined code |
| 9 | A length of three octets for a value below 255 is the new deviation `SessionLengthNotShortest` | X.225 does not permit that form |
| 9 | A length of zero means that an optional parameter is absent, a selector has 1 to 16 octets, and a data TSDU needs user information | X.225 has these rules, and the task text omits them |
| 9 | In a CONNECT, the parameters 193 and 194 are an error together only if both have octets. `extended_user_data` is `true` only if parameter 194 occurs and parameter 193 has no octets | A length of zero means that the parameter is absent |
| 9 | A DATA TRANSFER or a GIVE TOKENS with a parameter gives `UnknownPdu` | No known ICCP peer uses the segments of the session layer |
| 10 and 11 | Fields in a wrong order are the new deviation `FieldOrder` | A conformant encoder writes the fields in the order of the definition |
| 10 | The decoder skips an unknown field of a CP in both modes. It is a deviation only in the other PPDUs. The test `applies_limits_and_modes` changed | X.226 tells a receiver to ignore an undefined element in a CP |
| 10 | More user data elements can follow the CP element | X.226 permits them |
| 10 | A CPA skips the fields 11 and 13 with no deviation | The first amendment of X.226 defines them |
| 10 | `Cp` has the field `default_context` | A responder must see a default context to reject it |
| 10 | `wrap_cpa` writes the provider reason 0 for a result of 2 | X.226 requires a reason for that result |
| 11 | The decoder skips an unknown field of an AARQ in both modes. It is a deviation only in the other APDUs | X.227 tells a receiver to ignore an undefined field in an AARQ |
| 11 | More tag numbers are known fields that the decoder skips, for example 13 in an AARQ and 11 in an AARE | X.227 and X.227 bis define them |
| 11 | `acse_requirements`, `mechanism_name`, and `authentication_value` replace the field `authentication` of `Aarq`. `Aare` has the same three fields | One raw slice failed for an undefined field between them, and the AARE lost the answer of the responder |
| 11 | The decoder accepts three encodings for the value of an `EXTERNAL` | X.690 lets the sender select one of them |
| 11 | `ApTitle` and `AeQualifier` are `#[non_exhaustive]` | X.227 bis adds a third form |
| 12 | `push` takes `&mut &[u8]` and moves it past the octets that it used. After an error, the caller calls again with the rest | The dissector then stores only one partial frame for each side |
| 12 | After a wrong version or a length below 7 in a TPKT header, the side loses its framing. The new function `framing_lost` reports that state | A guess about the next frame can turn the content of a PDU into a false PDU |
| 12 | The new function `gap` takes the exact count of missing octets | With the count, the dissector can find the next frame after a gap inside a frame |
| 12 | `resync` states that the next octets start a frame. A program that starts after the first octet of a side calls it first | A passive reader cannot know its position in the stream |
| 12 | The EOT mark of a rejected TPDU counts only with the header `02 F0` | Peers differ on such TPDUs, so the dissector takes the safe result |
| 12 | Only the first TSDU of the caller gives the presentation contexts. A loss on that side, a later CONNECT of the caller, and the end of the session connection end their use | Octets of one peer must not change the meaning of the octets of the other, and a second session connection can have other contexts |
| 12 | A REFUSE gives a CPR only with the reason 2. With each other reason, it gives no event above the SPDU | X.225 permits user data of the peer only after the reason 2 |
| 13 | `Segment` has the count `missing` in place of the flag `gap` | The dissector needs the exact count |
| 13 | `Connection` has the field `starts_at_syn` | The `decode` command does not decode a connection whose start is not in the capture |
| 13 | With no SYN in the capture, the sender of a SYN ACK is the called side | Only the called side sends a SYN ACK |
| 13 | A connection ends at a RST or at a FIN of both sides | Two connections between the same endpoints otherwise come out as one |
| 13 | An acknowledgment of the other side shows that octets are lost, and the segments that wait for them come out | One lost packet otherwise moves each later segment of its side to the end of the capture |
| 13 | The reader has limits, for example 1 GiB of capture data and 65,536 connections | The file is not trusted, so the memory of the reader needs a bound |
| 13 | The errors for these two limits tell the user to filter the capture by address. The text of a format error starts with `cannot decode the capture file` | A capture over a limit can be a valid file |
| 13 | A RST ends a connection only if its sequence number is the next octet of its side, or up to 1 MiB after it. A RST at the last acknowledgment number of the other side also ends it. After a SYN of the caller, the numbers of the called side count only from its first SYN ACK or payload. A RST of a side with no known octet always ends it | One injected RST otherwise hides the rest of a connection |
| 13 | `Connection` has the fields `caller_missing_end` and `called_missing_end`, for octets that are missing after the last segment of a side. The `decode` command writes a `GAP` line for each one | A capture that cuts its last packets otherwise looks complete |
| 13 and 14 | For a cut file, a damaged record, or packets with another link type, `run` first writes the lines that it can. It then returns the new error `CaptureError::Incomplete`, and the exit code is 2 | The output of a part must not look like the output of the full capture |
| 14 | The table of MMS names in the task has four wrong octets. The correct ones are `85` (cancel request), `86` (cancel response), `8B` (conclude request), and `8C` (conclude response) | These four PDUs are primitive, as note 02, section 2.1, shows |
| 14 | `DecodeOptions` has the field `resync`, and the program has the flag `--resync` | A lost TCP segment often holds full frames, and a person needs a way to continue with a marked guess |
| 14 | The `GAP` line has the count of missing octets. The lines `LOST` and `RESYNC` are new, and the result of `run` also counts the `LOST` lines | A person must see where the decoding stops and where a guess starts |
| 14 | `CaptureError` has a third variant, `Output` | An error of the output is not an error of the capture file |
| 14 | A `GAP` line before a segment also says that the next PDU of the side can be lost | The dissector cannot know the end of a dropped TSDU |
| 14 | The line `PARTIAL` reports a frame or a TSDU that is not complete at the end of a side | A capture that ends in the middle of a PDU otherwise looks complete |
| 14 | The `LOST` line of a side with no framing has another text with `--resync` | A later `RESYNC` line can follow it |
| 14 | An error of the arguments shows each control character of an argument in its escaped form | The name of a file can have an escape sequence |
| 14 | If the reader of the output closes it, the program stops with no message and the exit code 0 | A pipe to `head` is then quiet |
| 15 | The `presentation` target reads a second octet, which selects the decoder | The module has five decoders |
| 15 | An eighth target, `capture`, gives a capture file to the function behind the `decode` command. The fuzz project uses the feature `cli` for it | The capture reader has a state machine for each TCP side, and the file is not trusted |
| 15 | The `dissect` target calls `resync` for a side that lost its framing | It otherwise drops the octets after the loss |
| 15 | The Fuzz workflow denies the compiler warnings of the targets | `cargo lint` does not examine the fuzz project |
| 15 | The `rust-toolchain` entry of `dependabot.yml` does not have `/fuzz` | Dependabot has no release date for a toolchain, so it proposes the newest nightly, and the cooldown has no effect |
| 15 | The `dissect` target reads a third octet, which selects one gap | The fuzzing then also covers `gap` |
| 15 | `dissect` has a second seed, which starts at the CONNECT | The chunks of the first seed do not agree with its frames, so that seed reaches only the CR and the CC |
| 15 | `make fuzz` also gives `-timeout=10` | A decoder that hangs then counts as a crash |
| 15 | `releasaurus.toml` names `fuzz/Cargo.lock`, `make clean` also removes the output of the fuzz project, and `make deny` also checks its dependencies | A release otherwise leaves an old version in that lock file, and `make deny` then fails |
| 15 | `.cargo/deny.toml` permits the license NCSA | The libFuzzer code in `libfuzzer-sys` has this license, and the FSF lists it as compatible with the GPL |
| 16 | Two of the first rows of the register are now `Confirmed`: a session ACCEPT in two DT TPDUs, and the size exponents 12 and 13 | The definition in the design gives that status to the sources of the research notes |
| 16 | Three of the first rows have a narrower fact: the direct reference, the context identifiers, and 512 octets of user data | The sources do not support the wider text |
| 16 | `CONTRIBUTING.md` also has a new status sentence | The old sentence was false after milestone 1 |
