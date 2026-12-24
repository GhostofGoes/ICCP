# Milestone 2, part A: MMS codec

> For agentic workers: REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

Goal: The `tase2` crate decodes and encodes each MMS PDU that TASE.2 Blocks 1 to 5 use. The `decode` command names the service of each MMS PDU of the reference capture.

Architecture: The new module `mms` is a codec level with no I/O, in the style of the five lower layers. A decoder examines a PDU one time and returns borrowed views. A view of a list gives its items through an iterator that cannot fail, so a report with many points needs no heap memory. The dissector gives a decoded MMS PDU in place of its octets.

Tech stack: Rust 1.100, `no_std` with `alloc`, `thiserror`, `proptest`, `cargo-fuzz`. One new development dependency, `dhat`, counts heap allocations in one test.

Scope: the codec level of MMS. An MMS abort has no MMS PDU (note 02, section 2.1), so it is not in this plan. Part B of milestone 2 holds the machine level of each layer, the association type, the driver, and the peer tests. When part A is complete, the plan of part B follows.

Spec: [`docs/design.md`](../design.md), with the decisions in [`docs/decisions.md`](../decisions.md) and the notes in [`docs/research/`](../research/). Read the design sections "Core contract", "Codec and decoder modes", "MMS", and "Testing" before the first task.

Wire facts: the project has no copy of ISO 9506. Each tag value and each field order comes from [note 02](../research/02-osi-mms-stack-and-security.md), section 2, or from [note 20](../research/20-mms-service-encodings.md). A task names the sections that it uses. If the text of a task and a note differ, the note applies. The difference then goes into the section "Changes during execution" at the end of this plan.

## Global constraints

- License: each source file starts with `// SPDX-License-Identifier: GPL-3.0-or-later` (I1).
- No text from the IEC or ISO standards or their drafts enters the repository. The same applies to an `.asn` file and to code from another project (D1, D11, G2, A21).
- A test value from a capture is structure only: a PDU type, a count, a length, or a protocol parameter. The reference capture holds site names. No name and no point value from a capture appears in code, tests, seeds, or documents (Z1, X11).
- The minimum Rust version is 1.100 (K22). `unsafe` is forbidden in `crates/tase2`, and that includes its tests.
- A protocol module reads no clock, opens no socket, and starts no task (design, "Core contract").
- Decoding borrows from the input buffer (D11). The MMS decoders and the iterators of their views allocate nothing.
- No input makes a decoder panic or use memory without a limit (design, "Anti-goals"). Library code uses no `unwrap`, `expect`, slice index, or `panic!`.
- Limits: the defaults of milestone 1 stay. The new limits are `max_mms_data_depth`, with the default 16, and `max_mms_value_len`, with the default 1,048,576 octets (note 19, "Limits").
- Each decoder has a strict mode and a tolerant mode (J1). The tolerant mode reports each deviation as an event. Input that is wrong and is not a known deviation gives an error in both modes.
- Each decoder module of Tasks 2 to 7 has two property tests, in both modes (design, "Testing"). `no_input_makes_the_decoder_panic` gives 512 random octets to the decoder. `no_change_to_a_test_vector_makes_the_decoder_panic` gives it each truncation and each change of one octet of the test vectors of the module. Commit each `proptest-regressions` file.
- Each of these modules also has the four tests below. If a module has no sequence, no public encoder, or no view, it does not have the test for that part.
  - `an_unknown_field_follows_the_two_modes`: one row for each sequence that the module decodes.
  - `a_missing_field_is_an_error`: one row for each sequence that has a required field.
  - `an_encoder_writes_all_of_its_octets_or_none`: each public encoder of the module gets a buffer that is one octet too small. It gives `BufferFull` and leaves the writer as it was.
  - `a_view_from_encoded_items_examines_them`: one row for each view of the module. Valid items give the same items, and an item that ends too early gives an error.
- The crate is `no_std` with `alloc`. No `std` type is in the public API of the `mms` module.
- Each public enum that can grow has `#[non_exhaustive]`. Each closed enum has `#[expect(clippy::exhaustive_enums, reason = "...")]`. Each PDU struct with public fields has `#[non_exhaustive]` and a `new` function or `Default`.
- Each public value type derives `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq`, and `Hash`.
- Each public encoder writes all of its octets or none.
- A new `Deviation` variant needs five changes together: the variant, its `Display` text, the test `each_deviation_has_its_text`, a row in `docs/evidence.md`, and the section `# Evidence` of the module documentation. If the variant makes a sentence in the section "Deviations" of the register false, the same task corrects that sentence.
- A new dependency must pass `cargo deny check`, and each new version in `Cargo.lock` must be at least 14 days old.
- Each lint exception has a reason: `#[expect(clippy::name, reason = "...")]`.
- If only a later task uses a `pub(crate)` item, the item has `#[cfg_attr(not(test), expect(dead_code, reason = "Task N uses it"))]`. The task that adds the first use removes the attribute. A use in a test does not count, so `make all` fails without the attribute. A use in an item that has the attribute counts.
- Commits follow Conventional Commits and go directly to `main`. Do not push.
- A commit message body has one paragraph, or two for a change with two parts. A paragraph has six sentences or fewer, and a sentence has 25 words or fewer. The body states what the commit does, in active voice, and says nothing about how the work was done.
- Run `make all` before each commit. It must pass. The Git hooks are not installed in each clone, so `make all` is the gate.

## Patterns

These decisions apply to each task of this plan.

- Modules. Each file of `mms` is a public module, and `mms/mod.rs` re-exports no item. The path of an item has its module, for example `mms::data::Data`.
- Entry point. `mms::decode(input, ctx)` takes exactly one PDU, and octets after it give `InvalidLength`. It makes one `Budget` and one top `Reader` for the PDU. Each error has `Layer::Mms`, or `Layer::Ber` from the reader, and an offset from the start of the PDU.
- Views. A list in a PDU is a view type: `DataList`, `VariableList`, `AccessResults`, `WriteResults`, `Identifiers`, `ObjectNames`, `Oids`, and `Components`. The decoder examines each item one time. The view then holds the content octets and the count of items. `iter()` reads the items again and cannot fail. `len()`, `is_empty()`, and `as_bytes()` complete the interface. `from_encoded(content, ctx)` makes a view from encoded items, and it examines them as the decoder does.
- Items. The item type of each view has `encode(&self, w)`. `Oid` is the exception: a caller writes it with `Writer::octets` and the universal tag `06`. To build a list, a caller writes its items into a `Writer` in reverse order.
- Parts that are not decoded. Some parts stay as content octets: alternate access, a variable description, scattered access, the modifiers of a request, the service-specific information of an error, and the action result of an event. The decoder makes sure that such a part is a series of complete BER elements inside the budget. `RawElement` holds an element with its tag.
- Codes. A code with a table of names is a struct with one public integer, constants for the known values, and `name()`. Each value decodes, so a user sees a code that the table does not have.
- Integers. A signed integer of the wire is `i64`, and an unsigned one is `u64`. An invoke ID is `u32`.
- Fields. A decoder uses `ber::fields` of Task 1 only for a sequence whose fields all have different, fixed tags. A field that the definition does not have is the deviation `UnknownField { layer: Layer::Mms, tag }`. Fields in a wrong order are `FieldOrder { layer: Layer::Mms }`. A missing required field and a repeated field are `InvalidValue`. The sections of note 20 list later fields of some sequences, and the decoder skips those with no report.
- Positional sequences. Each other sequence is positional: the decoder reads its fields in the order of the definition. An element with a wrong tag at the place of a required field is `InvalidTag`. A required field that is absent is `InvalidValue`. An element after the last field is `UnknownField`: the tolerant mode reports it and skips it, and the strict mode rejects it. This plan has these positional sequences:
  - The domain-specific name (Task 2).
  - The floating-point type, and an entry of a list of variables (Task 3).
  - The reject (Task 4).
  - The three envelopes with a service: the PDUs `confirmed-request`, `confirmed-response`, and `unconfirmed` (Task 5).
  - The write request and the information report (Task 6).
  - The request that defines a named variable list (Task 7).
- Strings. A string value has the primitive form only. The decoder does not examine the characters of a string that is not an identifier.
- Statuses. The status of a fact follows the definitions of the design, section "Evidence". Note 20 gives a status for each row, and the evidence register takes it from there. Note 02 gives no status, so a fact of note 02 alone gets its status by the definitions.

## Review focus

These inputs follow from the design, and a simple test set does not cover them. Each one has a test in the task that owns the code.

1. A report with 800 points decodes, and a program visits each value, with no heap allocation (design, "Core contract"). The test is in Task 6.
2. Data that is nested deeper than the limit gives `DepthExceeded`, and 10,000 nested structures with indefinite lengths cause no stack overflow (Task 2).
3. A name list response with no `moreFollows` field means that more names follow. A decoder that reads the absent field as false ends a listing too early (Task 7).
4. Real peers send integers that are not in the shortest form, a boolean with any octet that is not zero, and indefinite lengths. They send a report in three forms (note 01, sections 3.7 and 6, and note 16). Both modes accept each one (Tasks 2 and 6).
5. The octets `8B 00` are a conclude request at the top level and a DefineNamedVariableList response inside a `confirmed-response` PDU (Tasks 5 and 7).

## File structure

| Path | Responsibility |
|---|---|
| `crates/tase2/src/ber/fields.rs` | The field reader that the decoders of sequences share |
| `crates/tase2/src/mms/mod.rs` | Module documentation, `Pdu`, `decode`, and the envelope types |
| `crates/tase2/src/mms/name.rs` | `Identifier` and `ObjectName` |
| `crates/tase2/src/mms/data.rs` | `Data`, `DataList`, and the time and floating-point values |
| `crates/tase2/src/mms/types.rs` | `TypeSpecification` |
| `crates/tase2/src/mms/variable.rs` | Variable access, access results, and `DataAccessError` |
| `crates/tase2/src/mms/error.rs` | `ServiceError` and `Reject` |
| `crates/tase2/src/mms/initiate.rs` | `Initiate`, the bit numbers, and the service names |
| `crates/tase2/src/mms/service.rs` | `Request`, `Response`, and `UnconfirmedService` |
| `crates/tase2/src/mms/read_write.rs` | Read, Write, and InformationReport |
| `crates/tase2/src/mms/object_services.rs` | The name list, Identify, attribute, list, and event services |
| `crates/tase2/tests/report_allocations.rs` | The allocation test of the report path |
| `fuzz/fuzz_targets/mms.rs` | The fuzz target of the MMS codec |

---

### Task 1: Shared field reader

Source: design, "Codec and decoder modes". The private types `Layout` of `presentation.rs` and `acse.rs`, which milestone 1 left as two copies.

Files:

- Create: `crates/tase2/src/ber/fields.rs`
- Modify: `crates/tase2/src/ber/mod.rs`, `crates/tase2/src/presentation.rs`, `crates/tase2/src/acse.rs`

Interfaces:

- Consumes: `Reader`, `Tlv`, `Tag`, `DecodeCtx`, `Deviation::{UnknownField, FieldOrder}`, `Layer`.
- Produces, for the crate only:

```rust
// ber/fields.rs
/// What a decoder does with a field that the layout does not name.
pub(crate) enum Unknown { Ignore, Tolerate }
pub(crate) struct Layout<const N: usize> {
    pub(crate) layer: Layer,
    /// The fields that the decoder reads, in the order of the definition.
    pub(crate) read: [Tag; N],
    /// Context tag numbers that the definition has and the decoder skips.
    pub(crate) skip: &'static [u32],
    /// Is `false` for a SET, whose fields have no order.
    pub(crate) ordered: bool,
    pub(crate) unknown: Unknown,
}
pub(crate) fn read_fields<'a, const N: usize>(
    reader: &mut Reader<'a, '_>,
    layout: &Layout<N>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<[Option<Tlv<'a>>; N], DecodeError>;
```

Rules:

- `Ignore` skips an unknown field with no report. `Tolerate` gives `UnknownField { layer, tag }`.
- If `ordered` is true, a field that comes before an earlier field of the layout gives `FieldOrder { layer }`.
- A field that occurs two times gives `InvalidValue` at the second one.
- The two modules keep their behavior and their public API. No assertion of an existing test changes.
- If one of the two modules needs it, the implementer can add a field or a helper to this interface. The report then names it.
- [ ] Step 1: Write the failing tests in `ber/fields.rs`: `reads_each_field_and_leaves_an_absent_one_empty`, `an_unknown_field_follows_the_rule_of_the_layout` (each of the two rules, in both modes), `a_wrong_order_is_a_deviation_only_in_a_sequence`, and `a_repeated_field_is_an_error`.
- [ ] Step 2: Run `cargo test -p tase2 fields`. Expected: the build fails, because the module does not exist.
- [ ] Step 3: Write `ber/fields.rs`, and change `presentation.rs` and `acse.rs` to use it. Remove the two private `Layout` types and the helpers that the new module replaces.
- [ ] Step 4: Run `cargo test-all`. Expected: each test passes, and no assertion of an existing test changed.
- [ ] Step 5: Compare the old and the new decoders. The inputs are 1,000,000 random inputs and each change of one octet of each `testdata` vector. Give them to the six public decoders of the two modules, in both modes, at the base commit and at the head. The decoders are `decode` of `acse.rs`, and `decode_cp`, `decode_cpa`, `decode_cpr`, `decode_abort`, and `decode_user_data` of `presentation.rs`. Each result and each list of deviations must be equal. One method is a scratch worktree of the base commit with another crate version, as a path dependency with a new name. Do not commit the comparison. Put its counts in the report.
- [ ] Step 6: Run `make all`, then commit: `refactor(ber): share the field reader of the presentation and ACSE decoders`.

### Task 2: Names and data values

Source: design, "MMS" and "Core contract". Note 20, section 8. Note 02, sections 2.3 and 2.4. Note 01, sections 5.1 and 6. Note 19, "Limits".

Files:

- Create: `crates/tase2/src/mms/{mod,name,data}.rs`
- Modify: `crates/tase2/src/lib.rs`, `error.rs`, `limits.rs`, `dialect.rs`, `ber/value.rs`, `ber/writer.rs`, `ber/mod.rs`, `docs/evidence.md`

Interfaces:

- Consumes: `Reader`, `Budget`, `Tlv`, `Writer`, `Mark`, `BitString`, `Oid`, `decode_integer`, `decode_bool`.
- Produces:

```rust
// error.rs: `Layer` gets the variant `Mms`, with the name "MMS". The documentation of `DepthExceeded`
// also names `max_mms_data_depth`.
// limits.rs: `Limits` gets two fields and two setters.
pub max_mms_data_depth: u8, // default 16
pub max_mms_value_len: u32, // default 1,048,576
pub const fn with_max_mms_data_depth(mut self, value: u8) -> Self;
pub const fn with_max_mms_value_len(mut self, value: u32) -> Self;
// dialect.rs: `Deviation` gets two variants.
MmsIdentifierTooLong { len: u32 },    // more than 32 octets
MmsIdentifierCharacter { octet: u8 }, // not one of A-Z a-z 0-9 $ _, or a digit at the start

// ber/value.rs
pub fn decode_unsigned(content: &[u8]) -> Result<u64, DecodeErrorKind>;
// ber/writer.rs, in `impl Writer`
pub fn boolean(&mut self, tag: Tag, value: bool) -> Result<(), EncodeError>; // `FF` for true
pub fn null(&mut self, tag: Tag) -> Result<(), EncodeError>;
pub fn unsigned(&mut self, tag: Tag, value: u64) -> Result<(), EncodeError>;
pub fn bit_string(&mut self, tag: Tag, value: &BitString<'_>) -> Result<(), EncodeError>;

// mms/name.rs
pub struct Identifier<'a>(/* private */);
impl<'a> Identifier<'a> {
    pub const fn from_bytes(bytes: &'a [u8]) -> Self; // applies no rule, so a user can build each value (J1)
    pub const fn as_bytes(&self) -> &'a [u8];
    pub fn as_str(&self) -> Option<&'a str>;
    pub fn is_standard(&self) -> bool; // 1 to 32 of A-Z a-z 0-9 $ _, and no digit at the start
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; // with the universal tag `1A`
}
pub enum ObjectName<'a> {
    VmdSpecific(Identifier<'a>),
    DomainSpecific { domain: Identifier<'a>, item: Identifier<'a> },
    AaSpecific(Identifier<'a>),
}
impl ObjectName<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
pub(crate) fn decode_object_name<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<ObjectName<'a>, DecodeError>;

// mms/data.rs
pub enum Data<'a> {
    Array(DataList<'a>), Structure(DataList<'a>), Boolean(bool), BitString(BitString<'a>),
    Integer(i64), Unsigned(u64), FloatingPoint(FloatingPoint), Real(&'a [u8]),
    OctetString(&'a [u8]), VisibleString(&'a [u8]), GeneralizedTime(&'a [u8]),
    BinaryTime(BinaryTime), Bcd(i64), BooleanArray(BitString<'a>), ObjectIdentifier(Oid<'a>),
    MmsString(&'a [u8]), UtcTime(UtcTime),
}
pub enum FloatingPoint { Single(u32), Double(u64) } // the IEEE 754 bits, with `to_f32` and `to_f64`
pub struct BinaryTime { pub milliseconds: u32, pub days: Option<u16> }
pub struct UtcTime { pub seconds: u32, pub fraction: u32, pub quality: u8 } // `fraction` has 24 bits
pub struct DataList<'a> { /* private */ } // a view, see "Patterns"
impl<'a> DataList<'a> { pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; }
impl<'a> Data<'a> {
    pub fn decode(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; // exactly one value
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>;
}
/// Wraps the values that were written after `mark` in a structure.
pub fn wrap_structure(w: &mut Writer<'_>, mark: Mark) -> Result<(), EncodeError>;
/// Wraps the values that were written after `mark` in an array.
pub fn wrap_array(w: &mut Writer<'_>, mark: Mark) -> Result<(), EncodeError>;
pub(crate) fn decode_data<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<Data<'a>, DecodeError>;
```

Rules:

- The tags and the content of each kind of data are the table of note 20, section 8, with its rows "Settled doubts".
- Both modes accept a boolean with any octet that is not zero, an integer that is not in its shortest form, and an indefinite length.
- `Unsigned` with a negative value is `InvalidValue`. `decode_unsigned` accepts 9 octets only with a first octet of zero.
- A floating-point value has the width octet `08` and 4 octets, or `0B` and 8 octets. Another length is `InvalidLength`, and a width that does not agree with the length is `InvalidValue`.
- A binary time has 4 or 6 octets, and a UTC time has 8. Another length is `InvalidLength`.
- A tag that the table does not have, and the constructed form of a string, are `InvalidTag` in both modes.
- The content of one value that is not a structure or an array has at most `max_mms_value_len` octets. A longer value gives `SizeLimit`.
- The depth of a value counts the values around it. A value that is not inside another one has the depth 1. A depth above `max_mms_data_depth` gives `DepthExceeded` with `Layer::Mms`.
- An identifier with no octet is `InvalidValue` in both modes. An identifier with more than 32 octets is `MmsIdentifierTooLong`. An octet outside the set, or a digit at the start, is `MmsIdentifierCharacter` with the first such octet.
- `Identifier::from_bytes` and the encoders apply no rule to an identifier.
- `decode_object_name` has its first use in Task 3, so it has the `dead_code` attribute of "Global constraints" in this task.

Tests, in the modules that own the code:

```rust
#[test]
fn a_structure_gives_its_members_in_order() {
    // Note 16: the first result of the report example.
    let data = tolerant(&hex!("a2078601008a008a00")).unwrap();
    let Data::Structure(members) = data else { panic!("not a structure") };
    let seen: Vec<_> = members.iter().collect();
    assert_eq!(seen, [Data::Unsigned(0), Data::VisibleString(b""), Data::VisibleString(b"")]);
    assert_eq!(members.len(), 3);
}

#[test]
fn decodes_floating_point_values_in_both_widths() {
    assert_eq!(tolerant(&hex!("87050841200000")), Ok(Data::FloatingPoint(FloatingPoint::Single(0x4120_0000))));
    assert_eq!(
        tolerant(&hex!("87090b4024000000000000")),
        Ok(Data::FloatingPoint(FloatingPoint::Double(0x4024_0000_0000_0000)))
    );
    assert_eq!(FloatingPoint::Single(0x4120_0000).to_f32(), Some(10.0));
    assert_eq!(FloatingPoint::Double(0x4024_0000_0000_0000).to_f64(), Some(10.0));
}

#[test]
fn accepts_the_encodings_of_real_peers() {
    assert_eq!(strict(&hex!("830105")), Ok(Data::Boolean(true)));
    assert_eq!(strict(&hex!("8503000080")), Ok(Data::Integer(128)));
    // A structure with an indefinite length.
    let Data::Structure(members) = strict(&hex!("a2808601000000")).unwrap() else { panic!("not a structure") };
    assert_eq!(members.iter().collect::<Vec<_>>(), [Data::Unsigned(0)]);
    // The same structure as a member of a structure with a definite length.
    let Data::Structure(outer) = strict(&hex!("a207a2808601000000")).unwrap() else { panic!("not a structure") };
    let Some(Data::Structure(inner)) = outer.iter().next() else { panic!("no inner structure") };
    assert_eq!(inner.iter().collect::<Vec<_>>(), [Data::Unsigned(0)]);
}
```

- `decodes_each_kind_of_data`: one row for each tag of the table of note 20, section 8.
- `rejects_wrong_lengths_and_values`. Each error has `Layer::Mms` or `Layer::Ber`, the offset 0, and the kind of this list:
  - `InvalidLength` for a floating-point value of 3 octets, a binary time of 5 octets, and a UTC time of 7 octets.
  - `InvalidValue` for `86 01 FF`, for a bit string with 8 unused bits, and for `87 05 0B 41 20 00 00`. The width octet of the last one does not agree with the length.
  - `InvalidTag` for the tag `92` and for the constructed string `A9 00`.
- `a_value_over_the_size_limit_is_an_error`, with a limit of 8 octets and an octet string of 9.
- `nesting_over_the_limit_is_an_error`: 16 nested structures decode, 17 give `DepthExceeded`, and 10,000 nested structures with indefinite lengths give an error with no stack overflow. With `with_max_mms_data_depth(2)`, two nested structures decode, and three give `DepthExceeded`.
- `an_identifier_follows_the_two_modes`: 33 octets give `MmsIdentifierTooLong { len: 33 }`. The name `TASE.2_Version` gives `MmsIdentifierCharacter { octet: 0x2E }`. A name that starts with `9` gives the octet `0x39`. The tolerant mode reports, and the strict mode rejects. An empty identifier is `InvalidValue` in both modes.
- `an_identifier_gives_its_text_and_its_rule`: `TASE2_Version` is standard, and `as_str` gives its text. The name `9x` is not standard. For the octet `FF`, `as_str` gives `None`. For the identifier `A`, `encode` writes `1A 01 41`.
- `decodes_the_three_forms_of_an_object_name`, with `80`, `A1` holding two `1A` strings, and `82` (note 02, section 2.4).
- `writes_a_structure_from_its_members`: the members go into the writer in reverse order, and `wrap_structure` gives the octets of the first test. `wrap_array` gives the same octets with the tag `A1` in place of `A2`.
- `an_encoded_value_decodes_to_the_same_value`: a property test with a strategy `arb_data(depth)`.
- `ber/value.rs`: `decodes_an_unsigned_integer`. The content `00 FF` gives 255, and `FF` gives `InvalidValue`. Nine octets that start with `00` give `u64::MAX`. Nine octets with another start, and no octet, give an error.
- `ber/writer.rs`: `writes_a_boolean_a_null_an_unsigned_and_a_bit_string`, with `80 01 FF`, `82 00`, `86 02 00 FF`, 9 content octets for `u64::MAX`, and `81 03 05 FB 00`.
- The tests `defaults_match_the_design`, `each_layer_has_its_name`, and `each_deviation_has_its_text` get the new values. The test `each_setter_changes_its_own_field` gets one assertion for each of the two new setters.
- The required tests of "Global constraints".
- [ ] Step 1: Write the failing tests.
- [ ] Step 2: Run `cargo test -p tase2 mms`. Expected: the build fails, because the module does not exist.
- [ ] Step 3: Add the shared parts (`Layer::Mms`, the two limits, the two deviations, `decode_unsigned`, and the four writer methods).
- [ ] Step 4: Write `mms/name.rs` and `mms/data.rs`. `mms/mod.rs` has the module documentation with the sections of the other layers.
- [ ] Step 5: Run `cargo test-all`. Expected: each test passes.
- [ ] Step 6: Add one row to `docs/evidence.md` for each of the two deviations, with the sources of notes 01, 12, 15, and 19.
- [ ] Step 7: Run `make all`, then commit: `feat(mms): decode and encode names and data values`.

### Task 3: Type specifications and variable access

Source: note 20, sections 6 and 7. Note 02, section 2.3. Note 01, section 4.2, for the codes of `DataAccessError`.

Files:

- Create: `crates/tase2/src/mms/{types,variable}.rs`
- Modify: `crates/tase2/src/mms/mod.rs`

Interfaces:

- Consumes: `ber::fields` of Task 1. `Data`, `DataList`, `decode_data`, `ObjectName`, `Identifier`, and `decode_object_name` of Task 2.
- Produces:

```rust
// mms/types.rs
pub enum TypeSpecification<'a> {
    TypeName(ObjectName<'a>),
    Array { packed: bool, elements: u64, element: TypeRef<'a> },
    Structure { packed: bool, components: Components<'a> },
    Boolean, BitString(i64), Integer(u64), Unsigned(u64),
    FloatingPoint { format_width: i64, exponent_width: i64 },
    OctetString(i64), VisibleString(i64), GeneralizedTime, BinaryTime(bool), Bcd(u64),
    ObjectIdentifier, MmsString(i64), UtcTime,
}
pub struct TypeRef<'a> { /* private */ } // a nested type that was examined
impl<'a> TypeRef<'a> {
    pub fn get(&self) -> TypeSpecification<'a>;
    /// Makes a nested type from exactly one encoded type, and examines it as the decoder does.
    pub fn from_encoded(element: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>;
}
pub struct Components<'a> { /* private */ } // a view of `Component`
impl<'a> Components<'a> { pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; }
pub struct Component<'a> { pub name: Option<Identifier<'a>>, pub ty: TypeRef<'a> }
impl TypeSpecification<'_> { pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>; }
pub(crate) fn decode_type<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<TypeSpecification<'a>, DecodeError>;

// mms/variable.rs
pub struct DataAccessError(pub i64); // constants for the codes 0 to 11, and `name()`
pub enum Address<'a> { Numeric(u64), Symbolic(&'a [u8]), Unconstrained(&'a [u8]) }
pub enum VariableSpecification<'a> {
    Name(ObjectName<'a>),
    Address(Address<'a>),
    Description(&'a [u8]),     // the content of `A2`, not decoded
    ScatteredAccess(&'a [u8]), // the content of `A3`, not decoded
    Invalidated,
}
pub struct VariableEntry<'a> {
    pub variable: VariableSpecification<'a>,
    pub alternate_access: Option<&'a [u8]>, // the content of `A5`, not decoded
}
pub struct VariableList<'a> { /* private */ } // a view of `VariableEntry`
impl<'a> VariableList<'a> { pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; }
pub enum VariableAccess<'a> { Variables(VariableList<'a>), ListName(ObjectName<'a>) }
pub enum AccessResult<'a> { Failure(DataAccessError), Success(Data<'a>) }
pub struct AccessResults<'a> { /* private */ } // a view of `AccessResult`
impl<'a> AccessResults<'a> { pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; }
// `encode` for `Address`, `VariableEntry`, `VariableAccess`, and `AccessResult`.
pub(crate) fn decode_variable_access<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<VariableAccess<'a>, DecodeError>;
pub(crate) fn decode_variable_list<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<VariableList<'a>, DecodeError>;
pub(crate) fn decode_access_results<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<AccessResults<'a>, DecodeError>;
```

Rules:

- The tags and the fields are the tables of note 20, sections 6 and 7.
- The nesting of types has no limit of its own. `max_ber_depth` bounds it, because each level of a structure type uses four BER levels. With the default limits, a type can have seven nested structures around a primitive type. `max_mms_data_depth` applies to data only.
- The floating-point type is `A7` with two universal integers. The tag `88` is `InvalidTag`.
- In an access result, `80` is a failure with its code, and each other tag is a data value.
- The decoder does not decode alternate access, a variable description, or scattered access. See "Patterns".
- The crate functions of this task have their first use in Tasks 6 and 7. If no function of this task uses one of them, it has the `dead_code` attribute of "Global constraints".

Tests:

```rust
#[test]
fn decodes_a_list_of_two_named_variables() {
    // Note 16: the list of variables of the report example.
    let list = hex!(
        "a046301fa01da11b1a04544553541a135472616e736665725f5265706f72745f41434b\
         3023a021a11f1a04544553541a175472616e736665725f5365745f54696d655f5374616d70"
    );
    let VariableAccess::Variables(variables) = access(&list).unwrap() else { panic!("not a list") };
    let names: Vec<_> = variables.iter().map(|entry| entry.variable).collect();
    assert_eq!(names, [
        VariableSpecification::Name(domain_specific(b"TEST", b"Transfer_Report_ACK")),
        VariableSpecification::Name(domain_specific(b"TEST", b"Transfer_Set_Time_Stamp")),
    ]);
}

#[test]
fn an_access_result_is_a_failure_or_a_value() {
    assert_eq!(result(&hex!("80010a")), Ok(AccessResult::Failure(DataAccessError(10))));
    assert_eq!(DataAccessError(10).name(), Some("object-non-existent"));
    assert_eq!(result(&hex!("850105")), Ok(AccessResult::Success(Data::Integer(5))));
}
```

- `decodes_each_kind_of_type`: one row for each row of note 20, section 7. `A7 06 02 01 20 02 01 08` gives `FloatingPoint { format_width: 32, exponent_width: 8 }`.
- `a_structure_type_gives_its_components`, with a structure inside a structure.
- `a_type_over_the_ber_depth_is_an_error`: with the default limits, seven nested structures around a boolean decode. Eight give `DepthExceeded` with `Layer::Ber`.
- `a_nested_type_has_exactly_one_encoded_type`: `TypeRef::from_encoded` gives the type of a valid element. A type that ends too early, and octets after the type, give an error.
- `decodes_a_variable_list_name`, `decodes_each_form_of_an_address`, and `names_each_data_access_error`.
- `a_part_that_is_not_decoded_must_be_complete`: alternate access, a variable description, and scattered access that end inside an element give an error.
- `an_encoded_type_decodes_to_the_same_type` and `an_encoded_access_decodes_to_the_same_access`, as property tests.
- The required tests of "Global constraints", for each of the two modules.
- [ ] Step 1: Write the failing tests.
- [ ] Step 2: Run `cargo test -p tase2 mms`. Expected: the build fails, because the types do not exist.
- [ ] Step 3: Write `mms/types.rs` and `mms/variable.rs`.
- [ ] Step 4: Run `cargo test-all`. Expected: each test passes.
- [ ] Step 5: Run `make all`, then commit: `feat(mms): decode and encode type specifications and variable access`.

### Task 4: Service errors, rejects, and the initiate PDUs

Source: note 20, sections 1 to 5, and 10. Note 02, section 2.2. Design, "MMS".

Files:

- Create: `crates/tase2/src/mms/{error,initiate}.rs`
- Modify: `crates/tase2/src/mms/mod.rs`, `dialect.rs`, `testdata.rs`, `docs/evidence.md`

Interfaces:

- Consumes: `ber::fields`, `BitString`, `Writer::bit_string` of Task 2.
- Produces:

```rust
// dialect.rs: `Deviation` gets one variant.
MmsErrorClassNotContext, // the class of a service error has a universal tag

// mms/error.rs
pub struct ServiceError<'a> {
    pub class: u32, // the tag number of the error class, 0 to 12
    pub code: i64,
    pub additional_code: Option<i64>,
    pub additional_description: Option<&'a [u8]>,
    pub service_specific: Option<&'a [u8]>, // the content of `A3`, not decoded
}
impl<'a> ServiceError<'a> {
    pub const fn new(class: u32, code: i64) -> Self;
    pub fn class_name(&self) -> Option<&'static str>;
    pub fn code_name(&self) -> Option<&'static str>;
}
pub struct Reject { pub original_invoke_id: Option<u32>, pub category: u32, pub code: i64 } // category: tag number 1 to 11
impl Reject {
    pub fn category_name(&self) -> Option<&'static str>;
    pub fn code_name(&self) -> Option<&'static str>;
}
pub(crate) fn decode_service_error<'a>(fields: &mut Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<ServiceError<'a>, DecodeError>;
pub(crate) fn encode_service_error(error: &ServiceError<'_>, w: &mut Writer<'_>) -> Result<(), EncodeError>;
pub(crate) fn decode_reject<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<Reject, DecodeError>;
pub(crate) fn encode_reject(reject: &Reject, w: &mut Writer<'_>) -> Result<(), EncodeError>;

// mms/initiate.rs
pub struct Initiate<'a> {
    pub local_detail: Option<i64>, // the calling value in a request, the called value in a response
    pub max_outstanding_calling: i64,
    pub max_outstanding_called: i64,
    pub nesting_level: Option<i64>,
    pub version: i64,
    pub parameter_cbb: BitString<'a>,
    pub services_supported: BitString<'a>,
}
/// The bit numbers of the parameter CBB.
pub mod cbb { pub const STR1: usize = 0; /* STR2, VNAM, VALT, VADR, VSCA, TPY, VLIS = 1 to 7 */ pub const CEI: usize = 10; }
/// The bit numbers of the supported services, which are also the service numbers up to 77.
pub mod service_bit {
    pub const STATUS: usize = 0;
    pub const GET_NAME_LIST: usize = 1;
    pub const IDENTIFY: usize = 2;
    pub const READ: usize = 4;
    pub const WRITE: usize = 5;
    pub const GET_VARIABLE_ACCESS_ATTRIBUTES: usize = 6;
    pub const DEFINE_NAMED_VARIABLE_LIST: usize = 11;
    pub const GET_NAMED_VARIABLE_LIST_ATTRIBUTES: usize = 12;
    pub const DELETE_NAMED_VARIABLE_LIST: usize = 13;
    pub const UNSOLICITED_STATUS: usize = 78;
    pub const INFORMATION_REPORT: usize = 79;
    pub const EVENT_NOTIFICATION: usize = 80;
    pub const CONCLUDE: usize = 83;
    pub const CANCEL: usize = 84;
}
/// The name of a confirmed service number (note 20, section 1).
pub const fn confirmed_service_name(number: u32) -> Option<&'static str>;
/// The name of an unconfirmed service number, which is 0, 1, or 2 (note 20, section 2).
pub const fn unconfirmed_service_name(number: u32) -> Option<&'static str>;
/// The name of a bit of the supported services (note 20, section 10).
pub const fn service_bit_name(bit: usize) -> Option<&'static str>;
pub(crate) fn decode_initiate<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>, ctx: &mut DecodeCtx<'_>)
    -> Result<Initiate<'a>, DecodeError>;
pub(crate) fn encode_initiate(initiate: &Initiate<'_>, tag: Tag, w: &mut Writer<'_>) -> Result<(), EncodeError>;

// testdata.rs: the MMS PDUs at the ends of `CONNECT` and `ACCEPT`, 39 octets each.
pub(crate) const INITIATE_REQUEST: &[u8];
pub(crate) const INITIATE_RESPONSE: &[u8];
```

Rules:

- The tables of names are those of note 20: section 4 for the classes and codes of a service error, section 5 for a reject, and sections 1, 2, and 10 for the services.
- The three name functions have three number spaces. For example, the number 80 and the bit 80 are different services. A number that note 20 calls reserved, such as the service number 79 of its section 1, has no name.
- The sources of note 20 disagree on some names. The table then has the name of the Wireshark module, and the evidence row has the status `Conflicting`.
- In an initiate PDU, the two limits of outstanding services and the detail `A4` with its three fields are required. The local detail and the nesting level are optional.
- The decoder skips the fields 3, 4, and 5 of the detail with no report (note 20, section 10).
- The class of a service error has a context tag. A universal tag with a number from 1 to 12 is the deviation `MmsErrorClassNotContext`: one open implementation sends `08` for the class `initiate` (note 20, section 3). The BER reader rejects the universal tag 0.
- An error class with a tag number outside 0 to 12 is `InvalidTag` in both modes. A reject reason with a tag number outside 1 to 11 is also `InvalidTag` in both modes. For a `class` or a `category` outside its range, the encoders give `EncodeError::InvalidValue`.
- A reject has exactly one reason, with an integer content. A reject with no reason or with a second reason is `InvalidValue` in both modes. For each other element after the reason, the rule for positional sequences applies.
- The six crate functions of this task have their first use in Task 5. They have the `dead_code` attribute of "Global constraints" in this task.

Tests:

```rust
#[test]
fn decodes_the_initiate_request_of_the_reference_capture() {
    let request = initiate(INITIATE_REQUEST).unwrap();
    assert_eq!((request.local_detail, request.nesting_level, request.version), (Some(32_000), Some(4), 1));
    assert_eq!((request.max_outstanding_calling, request.max_outstanding_called), (20, 20));
    assert_eq!((request.parameter_cbb.unused_bits, request.parameter_cbb.bytes), (5, &[0xFB, 0x00][..]));
    assert_eq!((request.services_supported.unused_bits, request.services_supported.bytes.len()), (3, 11));
    for bit in [service_bit::GET_NAME_LIST, service_bit::IDENTIFY, service_bit::READ, service_bit::WRITE,
                service_bit::INFORMATION_REPORT, service_bit::EVENT_NOTIFICATION, service_bit::CONCLUDE,
                service_bit::CANCEL] {
        assert!(request.services_supported.bit(bit), "bit {bit}");
    }
    assert!(!request.services_supported.bit(service_bit::STATUS));
    assert!(request.parameter_cbb.bit(cbb::VLIS) && !request.parameter_cbb.bit(cbb::VSCA));
}

#[test]
fn accepts_a_universal_class_tag_only_in_the_tolerant_mode() {
    // Note 20, section 3: the content of the initiate error of one open implementation.
    let (error, seen) = decode_error_with(Mode::Tolerant, &hex!("a003080100"));
    assert_eq!(error.map(|e| (e.class, e.code)), Ok((8, 0)));
    assert_eq!(seen, [Deviation::MmsErrorClassNotContext]);
    let (error, _) = decode_error_with(Mode::Strict, &hex!("a003080100"));
    assert_eq!(error.unwrap_err().kind, DecodeErrorKind::Rejected(Deviation::MmsErrorClassNotContext));
}

#[test]
fn decodes_a_reject_with_and_without_an_invoke_id() {
    let with = reject(&hex!("a406800105810101")).unwrap();
    assert_eq!((with.original_invoke_id, with.category, with.code), (Some(5), 1, 1));
    assert_eq!((with.category_name(), with.code_name()), (Some("confirmed-requestPDU"), Some("unrecognized-service")));
    let without = reject(&hex!("a403850100")).unwrap();
    assert_eq!((without.original_invoke_id, without.category_name(), without.code_name()),
               (None, Some("pdu-error"), Some("unknown-pdu-type")));
}
```

- `the_initiate_vectors_are_the_ends_of_the_handshake_vectors`, in `testdata.rs`.
- `the_response_of_the_reference_capture_has_the_same_values`, with `INITIATE_RESPONSE`.
- `an_initiate_without_the_optional_fields_decodes`, and `skips_the_later_fields_of_the_detail`.
- In `initiate.rs`, the test `a_missing_field_is_an_error` has one row for each required field of the initiate PDU and of its detail.
- `decodes_a_service_error_with_each_field`: `A0 03 87 01 02` gives the class `access` and the code `object-non-existent`.
- `a_part_that_is_not_decoded_must_be_complete`: service-specific information that ends inside an element gives an error.
- `a_reject_has_exactly_one_reason`: `A4 03 80 01 05` has no reason, and `A4 06 81 01 01 85 01 00` has two. Both give `InvalidValue` in both modes.
- `a_tag_number_outside_its_range_is_an_error`: `A4 03 8C 01 00` (the reason 12) and `A0 03 8D 01 00` (the class 13) give `InvalidTag` in both modes. `A0 03 00 01 00` gives `InvalidTag` with `Layer::Ber`. The encoders give `InvalidValue` for the categories 0 and 12 and for the class 13.
- `names_each_class_code_and_reject_reason`, and `names_each_service_number`: one row for each row of the tables of note 20. The second test has rows for each of the three name functions. It also shows that the number 80 and the bit 80 have different names.
- `an_encoded_error_decodes_to_the_same_error`, `an_encoded_reject_decodes_to_the_same_reject`, and `an_encoded_initiate_decodes_to_the_same_initiate`, as property tests.
- The required tests of "Global constraints", for each of the two modules.
- [ ] Step 1: Write the failing tests and the two vectors.
- [ ] Step 2: Run `cargo test -p tase2 mms`. Expected: the build fails, because the types do not exist.
- [ ] Step 3: Write `mms/error.rs` and `mms/initiate.rs`, and add the deviation.
- [ ] Step 4: Run `cargo test-all`. Expected: each test passes.
- [ ] Step 5: Add the evidence row of the deviation, with the status `Conflicting`.
- [ ] Step 6: Run `make all`, then commit: `feat(mms): decode and encode service errors, rejects, and initiate PDUs`.

### Task 5: The MMS PDUs

Source: note 02, section 2.1. Note 20, sections 1, 2, and 3.

Files:

- Create: `crates/tase2/src/mms/service.rs`
- Modify: `crates/tase2/src/mms/mod.rs`

Interfaces:

- Consumes: `Initiate`, `ServiceError`, `Reject`, and the six crate functions of Task 4 that decode and encode them.
- Produces:

```rust
// mms/mod.rs
#[non_exhaustive]
pub enum Pdu<'a> {
    ConfirmedRequest(ConfirmedRequest<'a>), ConfirmedResponse(ConfirmedResponse<'a>),
    ConfirmedError(ConfirmedError<'a>), Unconfirmed(Unconfirmed<'a>), Reject(Reject),
    CancelRequest(u32), CancelResponse(u32), CancelError(CancelError<'a>),
    InitiateRequest(Initiate<'a>), InitiateResponse(Initiate<'a>), InitiateError(ServiceError<'a>),
    ConcludeRequest, ConcludeResponse, ConcludeError(ServiceError<'a>),
}
pub struct ConfirmedRequest<'a> {
    pub invoke_id: u32,
    pub modifiers: Option<&'a [u8]>, // the content of the list, not decoded
    pub service: Request<'a>,
    pub detail: Option<RawElement<'a>>, // the field 79
}
pub struct ConfirmedResponse<'a> { pub invoke_id: u32, pub service: Response<'a>, pub detail: Option<RawElement<'a>> }
pub struct Unconfirmed<'a> { pub service: UnconfirmedService<'a>, pub detail: Option<RawElement<'a>> }
pub struct ConfirmedError<'a> { pub invoke_id: u32, pub modifier_position: Option<u32>, pub error: ServiceError<'a> }
pub struct CancelError<'a> { pub original_invoke_id: u32, pub error: ServiceError<'a> }
/// An element that the codec does not decode.
pub struct RawElement<'a> { pub tag: Tag, pub content: &'a [u8] }
pub fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Pdu<'a>, DecodeError>;
impl Pdu<'_> {
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>;
    pub const fn name(&self) -> &'static str; // for example "confirmed-request"
}

// mms/service.rs. Tasks 6 and 7 add the variants of the services that the codec decodes.
#[non_exhaustive] pub enum Request<'a> { Other(RawElement<'a>) }
#[non_exhaustive] pub enum Response<'a> { Other(RawElement<'a>) }
#[non_exhaustive] pub enum UnconfirmedService<'a> { Other(RawElement<'a>) }
// Each of the three has `pub const fn number(&self) -> u32`. In `Request` and `Response`, it gives the confirmed
// service number (note 20, section 1). In `UnconfirmedService`, it gives 0, 1, or 2 (note 20, section 2).
// For `Other`, the number is the tag number of the element.
```

Rules:

- The first octets of the 14 PDUs are the table of note 02, section 2.1. Another tag gives `UnknownPdu`.
- The bodies of the cancel, conclude, `initiate-error`, and `confirmed-error` PDUs are the table of note 20, section 3.
- An invoke ID has a value from 0 to 4,294,967,295. Another value is `InvalidValue`. The sources disagree on the upper limit (note 20, "Open questions").
- A `confirmed-request` PDU has the invoke ID, an optional list of modifiers, the service, and the optional field 79. A response has no modifiers.
- The content of a conclude request or response has no octet. Content gives `InvalidLength`.
- `Pdu::name` gives the names that the `decode` command prints now. The private table of `cli/decode.rs` goes away in Task 8.
- The decoder gives `Other` only for a service that it does not decode. A service of `Other` encodes with the tag and the content that it holds, for each service number (J1).

Tests:

```rust
#[test]
fn decodes_the_confirmed_request_of_the_reference_capture() {
    let Pdu::ConfirmedRequest(request) = strict(DATA_MMS).unwrap() else { panic!("not a request") };
    assert_eq!((request.invoke_id, request.modifiers, request.detail), (4431, None, None));
    assert_eq!(request.service.number(), 2);
}

#[test]
fn decodes_each_small_pdu() {
    assert_eq!(strict(&hex!("8b00")), Ok(Pdu::ConcludeRequest));
    assert_eq!(strict(&hex!("8c00")), Ok(Pdu::ConcludeResponse));
    assert_eq!(strict(&hex!("850107")), Ok(Pdu::CancelRequest(7)));
    assert_eq!(strict(&hex!("860107")), Ok(Pdu::CancelResponse(7)));
    let Pdu::ConfirmedError(error) = strict(&hex!("a20a800107a205a003870102")).unwrap() else { panic!() };
    assert_eq!((error.invoke_id, error.modifier_position, error.error.class, error.error.code), (7, None, 7, 2));
    let Pdu::CancelError(error) = strict(&hex!("a70a800107a105a0038a0101")).unwrap() else { panic!() };
    assert_eq!((error.original_invoke_id, error.error.class_name()), (7, Some("cancel")));
    let Pdu::InitiateError(error) = strict(&hex!("aa05a003880100")).unwrap() else { panic!() };
    assert_eq!((error.class_name(), error.code_name()), (Some("initiate"), Some("other")));
    let Pdu::ConcludeError(error) = strict(&hex!("ad05a003890101")).unwrap() else { panic!() };
    assert_eq!(error.code_name(), Some("further-communication-required"));
}
```

- `decodes_the_initiate_pdus_of_the_reference_capture`, with the two vectors of Task 4.
- `names_each_pdu`: the 14 names that `cli/decode.rs` has now.
- `a_request_keeps_its_modifiers_and_its_detail`, with a list `30` and a field `BF 4F`.
- `a_part_that_is_not_decoded_must_be_complete`: a list of modifiers that ends inside an element gives an error.
- `an_unknown_pdu_type_is_an_error`, `an_invoke_id_outside_32_bits_is_an_error`, `octets_after_the_pdu_are_an_error`, and `a_conclude_with_content_is_an_error`.
- `an_encoded_pdu_decodes_to_the_same_pdu`, as a property test with a strategy `arb_pdu`.
- The required tests of "Global constraints". The vectors of the property tests are `DATA_MMS`, `INITIATE_REQUEST`, and `INITIATE_RESPONSE`.
- [ ] Step 1: Write the failing tests.
- [ ] Step 2: Run `cargo test -p tase2 mms`. Expected: the build fails, because `Pdu` does not exist.
- [ ] Step 3: Write the envelope in `mms/mod.rs` and the three enums in `mms/service.rs`.
- [ ] Step 4: Run `cargo test-all`. Expected: each test passes.
- [ ] Step 5: Run `make all`, then commit: `feat(mms): decode and encode the MMS PDUs`.

### Task 6: Read, Write, and InformationReport

Source: note 02, section 2.1. Note 20, section 6. Note 16, for the octets of a report. Note 01, section 3.7, for the forms of a report. Design, "Core contract", for the allocation rule.

Files:

- Create: `crates/tase2/src/mms/read_write.rs`, `crates/tase2/tests/report_allocations.rs`
- Modify: `crates/tase2/src/mms/{mod,service}.rs`, `crates/tase2/Cargo.toml`, `Cargo.lock`

Interfaces:

- Consumes: `VariableAccess`, `AccessResults`, `DataList`, `DataAccessError`, and the crate functions of Tasks 2 and 3. `Request`, `Response`, and `UnconfirmedService` of Task 5.
- Produces:

```rust
// mms/read_write.rs
pub struct ReadRequest<'a> { pub specification_with_result: bool, pub access: VariableAccess<'a> }
pub struct ReadResponse<'a> { pub access: Option<VariableAccess<'a>>, pub results: AccessResults<'a> }
pub struct WriteRequest<'a> { pub access: VariableAccess<'a>, pub data: DataList<'a> }
pub struct WriteResponse<'a> { pub results: WriteResults<'a> }
pub struct WriteResults<'a> { /* private */ } // a view of `WriteResult`
impl<'a> WriteResults<'a> { pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; }
pub enum WriteResult { Failure(DataAccessError), Success }
pub struct InformationReport<'a> { pub access: VariableAccess<'a>, pub results: AccessResults<'a> }
/// The writer holds the access results of a report. The function makes them the list of results,
/// puts the access specification in front, and wraps the unconfirmed PDU around both.
pub fn wrap_information_report(w: &mut Writer<'_>, access: &VariableAccess<'_>) -> Result<(), EncodeError>;
/// The writer holds the access results of a read. The function wraps the confirmed response around them.
pub fn wrap_read_response(w: &mut Writer<'_>, invoke_id: u32) -> Result<(), EncodeError>;

// mms/service.rs: new variants.
// Request: Read(ReadRequest<'a>), Write(WriteRequest<'a>)
// Response: Read(ReadResponse<'a>), Write(WriteResponse<'a>)
// UnconfirmedService: InformationReport(InformationReport<'a>)
```

Rules:

- The fields of the three services are the rows of note 02, section 2.1, and of note 20, section 6.
- The decoder reads the two fields of a write request and of an information report by position. Both fields can have the tag `A0`.
- If the field is absent, `specification_with_result` is false.
- A write response has one item for each variable: `80` with a code, or `81 00`.
- The decoder does not compare the count of variables with the count of results. A server can send fewer values than its data set has members (note 15, an inference from code).
- A report has one of three forms: a list name, a list of variables, or a list with one variable that names a data set. The decoder gives each one as it is.
- `dhat` is a development dependency, for the allocation test only. If it fails the age rule or `cargo deny check`, stop and report. Do not write an allocator with `unsafe`.

Tests:

```rust
#[test]
fn decodes_a_report_with_two_variables() {
    // Note 16. The four octets of the time value are zero here.
    let report = hex!(
        "a35ba059a046301fa01da11b1a04544553541a135472616e736665725f5265706f72745f41434b\
         3023a021a11f1a04544553541a175472616e736665725f5365745f54696d655f5374616d70\
         a00fa2078601008a008a00850400000000"
    );
    let Pdu::Unconfirmed(pdu) = strict(&report).unwrap() else { panic!("not unconfirmed") };
    let UnconfirmedService::InformationReport(report) = pdu.service else { panic!("not a report") };
    let VariableAccess::Variables(variables) = report.access else { panic!("not a list") };
    assert_eq!((variables.len(), report.results.len()), (2, 2));
    let results: Vec<_> = report.results.iter().collect();
    assert!(matches!(results[0], AccessResult::Success(Data::Structure(members)) if members.len() == 3));
    assert_eq!(results[1], AccessResult::Success(Data::Integer(0)));
}

#[test]
fn decodes_a_write_response_with_a_success_and_a_failure() {
    let Pdu::ConfirmedResponse(pdu) = strict(&hex!("a10a020107a5058100800103")).unwrap() else { panic!() };
    let Response::Write(response) = pdu.service else { panic!("not a write") };
    let results: Vec<_> = response.results.iter().collect();
    assert_eq!(results, [WriteResult::Success, WriteResult::Failure(DataAccessError(3))]);
}
```

In `tests/report_allocations.rs`, which holds only this test, with its helpers in `#[cfg(test)] mod helpers`:

```rust
#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

#[test]
fn a_report_with_800_points_decodes_and_encodes_with_no_allocation() {
    let (report, mut buffer) = helpers::report_and_buffer(800); // made before the count starts
    let _profiler = dhat::Profiler::builder().testing().build();
    let before = dhat::HeapStats::get().total_blocks;
    let points = helpers::decode_and_visit_each_value(&report); // tolerant mode, `Discard` sink
    helpers::encode_again(&report, &mut buffer); // each value, then `wrap_information_report`
    assert_eq!(dhat::HeapStats::get().total_blocks, before);
    assert_eq!(points, 800);
}
```

Each point of that report is a structure of a floating-point value, a bit string, an integer, and an unsigned integer. The report names a variable list.

- `decodes_a_report_that_names_a_variable_list`, and `decodes_a_report_with_one_variable_that_names_a_data_set`.
- `decodes_a_read_request_and_its_response`, and `specification_with_result_is_false_if_absent`.
- `a_read_response_can_hold_a_failure_and_a_value`.
- `decodes_a_write_request_with_a_structure_of_12_members` (note 09: the form of each write of the reference capture).
- `wrap_information_report_gives_the_octets_of_encode`, and `wrap_read_response_gives_the_octets_of_encode`.
- `a_report_with_fewer_values_than_variables_decodes`.
- `an_encoded_service_decodes_to_the_same_service`, as a property test.
- The required tests of "Global constraints".
- [ ] Step 1: Write the failing tests.
- [ ] Step 2: Run `cargo test -p tase2 mms`. Expected: the build fails, because the types do not exist.
- [ ] Step 3: Add `dhat` to `[dev-dependencies]`. Make sure that each new version in `Cargo.lock` is at least 14 days old, and run `make deny`.
- [ ] Step 4: Write `mms/read_write.rs`, and add the variants.
- [ ] Step 5: Run `cargo test-all`. Expected: each test passes, and the allocation test counts no block.
- [ ] Step 6: Run `make all`, then commit: `feat(mms): decode and encode read, write, and information report`.

### Task 7: Name list, Identify, attributes, named variable lists, and events

Source: note 20, sections 1, 2, and 9. Note 02, sections 2.1 and 2.4. Note 01, section 6. Design, "MMS".

Files:

- Create: `crates/tase2/src/mms/object_services.rs`
- Modify: `crates/tase2/src/mms/{mod,service}.rs`

Interfaces:

- Consumes: the types and crate functions of Tasks 2, 3, and 5.
- Produces:

```rust
// mms/object_services.rs
pub enum ObjectClass { Basic(i64), Additional(i64) } // `80` and `81` inside the class field
pub enum Scope<'a> { Vmd, Domain(Identifier<'a>), Association }
pub struct GetNameListRequest<'a> {
    pub object_class: ObjectClass,
    pub scope: Scope<'a>,
    pub continue_after: Option<Identifier<'a>>,
}
pub struct GetNameListResponse<'a> { pub identifiers: Identifiers<'a>, pub more_follows: bool }
pub struct Identifiers<'a> { /* private */ } // a view of `Identifier`
impl<'a> Identifiers<'a> { pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; }
pub struct IdentifyResponse<'a> {
    pub vendor: &'a [u8],
    pub model: &'a [u8],
    pub revision: &'a [u8],
    pub abstract_syntaxes: Option<Oids<'a>>,
}
pub struct Oids<'a> { /* private */ } // a view of `Oid`
impl<'a> Oids<'a> { pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; }
pub enum AttributesRequest<'a> { Name(ObjectName<'a>), Address(Address<'a>) }
pub struct AttributesResponse<'a> {
    pub mms_deletable: bool,
    pub address: Option<Address<'a>>,
    pub type_specification: TypeSpecification<'a>,
}
pub struct DefineListRequest<'a> { pub name: ObjectName<'a>, pub variables: VariableList<'a> }
pub struct ListAttributesResponse<'a> { pub mms_deletable: bool, pub variables: VariableList<'a> }
pub struct DeleteListRequest<'a> {
    pub scope: i64, // 0 if the field is absent
    pub names: Option<ObjectNames<'a>>,
    pub domain: Option<Identifier<'a>>,
}
pub struct ObjectNames<'a> { /* private */ } // a view of `ObjectName`
impl<'a> ObjectNames<'a> { pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError>; }
pub struct DeleteListResponse { pub matched: u64, pub deleted: u64 }
pub struct EventNotification<'a> {
    pub enrollment: ObjectName<'a>,
    pub condition: EventCondition<'a>,
    pub severity: u64,
    pub current_state: Option<i64>,
    pub transition_time: EventTime,
    pub notification_lost: bool,
    pub alarm_acknowledgment_rule: Option<i64>,
    pub action_result: Option<&'a [u8]>, // not decoded
}
/// `WrappedName` and `Undefined` are the two alternatives of the layout of the Wireshark module.
pub enum EventCondition<'a> { Name(ObjectName<'a>), WrappedName(ObjectName<'a>), Undefined }
pub enum EventTime { TimeOfDay(BinaryTime), SequenceNumber(u64), Undefined }

// mms/service.rs: new variants.
// Request: GetNameList(GetNameListRequest<'a>), Identify, GetVariableAccessAttributes(AttributesRequest<'a>),
//   DefineNamedVariableList(DefineListRequest<'a>), GetNamedVariableListAttributes(ObjectName<'a>),
//   DeleteNamedVariableList(DeleteListRequest<'a>)
// Response: GetNameList(GetNameListResponse<'a>), Identify(IdentifyResponse<'a>),
//   GetVariableAccessAttributes(AttributesResponse<'a>), DefineNamedVariableList,
//   GetNamedVariableListAttributes(ListAttributesResponse<'a>), DeleteNamedVariableList(DeleteListResponse)
// UnconfirmedService: EventNotification(EventNotification<'a>)
```

Rules:

- The fields are the tables of note 20, section 9, and the table of the event notification in section 2.
- If the field is absent, `more_follows` is true. The encoder writes the field only for false.
- The content of an Identify request has no octet. Content gives `InvalidLength`. The decoder does not examine the three strings of the response.
- The decoder skips the fields 3 and 4 of an attributes response, and the field 2 of a list attributes response, with no report.
- The sources give two layouts for the condition name of an event notification. The decoder accepts both, and the variant of `EventCondition` records the layout. The encoder writes the layout of the variant. The action result stays as octets, because its layouts also differ.
- Status and unsolicited status stay `Other`. The design does not list them, and the name functions of Task 4 name them.

Tests:

```rust
#[test]
fn a_name_list_without_more_follows_has_more() {
    let Pdu::ConfirmedResponse(pdu) = strict(&hex!("a10d020107a108a0061a01411a0142")).unwrap() else { panic!() };
    let Response::GetNameList(list) = pdu.service else { panic!("not a name list") };
    assert!(list.more_follows);
    let names: Vec<_> = list.identifiers.iter().map(|name| name.as_bytes()).collect();
    assert_eq!(names, [b"A", b"B"]);
    let Pdu::ConfirmedResponse(pdu) = strict(&hex!("a110020107a10ba0061a01411a0142810100")).unwrap() else { panic!() };
    assert!(matches!(pdu.service, Response::GetNameList(list) if !list.more_follows));
}

#[test]
fn the_same_octets_are_a_conclude_request_and_a_define_response() {
    assert_eq!(strict(&hex!("8b00")), Ok(Pdu::ConcludeRequest));
    let Pdu::ConfirmedResponse(pdu) = strict(&hex!("a1050201078b00")).unwrap() else { panic!() };
    assert_eq!(pdu.service, Response::DefineNamedVariableList);
}
```

- The test `decodes_the_confirmed_request_of_the_reference_capture` of Task 5 now also asserts `Request::Identify`.
- `each_service_has_its_number`, in `mms/service.rs`: one row for each variant of `Request`, `Response`, and `UnconfirmedService`, with the numbers of note 20, sections 1 and 2.
- `an_identify_request_with_content_is_an_error`: `A0 06 02 01 01 82 01 00` gives `InvalidLength`.
- `writes_more_follows_only_for_false`: each of the two PDUs of the first test above encodes to its own octets.
- `decodes_a_name_list_request_for_each_scope`, and `decodes_a_name_list_request_that_continues_after_a_name`.
- `decodes_an_identify_response`, with and without the list of abstract syntaxes.
- `decodes_the_attributes_of_a_variable`, by name and by address.
- `defines_reads_and_deletes_a_named_variable_list`: the three requests and the three responses.
- `a_delete_request_without_a_scope_has_the_scope_zero`.
- `decodes_both_layouts_of_an_event_notification`: one row for each variant of `EventCondition`, and each one encodes to its own octets.
- `a_part_that_is_not_decoded_must_be_complete`: an action result that ends inside an element gives an error.
- `skips_the_later_fields_of_the_attribute_responses`.
- `an_encoded_service_decodes_to_the_same_service`, as a property test.
- The required tests of "Global constraints".
- [ ] Step 1: Write the failing tests.
- [ ] Step 2: Run `cargo test -p tase2 mms`. Expected: the build fails, because the types do not exist.
- [ ] Step 3: Write `mms/object_services.rs`, and add the variants.
- [ ] Step 4: Run `cargo test-all`. Expected: each test passes.
- [ ] Step 5: Run `make all`, then commit: `feat(mms): decode and encode the name, attribute, list, and event services`.

### Task 8: MMS in the dissector and in the `decode` command

Source: design, "Testing" (capture replay). Note 09, section 2, for the counts of the reference capture.

Files:

- Modify: `crates/tase2/src/dissect.rs`, `crates/tase2/src/cli/decode.rs`, `crates/tase2/tests/capture_replay.rs`, `README.md`

Interfaces:

- Consumes: `mms::decode`, `mms::Pdu`, and `Pdu::name` of Task 5, with the services of Tasks 6 and 7. `confirmed_service_name` and `unconfirmed_service_name` of Task 4.
- Produces: `dissect::Event::Mms(mms::Pdu<'a>)` replaces `Event::Mms(&'a [u8])`.

Rules:

- The dissector decodes each MMS PDU with its mode, its limits, and the sink of the call. An error has the layer that `mms::decode` gives: `Layer::Mms`, or `Layer::Ber` from the reader. `push` returns it as it returns an error of each other layer.
- The `decode` command still writes one line for each PDU. An MMS line has the name of the PDU, and then the fields of this list that the PDU has:
  - `invoke=<number>` and the name of the service. The name comes from `confirmed_service_name` for a request or a response, and from `unconfirmed_service_name` for an `unconfirmed` PDU. If the number has no name, the command prints `service-<number>`.
  - `variables=<count>` for a list of variables, or `list` for a variable list name.
  - `results=<count>`, `values=<count>`, and `names=<count>`, and `more` for a name list with more names.
  - `pdu-size=<number>`, `outstanding=<calling>/<called>`, and `nesting=<number>` for an initiate PDU.
  - `class=<name>` and `code=<name>` for an error, and `category=<name>` and `code=<name>` for a reject. A code with no name prints as its number.
- No octet of a PDU goes to the output as text. The command prints no identifier, no string, and no value of a point.
- The private table of PDU names in `cli/decode.rs` goes away.
- An MMS line no longer has `len=<count>`. The existing tests that assert the old text get the new text. They are in `cli/decode.rs` and in `tests/capture_replay.rs`, for example `the_first_octet_gives_the_name_of_an_mms_pdu` and `a_primitive_mms_pdu_prints_its_name`. A test that only repeats `names_each_pdu` of Task 5 goes away.
- `README.md`: the MMS line of the example output ends with `MMS initiate-request pdu-size=32000 outstanding=20/20 nesting=4`. The row "No feature" of the table of features also names MMS.

Tests:

- `dissect.rs`: `gives_a_decoded_mms_pdu` (the vector `DATA` gives a `confirmed-request` PDU with the invoke ID 4431 and the service Identify), and `an_error_in_an_mms_pdu_names_the_mms_layer`.
- `dissect.rs`: the tests `each_decoder_gets_the_mode_and_the_sink` and `each_decoder_gets_the_limits_of_the_dissector` get one row each for an MMS PDU. The first row has an unknown field, and the second row has a value over `max_mms_value_len`.
- `cli/decode.rs`: `prints_the_invoke_id_and_the_service`, `prints_the_values_of_an_initiate_request`, and `prints_counts_and_no_name`. The last one gives three PDUs to the command: the report of Task 6, an Identify response, and a name list response. Each PDU has a string with `TEST`, and the output has no `TEST`. The line of the report has `informationReport`, `variables=2`, and `results=2`.
- `cli/decode.rs`: four tests for the other fields of an MMS line.
  - `prints_the_class_and_the_code_of_an_error`: `class=access` and `code=object-non-existent`. A code with no name prints as its number.
  - `prints_the_category_and_the_code_of_a_reject`: `category=confirmed-requestPDU` and `code=unrecognized-service`.
  - `prints_the_number_of_a_service_with_no_name`: the request `A0 06 02 01 07 9F 57 00` gives `service-87`.
  - `prints_the_count_of_a_name_list`: a response with two names and with more names gives `names=2` and `more`.
- `tests/capture_replay.rs`: `the_reference_capture_has_the_services_of_note_09`. In the tolerant mode there is no `ERROR` line. Each service has as many requests as responses. The counts are 7 for Identify, 6 for Read, 2 for GetNameList, 4 for GetNamedVariableListAttributes, and 4 for Write. There are 115 information reports: 114 name a variable list, and one has 7 variables. Each write request has one value, a structure of 12 members. There is one initiate request and one initiate response.
- The same test runs the strict mode. For each deviation that either mode reports, add a row to `docs/evidence.md` with the status `Confirmed`, and assert the count.
- The reference output still has 495 lines.
- [ ] Step 1: Write the failing tests.
- [ ] Step 2: Run `cargo test-all`. Expected: the new tests fail, because the event holds octets.
- [ ] Step 3: Change the event, the dissector, the command, and `README.md`.
- [ ] Step 4: Run `cargo test-all`. Expected: each test passes.
- [ ] Step 5: Run `cargo run -p tase2 --features cli -- decode testdata/captures/wireshark-wiki/mms.pcap.gz`. Expected: 495 lines, the exit code 0, and no name of the capture in a line.
- [ ] Step 6: Run `make all`, then commit: `feat(dissect): decode each MMS PDU and name its service in the decode command`.

### Task 9: Fuzz target for the MMS codec

Source: design, "Testing". `CONTRIBUTING.md`, section on fuzzing.

Files:

- Create: `fuzz/fuzz_targets/mms.rs`, `fuzz/seeds/mms/*.bin`
- Modify: `fuzz/Cargo.toml`, `.github/workflows/fuzz.yml`

Rules:

- The first octet of the input selects the mode: even for strict, odd for tolerant. The rest is one MMS PDU.
- For a PDU that decodes, the target visits each view down to each value. It then encodes the PDU into a buffer of two times the input length plus 64 octets, and decodes the result. The second PDU must be equal to the first. The strict mode must report no deviation.
- The seeds are test vectors of Tasks 4 to 7. No seed comes from a capture, except `DATA_MMS` and the two initiate vectors, which hold protocol parameters only.
- The matrix of `fuzz.yml` gets the name `mms`.
- [ ] Step 1: Write the target and the seeds, and add the `[[bin]]` block.
- [ ] Step 2: Run `cargo fmt --check` in `fuzz/`, then `make fuzz TARGET=mms SECONDS=300`. Expected: no crash and no timeout.
- [ ] Step 3: Run `make all`, then commit: `test(fuzz): add a target for the MMS codec`.

### Task 10: Documents and the evidence register

Source: `docs/plans/README.md`, "Rules for each plan". Design, "Evidence".

Files:

- Modify: `docs/evidence.md`, `docs/design.md`, `docs/plans/README.md`, `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `crates/tase2/src/lib.rs`, `crates/tase2/src/dissect.rs`, and this plan

Rules:

- `docs/evidence.md`: the section "MMS PDU names" becomes "MMS". It gets one row for each wire fact that the code holds. A row has the status, the sources with their sections, and the code that uses the fact. The status comes from note 20. For a fact of note 02 alone, it comes from the definitions of the design. A fact on which the sources disagree has the status `Conflicting`, and the row says which reading the code follows. The link list gets note 20.
- `docs/evidence.md`: the intro says that the register also has the facts of MMS. The section "Deviations" says which of the new deviations a source shows at a peer. One of them is `MmsErrorClassNotContext` (note 20, section 3).
- `docs/design.md`: a new subsection after "Limits of the decoders in milestone 1" lists the limits of the MMS decoder. They are the parts that are not decoded, the primitive form of strings, and the two layouts of an event notification. Two others are the depth limit of data, and the nesting of types that `max_ber_depth` bounds. By default, a type can have seven nested structures around a primitive type. No existing line changes.
- The status sentences say that the crate decodes MMS, and that it has no association and no network I/O yet. They are in `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `lib.rs`, and `dissect.rs`.
- The crate documentation gets MMS in the table of layers, and one example that decodes an MMS PDU.
- `docs/plans/README.md`: the row of milestone 2 says that part A is complete.
- This plan gets the section "Changes during execution", with the format of the milestone 1 plan.
- [ ] Step 1: Write the documents.
- [ ] Step 2: Run `make all`. Expected: it passes.
- [ ] Step 3: Commit: `docs: add the MMS facts to the evidence register and update the status`.

## Changes during execution

The code differs from the task text above in the points of this table. The task text stays as it was. For a wire fact, [`docs/evidence.md`](../evidence.md) has the status and the sources.

| Task | Difference | Reason |
|---|---|---|
| 1, and 3 to 7 | In a sequence whose fields each have their own tag, a repeated field is also in a wrong order. The strict mode therefore gives `Rejected` with `FieldOrder`. The tolerant mode reports `FieldOrder`, and a field that the decoder reads then gives `InvalidValue`. A positional sequence reports no `FieldOrder` | The two decoders of milestone 1 have this behavior, and the shared field reader keeps it |
| 1 | The field reader has a second function, `read_fields_with`. It also gives each field to a function of the caller, before the rules of the layout | The presentation decoders reject the simple encoding of user data, and the error must come at its place between the fields |
| 2 | The new test module `mms/testutil.rs` has the helpers that the tests of the MMS modules share | Each module otherwise has a copy of them |
| 2 | `Data::encode` gives `ValueTooLarge` for a UTC time whose fraction has more than 24 bits | The field has three octets, and the task text names no result for a larger value |
| 2 and 3 | The iterator of a view does not decode the values or the types inside an item again. It only counts the items of a list inside an item | The decoder already examined them. For indefinite lengths, a new decode at each level makes the time of a visit grow with the square of the depth |
| 3 | An element with an explicit tag that holds no element, or more than one, gives `InvalidValue` | The ACSE decoder has the same rule, and the task text names no result |
| 3 and 5 | After an unknown element, an alternate access or a detail is also `UnknownField` | The decoder reads these optional fields by their position, and the task text names no result |
| 3, 4, 5, and 7 | In a part that is not decoded, the decoder also examines the elements inside each constructed element | Each nested element then counts for the BER limits, and none of them ends too early |
| 3 and 10 | Seven nested structures are the maximum in an MMS PDU only around a type with a primitive encoding. Around a floating-point type, an array of booleans, or the name of a type, the maximum is six | These types use more BER levels. A floating-point type is constructed, for example |
| 4 | `decode_service_error` has the parameters `tlv`, `parent`, and `ctx`, and not a reader alone | The error for a missing error class then has the offset of its element, which is always inside the input |
| 4 | The private function `error` of `mms/mod.rs` has the new name `mms_error` | This task adds the module `error` |
| 5 | The content of a constructed `RawElement` must be a series of complete BER elements inside the budget. This applies to a service of `Other` and to the detail | The pattern "Parts that are not decoded" gives this rule for each such part |
| 5 | `mms/service.rs` has no property test. The property tests of `mms/mod.rs` give whole PDUs to its decoders | A service has no decoder of its own for octets |
| 6 | At the place of a service, an element can have the number of a decoded service, but the other form. It gives `InvalidTag` in both modes, and not `Other` | A known field with the other form has the same result |
| 6 | The allocation test has the name `a_report_and_a_read_response_with_800_points_need_no_allocation`. It also counts `Pdu::encode` for the report, and a read response of the same size | A read response can have as many points as a report |
| 6 | The allocation test also covers a report that names each variable, in both modes and in both forms of a length. It covers the path from the TPKT frames to the decoded report, and a control allocation shows that the counter works | The design promises no allocation for each point on the whole data path, and it names no form of a report. If nothing counts the allocations, the count is always zero |
| 7 | The encoder of a delete request always writes the scope, also the value 0 | By its source code, the server of libiec61850 gives no reply to a request without this field (note 20, section 11) |
| 7 | `DeleteListRequest` has a second constructor, `with_scope` | The scopes 1, 2, and 3 need no names |
| 8 | Each of the tests `each_decoder_gets_the_mode_and_the_sink` and `each_decoder_gets_the_limits_of_the_dissector` has two rows for an MMS PDU, and not one | An MMS PDU also comes in the user information of an ACSE APDU, and each of the two places needs the context of the call |
| 8 | The replay test also encodes each PDU and the items of each list again, and it compares the octets with the capture | Decision C42. The comparison finds a wrong value that the counts do not find. The test holds and prints no name and no value of the capture |
| 9 | The target has 37 seeds, and some of them hold test vectors of Tasks 2 and 3 | The seeds then have each kind of data, type, and variable |
| 9 | The second decode can report only deviations that the first decode reported, in the same order | A view keeps its octets, so an unknown field of an item stays in the encoded PDU |
| 9 | The target also encodes each item that it visits, decodes it again, and compares the two. An object identifier is the exception | `Pdu::encode` copies the octets of a view, so the round trip of the PDU does not run the encoder of an item |
| 9 | The target also asserts that the function that makes a view reports a deviation for an item with a name that is not standard | The other comparisons use the results of one function only. They do not find a function that ignores the mode and the sink |
| 10 | `dissect.rs` has no change | Task 8 wrote its sentences about the decoded MMS PDUs |
| 10 | The sections "MMS identifiers" and "MMS errors" of the register, from Tasks 2 and 4, are now parts of the section "MMS" | One section then has all the facts of MMS |
| 10 | In the register, two older rows have a new status. The cancel and conclude PDUs, and the first octets of the error PDUs and the reject, are now `Confirmed`. The octet of a conclude error has its own row, which is `Conflicting` | Note 20 has a second source for these facts, and the client of libiec61850 looks for a different octet |
| 10 | The row for the format width of a floating-point type is `Conflicting`, and note 20 has the status `Confirmed` | Note 02, section 2.3, records a document that disagrees |
| 10 | The row for the three strings of an Identify response is `Confirmed`, and note 20 has the status `Conflicting` | The reference capture shows the form of these strings. By the design, a capture of a real product ends a conflict, and note 20 did not use a capture |
| 10 | The rows for an association-specific name, a name to continue after, and a component are `Conflicting`. The tables of note 20 have the status `Confirmed` | The "M03 caveat" of note 20 names a source with a different form of an identifier. The reference capture does not have these three names |
| 10 | The design and the module documentation also have the maximum for a PDU on a connection. If its lengths are indefinite, the maximum can be as low as four nested structures | The decoders of the lower layers look for the end of each indefinite length. This search also counts the levels of the MMS PDU |
