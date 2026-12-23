// SPDX-License-Identifier: GPL-3.0-or-later

//! Helpers that the tests of the MMS modules share.

use std::fmt::Debug;

use proptest::collection::{SizeRange, vec};
use proptest::option;
use proptest::prelude::*;

use super::data::{BinaryTime, Data, DataList};
use super::error::{Reject, ServiceError};
use super::initiate::Initiate;
use super::name::{Identifier, ObjectName};
use super::object_services::{
    AttributesRequest, AttributesResponse, DefineListRequest, DeleteListRequest,
    DeleteListResponse, EventCondition, EventNotification, EventTime, GetNameListRequest,
    GetNameListResponse, Identifiers, IdentifyResponse, ListAttributesResponse, ObjectClass,
    ObjectNames, Oids, Scope,
};
use super::read_write::{
    InformationReport, ReadRequest, ReadResponse, WriteRequest, WriteResponse, WriteResult,
    WriteResults,
};
use super::service::{Request, Response, UnconfirmedService};
use super::types::{Component, Components, TypeRef, TypeSpecification as Type};
use super::variable::{
    AccessResult, AccessResults, Address, DataAccessError, VariableAccess, VariableEntry,
    VariableList, VariableSpecification,
};
use super::{ConfirmedRequest, ConfirmedResponse, DecodeItem, Pdu, decode, mms_error};
use crate::ber::{BitString, Budget, Reader, Tag, Writer};
use crate::dialect::{DecodeCtx, Deviation, DeviationSink, Mode};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};
use crate::limits::Limits;
use crate::testdata::hex;

pub(super) const LIMITS: Limits = Limits::new();

pub(super) const MODES: [Mode; 2] = [Mode::Strict, Mode::Tolerant];

/// The deviations that a decoder reported, with their offsets.
type Deviations = Vec<(Deviation, usize)>;

/// A function that decodes the whole input or its first element.
type Decode<'a, T> = fn(&'a [u8], &mut DecodeCtx<'_>) -> Result<T, DecodeError>;

#[derive(Default)]
struct Seen(Deviations);

impl DeviationSink for Seen {
    fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize) {
        assert_eq!(layer, Layer::Mms);
        self.0.push((deviation, offset));
    }
}

/// Returns the result of a decoder, and the deviations that it reported.
pub(super) fn run<'a, T>(
    decode: Decode<'a, T>,
    mode: Mode,
    limits: &Limits,
    input: &'a [u8],
) -> (Result<T, DecodeError>, Deviations) {
    let mut seen = Seen::default();
    let result = decode(input, &mut DecodeCtx::new(mode, limits, &mut seen));
    (result, seen.0)
}

/// Decodes the first element of the input.
pub(super) fn decode_first<'a, T>(
    decode: DecodeItem<'a, T>,
    input: &'a [u8],
    ctx: &mut DecodeCtx<'_>,
) -> Result<T, DecodeError> {
    let budget = Budget::new(ctx.limits);
    let mut reader = Reader::new(input, &budget);
    let first = reader.read()?;
    decode(&first, &reader, ctx)
}

/// Decodes a PDU that has no deviation, or that gives the same error in both modes.
#[track_caller]
pub(super) fn strict(input: &[u8]) -> Result<Pdu<'_>, DecodeError> {
    let result = run(decode, Mode::Strict, &LIMITS, input).0;
    assert_both(decode, input, &result);
    result
}

/// Asserts that both modes give this result, and that the tolerant mode reports nothing.
#[track_caller]
pub(super) fn assert_both<'a, T: Debug + PartialEq>(
    decode: Decode<'a, T>,
    input: &'a [u8],
    expected: &Result<T, DecodeError>,
) {
    for mode in MODES {
        let (result, deviations) = run(decode, mode, &LIMITS, input);
        assert_eq!(&result, expected, "{mode:?}, {input:02X?}");
        assert_eq!(deviations, [], "{mode:?}, {input:02X?}");
    }
}

/// Asserts that the strict mode rejects the first deviation, and that the tolerant mode reports all
/// of them and gives this result.
#[track_caller]
pub(super) fn assert_deviations<'a, T: Debug + PartialEq>(
    decode: Decode<'a, T>,
    input: &'a [u8],
    deviations: &[(Deviation, usize)],
    expected: &Result<T, DecodeError>,
) {
    let (first, offset) = deviations[0];
    let rejected = Err(mms_error(DecodeErrorKind::Rejected(first), offset));
    let (result, reported) = run(decode, Mode::Strict, &LIMITS, input);
    assert_eq!((result, reported), (rejected, vec![]), "{input:02X?}");
    let (result, reported) = run(decode, Mode::Tolerant, &LIMITS, input);
    assert_eq!(&result, expected, "{input:02X?}");
    assert_eq!(reported, deviations, "{input:02X?}");
}

/// Asserts that a function that makes a view applies the BER limits of its caller.
///
/// The content has this number of elements and of levels. Its last element is the only one on the
/// deepest level, and it is at the offset `last`.
#[track_caller]
pub(super) fn assert_ber_limits<'a, T: Debug + PartialEq>(
    decode: Decode<'a, T>,
    content: &'a [u8],
    (elements, levels): (u32, u8),
    last: usize,
) {
    let exact = LIMITS
        .with_max_ber_elements(elements)
        .with_max_ber_depth(levels);
    let few_elements = LIMITS.with_max_ber_elements(elements.saturating_sub(1));
    let few_levels = LIMITS.with_max_ber_depth(levels.saturating_sub(1));
    for mode in MODES {
        assert!(run(decode, mode, &exact, content).0.is_ok());
        let expected = Err(ber_error(DecodeErrorKind::ElementLimit, last));
        assert_eq!(run(decode, mode, &few_elements, content).0, expected);
        let expected = Err(ber_error(DecodeErrorKind::DepthExceeded, last));
        assert_eq!(run(decode, mode, &few_levels, content).0, expected);
    }
}

/// Asserts that a function that makes a view of data applies the two data limits of its caller.
#[track_caller]
pub(super) fn assert_data_limits<T: Debug + PartialEq>(decode: Decode<'_, T>) {
    // A structure with a string of two octets.
    let content = &hex!("a2048a024142");
    let exact = LIMITS.with_max_mms_data_depth(2).with_max_mms_value_len(2);
    for mode in MODES {
        assert!(run(decode, mode, &exact, content).0.is_ok());
        for (limits, kind) in [
            (
                exact.with_max_mms_data_depth(1),
                DecodeErrorKind::DepthExceeded,
            ),
            (exact.with_max_mms_value_len(1), DecodeErrorKind::SizeLimit),
        ] {
            let expected = Err(mms_error(kind, 2));
            assert_eq!(run(decode, mode, &limits, content).0, expected);
        }
    }
}

/// Decodes the input in both modes, and asserts the rules that apply to each input. Returns the
/// value of the tolerant mode. If the strict mode also gives a value, the two are equal.
pub(super) fn check_modes<'a, T: Debug + PartialEq>(
    decode: Decode<'a, T>,
    input: &'a [u8],
) -> Option<T> {
    let in_strict = run(decode, Mode::Strict, &LIMITS, input);
    let in_tolerant = run(decode, Mode::Tolerant, &LIMITS, input);
    assert_eq!(in_strict.1, []);
    for error in [&in_strict.0, &in_tolerant.0]
        .into_iter()
        .filter_map(|result| result.as_ref().err())
    {
        assert!([Layer::Ber, Layer::Mms].contains(&error.layer));
        assert!(error.offset < input.len().max(1));
    }
    match in_strict.0 {
        Err(DecodeError {
            kind: DecodeErrorKind::Rejected(deviation),
            offset,
            ..
        }) => assert_eq!(in_tolerant.1.first(), Some(&(deviation, offset))),
        _ => assert_eq!(in_strict, in_tolerant),
    }
    in_tolerant.0.ok()
}

/// Asserts that the octets of a PDU decode to the same PDU, and that only a name has a deviation.
#[track_caller]
pub(super) fn assert_decodes_again(pdu: &Pdu<'_>) {
    let octets = written(|w| pdu.encode(w));
    let (result, deviations) = run(decode, Mode::Tolerant, &LIMITS, &octets);
    assert_eq!(result.as_ref(), Ok(pdu), "{octets:02X?}");
    for (deviation, offset) in &deviations {
        let is_in_a_name = matches!(
            deviation,
            Deviation::MmsIdentifierTooLong { .. } | Deviation::MmsIdentifierCharacter { .. }
        );
        assert!(is_in_a_name, "{deviation:?} at {offset}, {octets:02X?}");
    }
    let result = run(decode, Mode::Strict, &LIMITS, &octets).0;
    assert_eq!(result.is_ok(), deviations.is_empty(), "{octets:02X?}");
}

/// Asserts that the octets of a PDU are not longer than the input that decodes to the same PDU.
///
/// A delete request is the exception, because the encoder always writes its scope. This field has
/// three octets, and the two lengths around it can then have one more octet each.
#[track_caller]
pub(super) fn assert_not_longer(pdu: &Pdu<'_>, octets: &[u8], input: &[u8]) {
    let is_delete = matches!(
        pdu,
        Pdu::ConfirmedRequest(ConfirmedRequest {
            service: Request::DeleteNamedVariableList(_),
            ..
        })
    );
    let more = if is_delete { 5 } else { 0 };
    assert!(
        octets.len() <= input.len().saturating_add(more),
        "{input:02X?}"
    );
}

/// Calls `check` with each truncation of the vector, and with each change of one octet.
pub(super) fn for_each_change(vector: &[u8], check: impl Fn(&[u8])) {
    for cut in 0..=vector.len() {
        check(&vector[..cut]);
    }
    let mut input = vector.to_vec();
    for position in 0..input.len() {
        let original = input[position];
        for change in 1..=u8::MAX {
            input[position] = original ^ change;
            check(&input);
        }
        input[position] = original;
    }
}

/// Asserts that a call writes all of its octets in front of the octets that the writer holds, or
/// none if the buffer is too small.
#[track_caller]
pub(super) fn assert_all_or_none(call: impl Fn(&mut Writer<'_>) -> Result<(), EncodeError>) {
    let before = [0x8A, 0x00];
    let all = [&written(&call)[..], &before].concat();
    for size in before.len()..all.len() {
        let mut buf = vec![0; size];
        let mut w = Writer::new(&mut buf);
        w.prepend(&before).unwrap();
        assert_eq!(call(&mut w), Err(EncodeError::BufferFull), "{all:02X?}");
        assert_eq!((w.as_bytes(), w.len()), (&before[..], before.len()));
    }
    let mut buf = vec![0; all.len()];
    let mut w = Writer::new(&mut buf);
    w.prepend(&before).unwrap();
    assert_eq!((call(&mut w), w.as_bytes()), (Ok(()), &all[..]));
}

/// An error of the BER reader.
pub(super) const fn ber_error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Ber,
        offset,
    }
}

pub(super) const fn unknown_field(tag: u32) -> Deviation {
    Deviation::UnknownField {
        layer: Layer::Mms,
        tag,
    }
}

/// Returns the deviations for unknown fields with these tag numbers and offsets.
pub(super) fn unknown_fields(fields: &[(u32, usize)]) -> Deviations {
    let fields = fields.iter();
    fields
        .map(|&(tag, offset)| (unknown_field(tag), offset))
        .collect()
}

/// Returns each tag of one octet that is not one of these.
pub(super) fn tags_except(tags: &[u8]) -> impl Iterator<Item = u8> {
    // The universal number 0 is reserved, and 1F starts a longer tag.
    (0x01..=0xFF).filter(move |tag| tag & 0x1F != 0x1F && *tag != 0x20 && !tags.contains(tag))
}

/// Returns an element with a definite length in its shortest form. The tag is one octet, and the
/// content has at most 65,535 octets.
pub(super) fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
    let header = match (high, low) {
        (0, 0..=0x7F) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [&header, content].concat()
}

/// Returns the octets of a confirmed request (`A0`) or response (`A1`) with the invoke ID 7. The
/// service starts at the offset 5.
pub(super) fn confirmed(tag: u8, service: &[u8]) -> Vec<u8> {
    element(tag, &[&hex!("020107")[..], service].concat())
}

pub(super) fn request_pdu(service: Request<'_>) -> Pdu<'_> {
    Pdu::ConfirmedRequest(ConfirmedRequest::new(7, service))
}

pub(super) fn response_pdu(service: Response<'_>) -> Pdu<'_> {
    Pdu::ConfirmedResponse(ConfirmedResponse::new(7, service))
}

/// Returns the octets that a call writes to an empty writer, which has space for 65,536 octets.
pub(super) fn written(call: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    let mut buf = vec![0xEE; 65_536];
    let mut w = Writer::new(&mut buf);
    call(&mut w).unwrap();
    w.as_bytes().to_vec()
}

/// Returns the view that `from_encoded` makes from these items. The test does not free its octets.
pub(super) fn view<T, V>(
    items: &[T],
    encode: fn(&T, &mut Writer<'_>) -> Result<(), EncodeError>,
    from_encoded: Decode<'static, V>,
) -> V {
    let content = written(|w| items.iter().rev().try_for_each(|item| encode(item, w)));
    let result = run(from_encoded, Mode::Tolerant, &LIMITS, content.leak()).0;
    result.unwrap()
}

pub(super) const fn id(bytes: &[u8]) -> Identifier<'_> {
    Identifier::from_bytes(bytes)
}

pub(super) const fn domain_specific<'a>(domain: &'a [u8], item: &'a [u8]) -> ObjectName<'a> {
    ObjectName::DomainSpecific {
        domain: id(domain),
        item: id(item),
    }
}

/// Octets that a value can borrow. The test does not free them.
pub(super) fn arb_static(len: impl Into<SizeRange>) -> impl Strategy<Value = &'static [u8]> {
    vec(any::<u8>(), len).prop_map(|octets| &*octets.leak())
}

/// An integer, whose shortest form can have each length.
pub(super) fn arb_integer() -> impl Strategy<Value = i64> {
    (any::<i64>(), 0..64_u32).prop_map(|(value, shift)| value >> shift)
}

/// An integer that cannot be negative, whose shortest form can have each length.
fn arb_unsigned() -> impl Strategy<Value = u64> {
    (any::<u64>(), 0..64_u32).prop_map(|(value, shift)| value >> shift)
}

pub(super) fn arb_bits() -> impl Strategy<Value = BitString<'static>> {
    (0..8_u8, arb_static(0..=3)).prop_map(|(unused_bits, bytes)| BitString {
        unused_bits: if bytes.is_empty() { 0 } else { unused_bits },
        bytes,
    })
}

/// Complete elements, for a part that is not decoded.
pub(super) fn arb_part() -> impl Strategy<Value = &'static [u8]> {
    let item = (0x80..=0x85_u8, vec(any::<u8>(), 0..5))
        .prop_map(|(tag, octets)| element(tag, &octets))
        .prop_recursive(3, 8, 3, |item| {
            (0xA0..=0xA5_u8, vec(item, 0..3)).prop_map(|(tag, items)| element(tag, &items.concat()))
        });
    vec(item, 0..3).prop_map(|items| &*items.concat().leak())
}

/// An identifier, which is standard or has 1 to 300 random octets.
pub(super) fn arb_identifier() -> impl Strategy<Value = Identifier<'static>> {
    let standard = "[A-Za-z$_][A-Za-z0-9$_]{0,31}".prop_map(|text| id(text.leak().as_bytes()));
    prop_oneof![standard, arb_static(1..=300).prop_map(id)]
}

pub(super) fn arb_name() -> impl Strategy<Value = ObjectName<'static>> {
    prop_oneof![
        arb_identifier().prop_map(ObjectName::VmdSpecific),
        arb_identifier().prop_map(ObjectName::AaSpecific),
        (arb_identifier(), arb_identifier())
            .prop_map(|(domain, item)| ObjectName::DomainSpecific { domain, item }),
    ]
}

fn arb_address() -> impl Strategy<Value = Address<'static>> {
    prop_oneof![
        arb_unsigned().prop_map(Address::Numeric),
        arb_static(0..=300).prop_map(Address::Symbolic),
        arb_static(0..=300).prop_map(Address::Unconstrained),
    ]
}

pub(super) fn arb_entry() -> impl Strategy<Value = VariableEntry<'static>> {
    let variable = prop_oneof![
        arb_name().prop_map(VariableSpecification::Name),
        arb_address().prop_map(VariableSpecification::Address),
        arb_part().prop_map(VariableSpecification::Description),
        arb_part().prop_map(VariableSpecification::ScatteredAccess),
        Just(VariableSpecification::Invalidated),
    ];
    (variable, option::of(arb_part())).prop_map(|(variable, alternate_access)| VariableEntry {
        variable,
        alternate_access,
    })
}

/// A value of three kinds. The tests of the module `data` use each kind.
fn arb_value() -> impl Strategy<Value = Data<'static>> {
    let value = || {
        prop_oneof![
            arb_integer().prop_map(Data::Integer),
            arb_static(0..=300).prop_map(Data::VisibleString),
        ]
    };
    let structure = vec(value(), 0..4)
        .prop_map(|members| Data::Structure(view(&members, Data::encode, DataList::from_encoded)));
    prop_oneof![2 => value(), 1 => structure]
}

pub(super) fn arb_result() -> impl Strategy<Value = AccessResult<'static>> {
    prop_oneof![
        1 => arb_integer().prop_map(|code| AccessResult::Failure(DataAccessError(code))),
        2 => arb_value().prop_map(AccessResult::Success),
    ]
}

fn arb_variables() -> impl Strategy<Value = VariableList<'static>> {
    vec(arb_entry(), 0..4)
        .prop_map(|entries| view(&entries, VariableEntry::encode, VariableList::from_encoded))
}

fn arb_access() -> impl Strategy<Value = VariableAccess<'static>> {
    prop_oneof![
        arb_variables().prop_map(VariableAccess::Variables),
        arb_name().prop_map(VariableAccess::ListName),
    ]
}

fn arb_results() -> impl Strategy<Value = AccessResults<'static>> {
    vec(arb_result(), 0..5)
        .prop_map(|results| view(&results, AccessResult::encode, AccessResults::from_encoded))
}

/// A request of the module `read_write`.
pub(super) fn arb_access_request() -> impl Strategy<Value = Request<'static>> {
    let read = (any::<bool>(), arb_access()).prop_map(|(specification_with_result, access)| {
        Request::Read(ReadRequest {
            specification_with_result,
            access,
        })
    });
    let data = vec(arb_value(), 0..5)
        .prop_map(|values| view(&values, Data::encode, DataList::from_encoded));
    let write = (arb_access(), data)
        .prop_map(|(access, data)| Request::Write(WriteRequest { access, data }));
    prop_oneof![read, write]
}

/// A response of the module `read_write`.
pub(super) fn arb_access_response() -> impl Strategy<Value = Response<'static>> {
    let read = (option::of(arb_access()), arb_results())
        .prop_map(|(access, results)| Response::Read(ReadResponse { access, results }));
    let result = prop_oneof![
        Just(WriteResult::Success),
        arb_integer().prop_map(|code| WriteResult::Failure(DataAccessError(code))),
    ];
    let write = vec(result, 0..5).prop_map(|results| {
        let results = view(&results, WriteResult::encode, WriteResults::from_encoded);
        Response::Write(WriteResponse { results })
    });
    prop_oneof![read, write]
}

pub(super) fn arb_report() -> impl Strategy<Value = UnconfirmedService<'static>> {
    (arb_access(), arb_results()).prop_map(|(access, results)| {
        UnconfirmedService::InformationReport(InformationReport { access, results })
    })
}

/// A type that holds no other type.
fn arb_flat() -> impl Strategy<Value = Type<'static>> {
    prop_oneof![
        arb_name().prop_map(Type::TypeName),
        Just(Type::Boolean),
        arb_integer().prop_map(Type::BitString),
        arb_unsigned().prop_map(Type::Integer),
        arb_unsigned().prop_map(Type::Unsigned),
        (arb_integer(), arb_integer()).prop_map(|(format_width, exponent_width)| {
            Type::FloatingPoint {
                format_width,
                exponent_width,
            }
        }),
        arb_integer().prop_map(Type::OctetString),
        arb_integer().prop_map(Type::VisibleString),
        Just(Type::GeneralizedTime),
        any::<bool>().prop_map(Type::BinaryTime),
        arb_unsigned().prop_map(Type::Bcd),
        Just(Type::ObjectIdentifier),
        arb_integer().prop_map(Type::MmsString),
        Just(Type::UtcTime),
    ]
}

/// Returns a nested type with the octets of this type. The test does not free them.
fn nested_of(ty: &Type<'_>) -> TypeRef<'static> {
    let octets = written(|w| ty.encode(w)).leak();
    let nested = run(TypeRef::from_encoded, Mode::Tolerant, &LIMITS, octets).0;
    let nested = nested.unwrap();
    assert_eq!(nested.get(), *ty);
    nested
}

/// A type with at most `depth` arrays and structures around another type.
pub(super) fn arb_type(depth: u32) -> impl Strategy<Value = Type<'static>> {
    arb_flat().prop_recursive(depth, 16, 3, |ty| {
        let array = (any::<bool>(), any::<u64>(), ty.clone());
        let component = (option::of(arb_identifier()), ty);
        let structure = (any::<bool>(), vec(component, 0..=3));
        prop_oneof![
            array.prop_map(|(packed, elements, ty)| Type::Array {
                packed,
                elements,
                element: nested_of(&ty),
            }),
            structure.prop_map(|(packed, components)| {
                let items = components.iter();
                let items = items.map(|(name, ty)| Component::new(*name, nested_of(ty)));
                let items: Vec<_> = items.collect();
                let components = view(&items, Component::encode, Components::from_encoded);
                assert!(components.iter().eq(items));
                Type::Structure { packed, components }
            }),
        ]
    })
}

/// An object identifier, as an element.
fn arb_oid() -> impl Strategy<Value = Vec<u8>> {
    let first_two = prop_oneof![(0..2_u64, 0..40_u64), (Just(2), 0..=u64::MAX - 80)];
    (first_two, vec(arb_unsigned(), 0..4)).prop_map(|((root, second), rest)| {
        let arcs = [&[root, second], &rest[..]].concat();
        written(|w| w.oid(Tag::universal(6), &arcs))
    })
}

/// A request of the module `object_services`.
pub(super) fn arb_object_request() -> impl Strategy<Value = Request<'static>> {
    let class = prop_oneof![
        arb_integer().prop_map(ObjectClass::Basic),
        arb_integer().prop_map(ObjectClass::Additional),
    ];
    let scope = prop_oneof![
        Just(Scope::Vmd),
        arb_identifier().prop_map(Scope::Domain),
        Just(Scope::Association),
    ];
    let name_list = (class, scope, option::of(arb_identifier())).prop_map(
        |(object_class, scope, continue_after)| {
            Request::GetNameList(GetNameListRequest {
                object_class,
                scope,
                continue_after,
            })
        },
    );
    let attributes = prop_oneof![
        arb_name().prop_map(AttributesRequest::Name),
        arb_address().prop_map(AttributesRequest::Address),
    ];
    let define = (arb_name(), arb_variables()).prop_map(|(name, variables)| {
        Request::DefineNamedVariableList(DefineListRequest { name, variables })
    });
    let names = vec(arb_name(), 0..4)
        .prop_map(|names| view(&names, ObjectName::encode, ObjectNames::from_encoded));
    let delete = (
        arb_integer(),
        option::of(names),
        option::of(arb_identifier()),
    )
        .prop_map(|(scope, names, domain)| {
            Request::DeleteNamedVariableList(DeleteListRequest {
                scope,
                names,
                domain,
            })
        });
    prop_oneof![
        name_list,
        Just(Request::Identify),
        attributes.prop_map(Request::GetVariableAccessAttributes),
        define,
        arb_name().prop_map(Request::GetNamedVariableListAttributes),
        delete,
    ]
}

/// A response of the module `object_services`.
pub(super) fn arb_object_response() -> impl Strategy<Value = Response<'static>> {
    let names = vec(arb_identifier(), 0..4)
        .prop_map(|names| view(&names, Identifier::encode, Identifiers::from_encoded));
    let name_list = (names, any::<bool>()).prop_map(|(identifiers, more_follows)| {
        Response::GetNameList(GetNameListResponse {
            identifiers,
            more_follows,
        })
    });
    let text = || arb_static(0..=300);
    let syntaxes = vec(arb_oid(), 0..4).prop_map(|oids| {
        let content = oids.concat().leak();
        run(Oids::from_encoded, Mode::Strict, &LIMITS, content)
            .0
            .unwrap()
    });
    let identify = (text(), text(), text(), option::of(syntaxes)).prop_map(
        |(vendor, model, revision, abstract_syntaxes)| {
            Response::Identify(IdentifyResponse {
                vendor,
                model,
                revision,
                abstract_syntaxes,
            })
        },
    );
    let attributes = (any::<bool>(), option::of(arb_address()), arb_type(2)).prop_map(
        |(mms_deletable, address, type_specification)| {
            Response::GetVariableAccessAttributes(AttributesResponse {
                mms_deletable,
                address,
                type_specification,
            })
        },
    );
    let list_attributes =
        (any::<bool>(), arb_variables()).prop_map(|(mms_deletable, variables)| {
            Response::GetNamedVariableListAttributes(ListAttributesResponse {
                mms_deletable,
                variables,
            })
        });
    let delete = (arb_unsigned(), arb_unsigned()).prop_map(|(matched, deleted)| {
        Response::DeleteNamedVariableList(DeleteListResponse { matched, deleted })
    });
    prop_oneof![
        name_list,
        identify,
        attributes,
        Just(Response::DefineNamedVariableList),
        list_attributes,
        delete,
    ]
}

pub(super) fn arb_event() -> impl Strategy<Value = UnconfirmedService<'static>> {
    let condition = prop_oneof![
        arb_name().prop_map(EventCondition::Name),
        arb_name().prop_map(EventCondition::WrappedName),
        Just(EventCondition::Undefined),
    ];
    let time = prop_oneof![
        (any::<u32>(), option::of(any::<u16>())).prop_map(|(milliseconds, days)| {
            EventTime::TimeOfDay(BinaryTime { milliseconds, days })
        }),
        arb_unsigned().prop_map(EventTime::SequenceNumber),
        Just(EventTime::Undefined),
    ];
    let required = (arb_name(), condition, arb_unsigned(), time);
    let options = (
        option::of(arb_integer()),
        any::<bool>(),
        option::of(arb_integer()),
        option::of(arb_part()),
    );
    (required, options).prop_map(|(required, options)| {
        let (enrollment, condition, severity, transition_time) = required;
        let (current_state, notification_lost, alarm_acknowledgment_rule, action_result) = options;
        UnconfirmedService::EventNotification(EventNotification {
            enrollment,
            condition,
            severity,
            current_state,
            transition_time,
            notification_lost,
            alarm_acknowledgment_rule,
            action_result,
        })
    })
}

pub(super) fn arb_error() -> impl Strategy<Value = ServiceError<'static>> {
    let options = (
        option::of(arb_integer()),
        option::of(arb_static(0..=300)),
        option::of(arb_part()),
    );
    (0..=12_u32, arb_integer(), options).prop_map(|(class, code, options)| {
        let (additional_code, additional_description, service_specific) = options;
        ServiceError {
            class,
            code,
            additional_code,
            additional_description,
            service_specific,
        }
    })
}

pub(super) fn arb_reject() -> impl Strategy<Value = Reject> {
    (option::of(any::<u32>()), 1..=11_u32, arb_integer()).prop_map(
        |(original_invoke_id, category, code)| Reject {
            original_invoke_id,
            category,
            code,
        },
    )
}

pub(super) fn arb_initiate() -> impl Strategy<Value = Initiate<'static>> {
    let options = (option::of(arb_integer()), option::of(arb_integer()));
    let integers = (arb_integer(), arb_integer(), arb_integer());
    (options, integers, arb_bits(), arb_bits()).prop_map(
        |(options, integers, parameter_cbb, services_supported)| {
            let (local_detail, nesting_level) = options;
            let (max_outstanding_calling, max_outstanding_called, version) = integers;
            Initiate {
                local_detail,
                max_outstanding_calling,
                max_outstanding_called,
                nesting_level,
                version,
                parameter_cbb,
                services_supported,
            }
        },
    )
}
