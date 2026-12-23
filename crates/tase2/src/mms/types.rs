// SPDX-License-Identifier: GPL-3.0-or-later

//! The types of variables.
//!
//! A server describes the type of a variable with a type specification. The type of a structure or
//! an array holds other types:
//!
//! ```
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::mms::types::{TypeRef, TypeSpecification};
//!
//! // An array of three integers with 16 bits.
//! let octets = [0xA1, 0x08, 0x81, 0x01, 0x03, 0xA2, 0x03, 0x85, 0x01, 0x10];
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! let array = TypeRef::from_encoded(&octets, &mut ctx)?;
//! let TypeSpecification::Array { elements, element, .. } = array.get() else {
//!     return Err("the type is not an array".into());
//! };
//! assert_eq!((elements, element.get()), (3, TypeSpecification::Integer(16)));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::name::{Identifier, ObjectName, decode_explicit_name, decode_identifier};
use super::{
    SEQUENCE, count_items, decode_null, decoded_items, error, only_element, read_required,
    skip_unknown_fields,
};
use crate::ber::fields::{Layout, Unknown, read_fields};
use crate::ber::{Budget, Reader, Tag, Tlv, Writer, decode_bool, decode_integer, decode_unsigned};
use crate::dialect::DecodeCtx;
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};

const TYPE_NAME: Tag = Tag::context(0).constructed();
const ARRAY: Tag = Tag::context(1).constructed();
const STRUCTURE: Tag = Tag::context(2).constructed();
const BOOLEAN: Tag = Tag::context(3);
const BIT_STRING: Tag = Tag::context(4);
const INTEGER: Tag = Tag::context(5);
const UNSIGNED: Tag = Tag::context(6);
const FLOATING_POINT: Tag = Tag::context(7).constructed();
const OCTET_STRING: Tag = Tag::context(9);
const VISIBLE_STRING: Tag = Tag::context(10);
const GENERALIZED_TIME: Tag = Tag::context(11);
const BINARY_TIME: Tag = Tag::context(12);
const BCD: Tag = Tag::context(13);
const OBJECT_IDENTIFIER: Tag = Tag::context(15);
const MMS_STRING: Tag = Tag::context(16);
const UTC_TIME: Tag = Tag::context(17);

/// The tag of each width of a floating-point type, which has no context tag.
const WIDTH: Tag = Tag::universal(2);

/// The first field of an array and of a structure.
const PACKED: Tag = Tag::context(0);

// The other fields of an array.
const ELEMENTS: Tag = Tag::context(1);
const ELEMENT_TYPE: Tag = Tag::context(2).constructed();

/// The second field of a structure.
const COMPONENTS: Tag = Tag::context(1).constructed();

// The fields of a component.
const COMPONENT_NAME: Tag = Tag::context(0);
const COMPONENT_TYPE: Tag = Tag::context(1).constructed();

const ARRAY_FIELDS: Layout<3> = layout([PACKED, ELEMENTS, ELEMENT_TYPE]);
const STRUCTURE_FIELDS: Layout<2> = layout([PACKED, COMPONENTS]);
const COMPONENT_FIELDS: Layout<2> = layout([COMPONENT_NAME, COMPONENT_TYPE]);

const fn layout<const N: usize>(read: [Tag; N]) -> Layout<N> {
    Layout {
        layer: Layer::Mms,
        read,
        skip: &[],
        ordered: true,
        unknown: Unknown::Tolerate,
    }
}

/// The type of a variable, or the name of a type.
///
/// The number in each description is the octet of the tag, in hexadecimal.
///
/// Many types have a size. The decoder gives the number of the PDU, and it does not interpret it.
/// Only one source gives the meaning:
///
/// - The unit is a bit for a bit string, an integer, and an unsigned integer. It is an octet for an
///   octet string.
/// - The size of a visible string is its maximum length.
/// - If a size is negative, the length of the value can vary, up to that number without its sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TypeSpecification<'a> {
    /// The name of a type (`A0`).
    TypeName(ObjectName<'a>),
    /// A list of elements with the same type (`A1`).
    Array {
        /// Is `true` if the array is packed. The encoder omits the default value `false`.
        packed: bool,
        /// The number of elements.
        elements: u64,
        /// The type of each element.
        element: TypeRef<'a>,
    },
    /// A list of components, which can have different types (`A2`).
    Structure {
        /// Is `true` if the structure is packed. The encoder omits the default value `false`.
        packed: bool,
        /// The names and the types of the components.
        components: Components<'a>,
    },
    /// A boolean (`83`).
    Boolean,
    /// A bit string, with its size (`84`).
    BitString(i64),
    /// A signed integer, with its size (`85`).
    Integer(u64),
    /// An integer that cannot be negative, with its size (`86`).
    Unsigned(u64),
    /// A floating-point value (`A7`). One source does not have this type.
    FloatingPoint {
        /// The number of bits of the value: the sign, the exponent, and the fraction.
        format_width: i64,
        /// The number of bits of the exponent.
        exponent_width: i64,
    },
    /// A series of octets, with its size (`89`).
    OctetString(i64),
    /// A string of visible characters, with its size (`8A`).
    VisibleString(i64),
    /// A time as the text of the ASN.1 type `GeneralizedTime` (`8B`).
    GeneralizedTime,
    /// A time of day (`8C`). Only one source gives the meaning: `true` is a time with a date, and
    /// `false` is a time without one.
    BinaryTime(bool),
    /// A binary-coded decimal number, with its size (`8D`).
    Bcd(u64),
    /// An object identifier (`8F`).
    ObjectIdentifier,
    /// A string of UTF-8 or visible characters, with its size (`90`). The sources disagree on the
    /// form of this type, and the decoder accepts the primitive form only.
    MmsString(i64),
    /// A time in UTC (`91`), which IEC 61850 adds to MMS.
    UtcTime,
}

/// A type inside another type.
///
/// It borrows the encoded type, which a decoder examined. Two of them are equal only if they have
/// the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TypeRef<'a> {
    element: &'a [u8],
}

impl<'a> TypeRef<'a> {
    /// Returns the type.
    #[must_use]
    pub fn get(&self) -> TypeSpecification<'a> {
        let ty = decoded_items(self.element, decode_type).next();
        // A decoder examined the octets, so there is always a type and never this default.
        ty.unwrap_or(TypeSpecification::Boolean)
    }

    /// Makes a nested type from exactly one encoded type, and examines it as the decoder does.
    ///
    /// [`TypeSpecification::encode`] writes a type. For [`Limits::max_ber_depth`], the type has the
    /// depth 1.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `element`.
    ///
    /// [`Limits::max_ber_depth`]: crate::limits::Limits::max_ber_depth
    pub fn from_encoded(element: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        let mut reader = Reader::new(element, &budget);
        let tlv = reader.read()?;
        decode_type(&tlv, &reader, ctx)?;
        if !reader.is_empty() {
            return Err(error(DecodeErrorKind::InvalidLength, reader.offset()));
        }
        Ok(Self { element })
    }
}

/// The components of a structure type.
///
/// The list borrows the encoded components, and a decoder examined each one. Two lists are equal
/// only if they have the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Components<'a> {
    content: &'a [u8],
    len: usize,
}

impl<'a> Components<'a> {
    /// Makes a list from encoded components, one after the other, and examines each one.
    ///
    /// [`Component::encode`] writes a component. For [`Limits::max_ber_depth`], each component of
    /// the list has the depth 1.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `content`.
    ///
    /// [`Limits::max_ber_depth`]: crate::limits::Limits::max_ber_depth
    pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        Self::examine(content, Reader::new(content, &budget), ctx)
    }

    /// Examines and counts the components that `items` gives. `content` holds the same components.
    fn examine(
        content: &'a [u8],
        items: Reader<'a, '_>,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, DecodeError> {
        let len = count_items(items, ctx, decode_component)?;
        Ok(Self { content, len })
    }

    /// Returns the components, in the order of the PDU.
    pub fn iter(&self) -> impl Iterator<Item = Component<'a>> + use<'a> {
        decoded_items(self.content, decode_component)
    }

    /// Returns the count of components, without the components of a nested structure.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the list has no component.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the encoded components.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.content
    }
}

/// A component of a structure type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Component<'a> {
    /// The name.
    pub name: Option<Identifier<'a>>,
    /// The type.
    pub ty: TypeRef<'a>,
}

impl<'a> Component<'a> {
    /// Makes a component from its fields.
    #[must_use]
    pub const fn new(name: Option<Identifier<'a>>, ty: TypeRef<'a>) -> Self {
        Self { name, ty }
    }

    /// Writes the component in front of the octets that the writer holds.
    ///
    /// The function applies no rule to the name, and a decoder can reject the result.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.all_or_none(|w| {
            let start = w.mark();
            w.octets(COMPONENT_TYPE, self.ty.element)?;
            if let Some(name) = self.name {
                w.octets(COMPONENT_NAME, name.as_bytes())?;
            }
            w.wrap(SEQUENCE, start)
        })
    }
}

impl TypeSpecification<'_> {
    /// Writes the type in front of the octets that the writer holds.
    ///
    /// The function writes a definite length, and an integer in its shortest form. It does not
    /// change the octets of a nested type or of the components of a structure.
    ///
    /// The function does not examine the type. A decoder can reject the result, for example if the
    /// type is nested too deep.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::TypeName(name) => name.encode_explicit(TYPE_NAME, w),
            Self::Array {
                packed,
                elements,
                element,
            } => w.all_or_none(|w| {
                let start = w.mark();
                w.octets(ELEMENT_TYPE, element.element)?;
                w.unsigned(ELEMENTS, *elements)?;
                encode_packed(w, *packed)?;
                w.wrap(ARRAY, start)
            }),
            Self::Structure { packed, components } => w.all_or_none(|w| {
                let start = w.mark();
                w.octets(COMPONENTS, components.content)?;
                encode_packed(w, *packed)?;
                w.wrap(STRUCTURE, start)
            }),
            Self::Boolean => w.null(BOOLEAN),
            Self::BitString(size) => w.integer(BIT_STRING, *size),
            Self::Integer(size) => w.unsigned(INTEGER, *size),
            Self::Unsigned(size) => w.unsigned(UNSIGNED, *size),
            Self::FloatingPoint {
                format_width,
                exponent_width,
            } => w.all_or_none(|w| {
                let start = w.mark();
                w.integer(WIDTH, *exponent_width)?;
                w.integer(WIDTH, *format_width)?;
                w.wrap(FLOATING_POINT, start)
            }),
            Self::OctetString(size) => w.integer(OCTET_STRING, *size),
            Self::VisibleString(size) => w.integer(VISIBLE_STRING, *size),
            Self::GeneralizedTime => w.null(GENERALIZED_TIME),
            Self::BinaryTime(has_date) => w.boolean(BINARY_TIME, *has_date),
            Self::Bcd(size) => w.unsigned(BCD, *size),
            Self::ObjectIdentifier => w.null(OBJECT_IDENTIFIER),
            Self::MmsString(size) => w.integer(MMS_STRING, *size),
            Self::UtcTime => w.null(UTC_TIME),
        }
    }
}

/// Writes the field `packed`, or nothing for its default value.
fn encode_packed(w: &mut Writer<'_>, packed: bool) -> Result<(), EncodeError> {
    if packed {
        w.boolean(PACKED, packed)?;
    }
    Ok(())
}

/// Decodes a type. `parent` is the reader that returned `tlv`.
///
/// The recursion is not deeper than `parent` permits, because a nested type is at least two levels
/// deeper than the type around it.
pub(crate) fn decode_type<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<TypeSpecification<'a>, DecodeError> {
    let content = tlv.content;
    let ty = match tlv.tag {
        TYPE_NAME => {
            return decode_explicit_name(tlv, parent, ctx).map(TypeSpecification::TypeName);
        }
        ARRAY => return decode_array(tlv, parent, ctx),
        STRUCTURE => return decode_structure(tlv, parent, ctx),
        BOOLEAN => decode_null(content).map(|()| TypeSpecification::Boolean),
        BIT_STRING => decode_integer(content).map(TypeSpecification::BitString),
        INTEGER => decode_unsigned(content).map(TypeSpecification::Integer),
        UNSIGNED => decode_unsigned(content).map(TypeSpecification::Unsigned),
        FLOATING_POINT => return decode_floating_point(tlv, parent, ctx),
        OCTET_STRING => decode_integer(content).map(TypeSpecification::OctetString),
        VISIBLE_STRING => decode_integer(content).map(TypeSpecification::VisibleString),
        GENERALIZED_TIME => decode_null(content).map(|()| TypeSpecification::GeneralizedTime),
        BINARY_TIME => decode_bool(content).map(TypeSpecification::BinaryTime),
        BCD => decode_unsigned(content).map(TypeSpecification::Bcd),
        OBJECT_IDENTIFIER => decode_null(content).map(|()| TypeSpecification::ObjectIdentifier),
        MMS_STRING => decode_integer(content).map(TypeSpecification::MmsString),
        UTC_TIME => decode_null(content).map(|()| TypeSpecification::UtcTime),
        _ => Err(DecodeErrorKind::InvalidTag),
    };
    ty.map_err(|kind| error(kind, tlv.offset))
}

fn decode_array<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<TypeSpecification<'a>, DecodeError> {
    let missing = error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [packed, elements, element] = read_fields(&mut fields, &ARRAY_FIELDS, ctx)?;
    let (elements, element) = elements.zip(element).ok_or(missing)?;
    Ok(TypeSpecification::Array {
        packed: decode_packed(packed)?,
        elements: decode_unsigned(elements.content).map_err(|kind| error(kind, elements.offset))?,
        element: decode_nested(&element, &fields, ctx)?,
    })
}

fn decode_structure<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<TypeSpecification<'a>, DecodeError> {
    let missing = error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [packed, components] = read_fields(&mut fields, &STRUCTURE_FIELDS, ctx)?;
    let components = components.ok_or(missing)?;
    Ok(TypeSpecification::Structure {
        packed: decode_packed(packed)?,
        components: Components::examine(components.content, fields.enter(&components)?, ctx)?,
    })
}

fn decode_component<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Component<'a>, DecodeError> {
    if tlv.tag != SEQUENCE {
        return Err(error(DecodeErrorKind::InvalidTag, tlv.offset));
    }
    let missing = error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [name, ty] = read_fields(&mut fields, &COMPONENT_FIELDS, ctx)?;
    let ty = ty.ok_or(missing)?;
    Ok(Component {
        name: name.map(|name| decode_identifier(&name, ctx)).transpose()?,
        ty: decode_nested(&ty, &fields, ctx)?,
    })
}

fn decode_floating_point<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<TypeSpecification<'a>, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    let mut width = || {
        let width = read_required(&mut fields, tlv, WIDTH)?;
        decode_integer(width.content).map_err(|kind| error(kind, width.offset))
    };
    let (format_width, exponent_width) = (width()?, width()?);
    skip_unknown_fields(&mut fields, ctx)?;
    Ok(TypeSpecification::FloatingPoint {
        format_width,
        exponent_width,
    })
}

/// Decodes the field `packed`, whose default value is `false`.
fn decode_packed(field: Option<Tlv<'_>>) -> Result<bool, DecodeError> {
    field.map_or(Ok(false), |field| {
        decode_bool(field.content).map_err(|kind| error(kind, field.offset))
    })
}

/// Examines the type inside `tlv`, which has an explicit tag.
fn decode_nested<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<TypeRef<'a>, DecodeError> {
    let (ty, content) = only_element(tlv, parent)?;
    decode_type(&ty, &content, ctx)?;
    Ok(TypeRef {
        element: tlv.content,
    })
}

#[cfg(test)]
mod tests {
    use std::iter;

    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::TypeSpecification as Type;
    use super::*;
    use crate::dialect::{Deviation, Mode};
    use crate::mms::testutil::{
        LIMITS, MODES, arb_identifier, arb_name, assert_all_or_none, assert_ber_limits,
        assert_both, assert_deviations, ber_error, check_modes, decode_first, domain_specific,
        element, for_each_change, id, run, tags_except, unknown_field, written,
    };
    use crate::testdata::hex;

    type Outcome<'a> = Result<TypeSpecification<'a>, DecodeError>;

    const ORDER: Deviation = Deviation::FieldOrder { layer: Layer::Mms };

    const NO_COMPONENTS: Components<'_> = Components {
        content: &[],
        len: 0,
    };

    fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<'a> {
        decode_first(decode_type, input, ctx)
    }

    fn wrong(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(error(kind, offset))
    }

    const fn array(packed: bool, elements: u64, element: &[u8]) -> Type<'_> {
        Type::Array {
            packed,
            elements,
            element: TypeRef { element },
        }
    }

    const fn structure(packed: bool, components: Components<'_>) -> Type<'_> {
        Type::Structure { packed, components }
    }

    const fn float(format_width: i64, exponent_width: i64) -> Type<'static> {
        Type::FloatingPoint {
            format_width,
            exponent_width,
        }
    }

    /// Returns one or more types for each row of the table of note 20, section 7, with the octets.
    fn kinds() -> [(&'static [u8], Type<'static>); 24] {
        let vmd_specific = ObjectName::VmdSpecific(id(b"A"));
        let components = Components {
            content: &hex!("3007800141a10283003004a1028b00"),
            len: 2,
        };
        [
            (&hex!("a003800141"), Type::TypeName(vmd_specific)),
            (
                &hex!("a00ba1091a04544553541a0141"),
                Type::TypeName(domain_specific(b"TEST", b"A")),
            ),
            (
                &hex!("a108810103a203850110"),
                array(false, 3, &[0x85, 0x01, 0x10]),
            ),
            (
                &hex!("a10b8001ff81020100a2028300"),
                array(true, 256, &[0x83, 0x00]),
            ),
            (
                &hex!("a211a10f3007800141a10283003004a1028b00"),
                structure(false, components),
            ),
            (&hex!("a2058001ffa100"), structure(true, NO_COMPONENTS)),
            (&hex!("8300"), Type::Boolean),
            (&hex!("840108"), Type::BitString(8)),
            (&hex!("8401f8"), Type::BitString(-8)),
            (&hex!("850120"), Type::Integer(32)),
            (&hex!("86020080"), Type::Unsigned(128)),
            (&hex!("a706020120020108"), float(32, 8)),
            (&hex!("a70602014002010b"), float(64, 11)),
            (&hex!("890140"), Type::OctetString(64)),
            (&hex!("8901c0"), Type::OctetString(-64)),
            (&hex!("8a0120"), Type::VisibleString(32)),
            (&hex!("8a02ff7f"), Type::VisibleString(-129)),
            (&hex!("8b00"), Type::GeneralizedTime),
            (&hex!("8c01ff"), Type::BinaryTime(true)),
            (&hex!("8c0100"), Type::BinaryTime(false)),
            (&hex!("8d0104"), Type::Bcd(4)),
            (&hex!("8f00"), Type::ObjectIdentifier),
            (&hex!("9002ff01"), Type::MmsString(-255)),
            (&hex!("9100"), Type::UtcTime),
        ]
    }

    #[test]
    fn decodes_each_kind_of_type() {
        for (octets, ty) in kinds() {
            assert_both(decode, octets, &Ok(ty));
            assert_eq!(written(|w| ty.encode(w)), octets);
        }
    }

    #[test]
    fn accepts_the_encodings_of_real_peers() {
        // A boolean with another octet, and integers that are not in the shortest form.
        assert_both(decode, &hex!("8c0105"), &Ok(Type::BinaryTime(true)));
        assert_both(decode, &hex!("85020020"), &Ok(Type::Integer(32)));
        assert_both(decode, &hex!("8a03ffffff"), &Ok(Type::VisibleString(-1)));
        // The field `packed` has its default value, which the encoder omits.
        let input = hex!("a10a800100810103a2028300");
        let ty = array(false, 3, &[0x83, 0x00]);
        assert_both(decode, &input, &Ok(ty));
        assert_eq!(written(|w| ty.encode(w)), hex!("a107810103a2028300"));
        // A structure around an array of booleans. Each length is indefinite.
        let input = hex!("a280a1803080800141a180a180810103a2808300000000000000000000000000");
        let result = run(decode, Mode::Strict, &LIMITS, &input).0;
        let Ok(Type::Structure { components, .. }) = result else {
            panic!("not a structure: {result:?}")
        };
        let [component] = components.iter().collect::<Vec<_>>().try_into().unwrap();
        assert_eq!(component.name, Some(id(b"A")));
        assert_eq!(component.ty.get(), array(false, 3, &[0x83, 0x00]));
    }

    #[test]
    fn a_structure_type_gives_its_components() {
        // The component `B` is a packed structure with one component, which has no name.
        let input = hex!("a220a11e3007800141a10283003013800142a10ea20c8001ffa1073005a103850108");
        for mode in MODES {
            let (result, _) = run(decode, mode, &LIMITS, &input);
            let Ok(Type::Structure { packed, components }) = result else {
                panic!("not a structure: {result:?}")
            };
            assert_eq!((packed, components.len()), (false, 2));
            assert_eq!(components.as_bytes(), &input[4..]);
            let [first, second] = components.iter().collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(
                (first.name, first.ty.get()),
                (Some(id(b"A")), Type::Boolean)
            );
            assert_eq!(second.name, Some(id(b"B")));
            let Type::Structure { packed, components } = second.ty.get() else {
                panic!("not a structure: {second:?}")
            };
            assert_eq!((packed, components.len()), (true, 1));
            let [inner] = components.iter().collect::<Vec<_>>().try_into().unwrap();
            assert_eq!((inner.name, inner.ty.get()), (None, Type::Integer(8)));
        }
    }

    #[test]
    fn a_tag_that_is_not_a_kind_of_type_is_an_error() {
        let kinds = kinds().map(|(octets, _)| octets[0]);
        assert!(!kinds.contains(&0x88) && !kinds.contains(&0x87));
        for tag in tags_except(&kinds) {
            let expected = wrong(DecodeErrorKind::InvalidTag, 0);
            assert_both(decode, &[tag, 0x00], &expected);
            let input = [0xA1, 0x07, 0x81, 0x01, 0x01, 0xA2, 0x02, tag, 0x00];
            let expected = wrong(DecodeErrorKind::InvalidTag, 7);
            assert_both(decode, &input, &expected);
        }
        // A component has the universal tag of a sequence.
        for tag in tags_except(&[0x30]) {
            let input = [0xA2, 0x08, 0xA1, 0x06, tag, 0x04, 0xA1, 0x02, 0x83, 0x00];
            let expected = wrong(DecodeErrorKind::InvalidTag, 4);
            assert_both(decode, &input, &expected);
        }
    }

    #[test]
    fn rejects_wrong_lengths_and_values() {
        let length = DecodeErrorKind::InvalidLength;
        let value = DecodeErrorKind::InvalidValue;
        let tag = DecodeErrorKind::InvalidTag;
        let cases: [(&[u8], DecodeErrorKind, usize); 27] = [
            // A type with no size has no content.
            (&hex!("830100"), length, 0),
            (&hex!("8b0100"), length, 0),
            (&hex!("8f0100"), length, 0),
            (&hex!("910100"), length, 0),
            (&hex!("8400"), value, 0),
            (&hex!("8500"), value, 0),
            (&hex!("8600"), value, 0),
            (&hex!("8900"), value, 0),
            (&hex!("8a00"), value, 0),
            (&hex!("8c00"), value, 0),
            (&hex!("8c020000"), value, 0),
            (&hex!("8d00"), value, 0),
            (&hex!("9000"), value, 0),
            // These sizes cannot be negative.
            (&hex!("8501ff"), value, 0),
            (&hex!("8601ff"), value, 0),
            (&hex!("8d01ff"), value, 0),
            (&hex!("a1078101ffa2028300"), value, 2),
            // The two widths have the universal tag of an integer.
            (&hex!("a706800120020108"), tag, 2),
            (&hex!("a706020120800108"), tag, 5),
            (&hex!("a7050200020108"), value, 2),
            (&hex!("a7050201200200"), value, 5),
            // The field `packed` is a boolean with one octet.
            (&hex!("a1098000810101a2028300"), value, 2),
            (&hex!("a2048000a100"), value, 2),
            // A field of an array and of a component in the other form.
            (&hex!("a10781010182028300"), tag, 5),
            (&hex!("a208a1063004a0028300"), tag, 6),
            // The name of a component has no octet, and a type name has a wrong tag.
            (&hex!("a20aa10830068000a1028300"), value, 6),
            (&hex!("a0021a00"), tag, 2),
        ];
        for (input, kind, offset) in cases {
            assert_both(decode, input, &wrong(kind, offset));
        }
        // The reader finds these errors.
        for (input, offset) in [
            (&[][..], 0),
            (&hex!("840208"), 0),
            (&hex!("a107810101a2028301"), 7),
            (&hex!("a208a1063004a1038300"), 6),
            (&hex!("a70402012002"), 5),
        ] {
            let expected = Err(ber_error(DecodeErrorKind::Truncated, offset));
            assert_both(decode, input, &expected);
        }
    }

    #[test]
    fn an_unknown_field_follows_the_two_modes() {
        let one = |content| structure(false, Components { content, len: 1 });
        let component = &hex!("3007a1028300820100");
        let cases: [(&[u8], u32, usize, Type<'_>); 5] = [
            (
                &hex!("a10a810103a2028300830100"),
                3,
                9,
                array(false, 3, &[0x83, 0x00]),
            ),
            // A structure with the unknown field at its start.
            (
                &hex!("a20b820100a1063004a1028300"),
                2,
                2,
                one(&hex!("3004a1028300")),
            ),
            (&hex!("a20ba1093007a1028300820100"), 2, 10, one(component)),
            // A third integer, and a context field with the number 5.
            (&hex!("a709020120020108020100"), 2, 8, float(32, 8)),
            (&hex!("a708020120020108a500"), 5, 8, float(32, 8)),
        ];
        for (input, tag, offset, ty) in cases {
            assert_deviations(decode, input, &[(unknown_field(tag), offset)], &Ok(ty));
        }
        // The view of the components also skips the unknown field.
        let components = Components {
            content: component,
            len: 1,
        };
        let boolean = TypeRef {
            element: &[0x83, 0x00],
        };
        assert!(components.iter().eq([Component::new(None, boolean)]));
    }

    #[test]
    fn a_field_in_the_wrong_order_follows_the_two_modes() {
        let component = &hex!("3007a1028300800141");
        let components = Components {
            content: component,
            len: 1,
        };
        for (input, offset, ty) in [
            (
                &hex!("a107a2028300810103")[..],
                6,
                array(false, 3, &[0x83, 0x00]),
            ),
            (&hex!("a205a1008001ff"), 4, structure(true, NO_COMPONENTS)),
            (
                &hex!("a20ba1093007a1028300800141"),
                10,
                structure(false, components),
            ),
        ] {
            assert_deviations(decode, input, &[(ORDER, offset)], &Ok(ty));
        }
        let names: Vec<_> = components.iter().map(|component| component.name).collect();
        assert_eq!(names, [Some(id(b"A"))]);
    }

    #[test]
    fn a_repeated_field_is_an_error() {
        for (input, offset) in [
            (&hex!("a10a810103810103a2028300")[..], 5),
            (&hex!("a10b810103a2028300a2028300"), 9),
            (&hex!("a208800100800100a100"), 5),
            (&hex!("a204a100a100"), 4),
            (&hex!("a20ea10c300a800141800141a1028300"), 9),
            (&hex!("a20ca10a3008a1028300a1028300"), 10),
        ] {
            let expected = wrong(DecodeErrorKind::InvalidValue, offset);
            assert_deviations(decode, input, &[(ORDER, offset)], &expected);
        }
    }

    #[test]
    fn a_missing_field_is_an_error() {
        let cases: [(u8, &[u8], usize); 8] = [
            // An array with no field, with no element type, and with no number of elements.
            (0xA1, &[], 0),
            (0xA1, &hex!("810103"), 0),
            (0xA1, &hex!("a2028300"), 0),
            // A structure with no components.
            (0xA2, &[], 0),
            (0xA2, &hex!("8001ff"), 0),
            // A component with no type.
            (0xA2, &hex!("a1053003800141"), 4),
            // A floating-point type with no width, and with one.
            (0xA7, &[], 0),
            (0xA7, &hex!("020120"), 0),
        ];
        for (tag, fields, offset) in cases {
            let definite = element(tag, fields);
            let indefinite = [&[tag, 0x80], fields, &[0x00, 0x00]].concat();
            for input in [definite, indefinite] {
                let expected = wrong(DecodeErrorKind::InvalidValue, offset);
                assert_both(decode, &input, &expected);
            }
        }
    }

    #[test]
    fn an_explicit_tag_holds_exactly_one_element() {
        // The type name, the type of an element, and the type of a component.
        for (input, offset) in [
            (&hex!("a000")[..], 0),
            (&hex!("a006800141800142"), 0),
            (&hex!("a105810101a200"), 5),
            (&hex!("a109810101a20483008300"), 5),
            (&hex!("a206a1043002a100"), 6),
            (&hex!("a20aa1083006a10483008300"), 6),
        ] {
            let expected = wrong(DecodeErrorKind::InvalidValue, offset);
            assert_both(decode, input, &expected);
        }
    }

    #[test]
    fn the_names_follow_the_rule_of_an_identifier() {
        let dot = Deviation::MmsIdentifierCharacter { octet: b'.' };
        let ty = Type::TypeName(ObjectName::VmdSpecific(id(b"A.")));
        assert_deviations(decode, &hex!("a0048002412e"), &[(dot, 2)], &Ok(ty));
        let input = hex!("a20ca10a30088002412ea1028300");
        let components = Components {
            content: &input[4..],
            len: 1,
        };
        let ty = structure(false, components);
        assert_deviations(decode, &input, &[(dot, 6)], &Ok(ty));
    }

    /// Nested structures around a boolean. Each one has one component, which has no name.
    fn nested_definite(levels: usize) -> Vec<u8> {
        written(|w| {
            let start = w.mark();
            w.null(Tag::context(3))?;
            let tags = [0xA1, 0x30, 0xA1, 0xA2].map(|octet| Tag::decode(&[octet]).unwrap().0);
            (0..levels).try_for_each(|_| tags.iter().try_for_each(|tag| w.wrap(*tag, start)))
        })
    }

    /// The same structures with indefinite lengths.
    fn nested_indefinite(levels: usize) -> Vec<u8> {
        let start = [0xA2, 0x80, 0xA1, 0x80, 0x30, 0x80, 0xA1, 0x80].repeat(levels);
        [&start[..], &[0x83, 0x00], &[0x00; 8].repeat(levels)].concat()
    }

    /// Returns the type of the first component of a structure.
    fn first_component<'a>(ty: &Type<'a>) -> Option<Type<'a>> {
        let Type::Structure { components, .. } = ty else {
            assert_eq!(*ty, Type::Boolean);
            return None;
        };
        components.iter().next().map(|component| component.ty.get())
    }

    /// Returns the number of types on the path from a type to the boolean inside it.
    fn levels_of(ty: Type<'_>) -> usize {
        iter::successors(Some(ty), first_component).count()
    }

    #[test]
    fn a_type_over_the_ber_depth_is_an_error() {
        let largest = LIMITS.with_max_ber_depth(u8::MAX);
        for nested in [nested_definite, nested_indefinite] {
            for mode in MODES {
                // Each structure has four BER levels, and the boolean has one more.
                for (limits, levels) in [(LIMITS, 7), (largest, 63)] {
                    let input = nested(levels);
                    let ty = run(decode, mode, &limits, &input).0.unwrap();
                    assert_eq!(levels_of(ty), levels + 1);
                    for levels in [levels + 1, 4_000] {
                        let error = run(decode, mode, &limits, &nested(levels)).0.err().unwrap();
                        assert_eq!(error.kind, DecodeErrorKind::DepthExceeded);
                        assert_eq!(error.layer, Layer::Ber);
                    }
                }
                // The headers of eight structures have two octets for each level.
                let expected = Err(ber_error(DecodeErrorKind::DepthExceeded, 64));
                assert_eq!(run(decode, mode, &LIMITS, &nested(8)).0, expected);
            }
        }
        // The depth limit of data does not apply to a type.
        let limits = LIMITS.with_max_mms_data_depth(0);
        let input = nested_definite(7);
        assert!(run(decode, Mode::Strict, &limits, &input).0.is_ok());
    }

    #[test]
    fn nested_arrays_have_the_same_depth_limit() {
        // Each array has two BER levels, and the boolean has one more.
        let nested = |levels| {
            let start = hex!("a180810101a280").repeat(levels);
            [&start[..], &[0x83, 0x00], &[0x00; 4].repeat(levels)].concat()
        };
        let largest = LIMITS.with_max_ber_depth(u8::MAX);
        for (limits, passes, fails) in [(LIMITS, 15, 16), (largest, 127, 128)] {
            for mode in MODES {
                assert!(run(decode, mode, &limits, &nested(passes)).0.is_ok());
                for levels in [fails, 10_000] {
                    let error = run(decode, mode, &limits, &nested(levels)).0.err().unwrap();
                    assert_eq!(error.kind, DecodeErrorKind::DepthExceeded);
                }
            }
        }
    }

    #[test]
    fn a_nested_type_has_exactly_one_encoded_type() {
        for (octets, ty) in kinds() {
            let nested = TypeRef { element: octets };
            assert_both(TypeRef::from_encoded, octets, &Ok(nested));
            assert_eq!(nested.get(), ty);

            for cut in 0..octets.len() {
                let expected = Err(ber_error(DecodeErrorKind::Truncated, 0));
                assert_both(TypeRef::from_encoded, &octets[..cut], &expected);
            }
            for rest in [&[0x83, 0x00][..], &[0x00], &[0xFF]] {
                let input = [octets, rest].concat();
                let expected = Err(error(DecodeErrorKind::InvalidLength, octets.len()));
                assert_both(TypeRef::from_encoded, &input, &expected);
            }
        }
        let expected = Err(error(DecodeErrorKind::InvalidTag, 7));
        assert_both(
            TypeRef::from_encoded,
            &hex!("a107810101a2028800"),
            &expected,
        );
    }

    #[test]
    fn one_budget_applies_to_a_type() {
        let input = hex!("a211a10f3007800141a10283003004a1028b00");
        for (elements, is_ok) in [(9, true), (8, false)] {
            let limits = LIMITS.with_max_ber_elements(elements);
            for mode in MODES {
                let (result, _) = run(decode, mode, &limits, &input);
                assert_eq!(result.is_ok(), is_ok);
                let (result, _) = run(TypeRef::from_encoded, mode, &limits, &input);
                assert_eq!(result.is_ok(), is_ok);
            }
        }
    }

    #[test]
    fn a_view_from_encoded_items_examines_them() {
        let boolean = TypeRef {
            element: &[0x83, 0x00],
        };
        let integer = TypeRef {
            element: &[0x85, 0x01, 0x10],
        };
        let items = [
            Component::new(Some(id(b"A")), boolean),
            Component::new(None, integer),
        ];
        let content = hex!("3007800141a10283003005a103850110");
        let octets = items.map(|item| written(|w| item.encode(w))).concat();
        assert_eq!(octets, content);
        let components = Components {
            content: &content,
            len: 2,
        };
        assert_both(Components::from_encoded, &content, &Ok(components));
        assert_eq!(components.iter().collect::<Vec<_>>(), items);
        assert_eq!((components.len(), components.is_empty()), (2, false));
        assert_eq!(components.as_bytes(), content);

        assert_both(Components::from_encoded, &[], &Ok(NO_COMPONENTS));
        let none = NO_COMPONENTS;
        assert_eq!((none.len(), none.is_empty()), (0, true));
        assert_eq!(none.iter().next(), None);

        // An item that ends too early, and an item that is not a component.
        let truncated = Err(ber_error(DecodeErrorKind::Truncated, 9));
        assert_both(Components::from_encoded, &content[..15], &truncated);
        let invalid = Err(error(DecodeErrorKind::InvalidTag, 9));
        let input = [&content[..9], &[0x83, 0x00]].concat();
        assert_both(Components::from_encoded, &input, &invalid);
    }

    #[test]
    fn a_view_from_encoded_items_has_the_ber_limits_of_the_caller() {
        // A component with a name and the type of a boolean.
        let content = hex!("3007800141a1028300");
        assert_ber_limits(Components::from_encoded, &content, (4, 3), 7);
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        for (octets, ty) in kinds() {
            assert_all_or_none(|w| ty.encode(w));
            for name in [None, Some(id(b"A"))] {
                let component = Component::new(name, TypeRef { element: octets });
                assert_all_or_none(|w| component.encode(w));
            }
        }
    }

    /// Asserts that a nested type gives the type that its decoder examined, at each level.
    fn check_nested(ty: Type<'_>) {
        let nested = match ty {
            Type::Array { element, .. } => vec![element],
            Type::Structure { components, .. } => {
                let content = components.as_bytes();
                let again = run(Components::from_encoded, Mode::Tolerant, &LIMITS, content).0;
                assert_eq!(again, Ok(components));
                let items: Vec<_> = components.iter().map(|component| component.ty).collect();
                assert_eq!(items.len(), components.len());
                items
            }
            _ => vec![],
        };
        for nested in nested {
            let again = run(decode, Mode::Tolerant, &LIMITS, nested.element).0;
            assert_eq!(again, Ok(nested.get()));
            check_nested(nested.get());
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        if let Some(ty) = check_modes(decode, input) {
            check_nested(ty);
            let octets = written(|w| ty.encode(w));
            assert!(octets.len() <= input.len());
            assert_eq!(run(decode, Mode::Tolerant, &LIMITS, &octets).0, Ok(ty));
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        for (vector, _) in kinds() {
            for_each_change(vector, check);
        }
        for_each_change(&nested_definite(3), check);
        for_each_change(&nested_indefinite(3), check);
    }

    /// A type that holds no other type.
    fn arb_flat() -> impl Strategy<Value = Type<'static>> {
        let size = || (any::<i64>(), 0..64_u32).prop_map(|(value, shift)| value >> shift);
        let unsigned = || (any::<u64>(), 0..64_u32).prop_map(|(value, shift)| value >> shift);
        prop_oneof![
            arb_name().prop_map(Type::TypeName),
            Just(Type::Boolean),
            size().prop_map(Type::BitString),
            unsigned().prop_map(Type::Integer),
            unsigned().prop_map(Type::Unsigned),
            (size(), size()).prop_map(|(format_width, exponent_width)| Type::FloatingPoint {
                format_width,
                exponent_width,
            }),
            size().prop_map(Type::OctetString),
            size().prop_map(Type::VisibleString),
            Just(Type::GeneralizedTime),
            any::<bool>().prop_map(Type::BinaryTime),
            unsigned().prop_map(Type::Bcd),
            Just(Type::ObjectIdentifier),
            size().prop_map(Type::MmsString),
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
    fn arb_type(depth: u32) -> impl Strategy<Value = Type<'static>> {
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
                    let content =
                        written(|w| items.iter().rev().try_for_each(|item| item.encode(w)));
                    let content = content.leak();
                    let view = run(Components::from_encoded, Mode::Tolerant, &LIMITS, content).0;
                    let components = view.unwrap();
                    assert!(components.iter().eq(items));
                    Type::Structure { packed, components }
                }),
            ]
        })
    }

    /// Octets that look like a type.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let tags = vec![
            0x02, 0x30, 0x80, 0x81, 0x83, 0x84, 0x85, 0x8B, 0xA0, 0xA1, 0xA2, 0xA7,
        ];
        let tag = move || prop_oneof![9 => select(tags.clone()), 1 => any::<u8>()];
        let leaf = (tag(), vec(any::<u8>(), 0..3)).prop_map(|(tag, octets)| element(tag, &octets));
        leaf.prop_recursive(8, 32, 3, move |inner| {
            (tag(), vec(inner, 0..=3)).prop_map(|(tag, items)| element(tag, &items.concat()))
        })
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_octets()],
        ) {
            check(&input);
        }

        #[test]
        fn an_encoded_type_decodes_to_the_same_type(ty in arb_type(3)) {
            let octets = written(|w| ty.encode(w));
            let (result, deviations) = run(decode, Mode::Tolerant, &LIMITS, &octets);
            prop_assert_eq!(result, Ok(ty));
            // Only the names can have a deviation.
            let result = run(decode, Mode::Strict, &LIMITS, &octets).0;
            prop_assert_eq!(result.is_ok(), deviations.is_empty());
        }
    }
}
