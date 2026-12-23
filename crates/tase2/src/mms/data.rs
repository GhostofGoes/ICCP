// SPDX-License-Identifier: GPL-3.0-or-later

//! The data values of MMS, which carry the values of points, data sets, and reports.
//!
//! The [module documentation of `mms`](super) has an example, the rules of the decoder, and the
//! evidence.

use super::{decoded_items, error};
use crate::ber::{
    BitString, Budget, Mark, Oid, Reader, Tag, Tlv, Writer, decode_bool, decode_integer,
    decode_unsigned,
};
use crate::dialect::DecodeCtx;
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};

const ARRAY: Tag = Tag::context(1).constructed();
const STRUCTURE: Tag = Tag::context(2).constructed();
const BOOLEAN: Tag = Tag::context(3);
const BIT_STRING: Tag = Tag::context(4);
const INTEGER: Tag = Tag::context(5);
const UNSIGNED: Tag = Tag::context(6);
const FLOATING_POINT: Tag = Tag::context(7);
const REAL: Tag = Tag::context(8);
const OCTET_STRING: Tag = Tag::context(9);
const VISIBLE_STRING: Tag = Tag::context(10);
const GENERALIZED_TIME: Tag = Tag::context(11);
const BINARY_TIME: Tag = Tag::context(12);
const BCD: Tag = Tag::context(13);
const BOOLEAN_ARRAY: Tag = Tag::context(14);
const OBJECT_IDENTIFIER: Tag = Tag::context(15);
const MMS_STRING: Tag = Tag::context(16);
const UTC_TIME: Tag = Tag::context(17);

/// The width of the exponent of a single value, in bits. It is the first octet of the content.
const SINGLE_EXPONENT_WIDTH: u8 = 8;

/// The width of the exponent of a double value, in bits.
const DOUBLE_EXPONENT_WIDTH: u8 = 11;

/// A data value.
///
/// The number in each description is the octet of the tag, in hexadecimal. A string or a time that
/// the decoder does not look into has its content octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Data<'a> {
    /// A list of elements, which have the same type in a correct PDU (`A1`). The decoder does not
    /// compare the types.
    Array(DataList<'a>),
    /// A list of components, which can have different types (`A2`).
    Structure(DataList<'a>),
    /// A boolean (`83`).
    Boolean(bool),
    /// A bit string (`84`).
    BitString(BitString<'a>),
    /// A signed integer (`85`).
    Integer(i64),
    /// An integer that cannot be negative (`86`).
    Unsigned(u64),
    /// A floating-point value (`87`).
    FloatingPoint(FloatingPoint),
    /// A value of the ASN.1 type `REAL` (`88`). The sources disagree on the use of this tag.
    Real(&'a [u8]),
    /// A series of octets (`89`).
    OctetString(&'a [u8]),
    /// A string of visible characters (`8A`).
    VisibleString(&'a [u8]),
    /// A time as the text of the ASN.1 type `GeneralizedTime` (`8B`).
    GeneralizedTime(&'a [u8]),
    /// A time of day, with or without a date (`8C`).
    BinaryTime(BinaryTime),
    /// A binary-coded decimal number (`8D`). The PDU has its value as an integer, not its digits.
    Bcd(i64),
    /// An array of booleans in a bit string (`8E`). Only one source gives the order of the
    /// elements: bit 0 is the first one.
    BooleanArray(BitString<'a>),
    /// An object identifier (`8F`).
    ObjectIdentifier(Oid<'a>),
    /// A string of UTF-8 or visible characters (`90`). The sources disagree on its form, and the
    /// decoder accepts the primitive form only.
    MmsString(&'a [u8]),
    /// A time in UTC (`91`), which IEC 61850 adds to MMS.
    UtcTime(UtcTime),
}

/// A floating-point value, as the bits of its IEEE 754 format.
///
/// Make a value with [`f32::to_bits`] or [`f64::to_bits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FloatingPoint {
    /// A value of 32 bits.
    Single(u32),
    /// A value of 64 bits.
    Double(u64),
}

/// A time of day, with or without a date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BinaryTime {
    /// The milliseconds since midnight. The decoder accepts a value of more than one day.
    pub milliseconds: u32,
    /// The days since 1984-01-01.
    pub days: Option<u16>,
}

/// A time in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct UtcTime {
    /// The seconds since 1970-01-01.
    pub seconds: u32,
    /// The fraction of a second, in units of 2^-24 seconds. The field has 24 bits.
    pub fraction: u32,
    /// The flags for the quality of the time.
    pub quality: u8,
}

/// The members of a structure or an array.
///
/// The list borrows the encoded members, and a decoder examined each one. Two lists are equal only
/// if they have the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataList<'a> {
    content: &'a [u8],
    len: usize,
}

impl<'a> DataList<'a> {
    /// Makes a list from encoded values, one after the other, and examines each one.
    ///
    /// [`Data::encode`] writes a value. For [`Limits::max_mms_data_depth`], each value of the list
    /// has the depth 1.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `content`.
    ///
    /// [`Limits::max_mms_data_depth`]: crate::limits::Limits::max_mms_data_depth
    pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        let depth_left = ctx.limits.max_mms_data_depth;
        Self::examine(content, Reader::new(content, &budget), ctx, depth_left)
    }

    /// Examines and counts the values that `items` gives. `content` holds the same values.
    fn examine(
        content: &'a [u8],
        mut items: Reader<'a, '_>,
        ctx: &mut DecodeCtx<'_>,
        depth_left: u8,
    ) -> Result<Self, DecodeError> {
        let mut len = 0_usize;
        while !items.is_empty() {
            let item = items.read()?;
            decode_nested(&item, &items, ctx, depth_left)?;
            len = len.saturating_add(1);
        }
        Ok(Self { content, len })
    }

    /// Returns the values, in the order of the PDU.
    pub fn iter(&self) -> impl Iterator<Item = Data<'a>> + use<'a> {
        decoded_items(self.content, decode_data)
    }

    /// Returns the count of values, without the values inside another value of the list.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the list has no value.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the encoded values.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.content
    }
}

impl<'a> Data<'a> {
    /// Decodes exactly one value.
    ///
    /// The function reports no deviation, so both modes give the same result.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders).
    pub fn decode(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        let mut reader = Reader::new(input, &budget);
        let tlv = reader.read()?;
        let value = decode_data(&tlv, &reader, ctx)?;
        if !reader.is_empty() {
            return Err(error(DecodeErrorKind::InvalidLength, reader.offset()));
        }
        Ok(value)
    }

    /// Writes the value in front of the octets that the writer holds.
    ///
    /// The function writes a definite length, and an integer in its shortest form. It does not
    /// change the octets of the members of a structure or an array.
    ///
    /// The function does not examine the value. A decoder can reject the result, for example if the
    /// value is nested too deep or if a bit string has more than 7 unused bits.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if the content has more than `u32::MAX` octets, or if
    ///   [`UtcTime::fraction`] does not fit in 24 bits.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Array(items) => w.octets(ARRAY, items.content),
            Self::Structure(members) => w.octets(STRUCTURE, members.content),
            Self::Boolean(value) => w.boolean(BOOLEAN, *value),
            Self::BitString(bits) => w.bit_string(BIT_STRING, bits),
            Self::Integer(value) => w.integer(INTEGER, *value),
            Self::Unsigned(value) => w.unsigned(UNSIGNED, *value),
            Self::FloatingPoint(value) => value.encode(w),
            Self::Real(octets) => w.octets(REAL, octets),
            Self::OctetString(octets) => w.octets(OCTET_STRING, octets),
            Self::VisibleString(text) => w.octets(VISIBLE_STRING, text),
            Self::GeneralizedTime(text) => w.octets(GENERALIZED_TIME, text),
            Self::BinaryTime(time) => time.encode(w),
            Self::Bcd(value) => w.integer(BCD, *value),
            Self::BooleanArray(bits) => w.bit_string(BOOLEAN_ARRAY, bits),
            Self::ObjectIdentifier(name) => w.octets(OBJECT_IDENTIFIER, name.as_bytes()),
            Self::MmsString(text) => w.octets(MMS_STRING, text),
            Self::UtcTime(time) => time.encode(w),
        }
    }
}

impl FloatingPoint {
    /// Returns the value as an `f32`, or `None` for a double value, which can lose digits.
    #[must_use]
    pub const fn to_f32(self) -> Option<f32> {
        match self {
            Self::Single(bits) => Some(f32::from_bits(bits)),
            Self::Double(_) => None,
        }
    }

    /// Returns the value as an `f64`, which holds each single and each double value.
    #[must_use]
    pub fn to_f64(self) -> Option<f64> {
        match self {
            Self::Single(bits) => Some(f64::from(f32::from_bits(bits))),
            Self::Double(bits) => Some(f64::from_bits(bits)),
        }
    }

    fn from_content(content: &[u8]) -> Result<Self, DecodeErrorKind> {
        let (&width, octets) = content
            .split_first()
            .ok_or(DecodeErrorKind::InvalidLength)?;
        let single = <[u8; 4]>::try_from(octets).map(|bits| {
            let value = Self::Single(u32::from_be_bytes(bits));
            (SINGLE_EXPONENT_WIDTH, value)
        });
        let double = <[u8; 8]>::try_from(octets).map(|bits| {
            let value = Self::Double(u64::from_be_bytes(bits));
            (DOUBLE_EXPONENT_WIDTH, value)
        });
        let (expected_width, value) = single
            .or(double)
            .map_err(|_| DecodeErrorKind::InvalidLength)?;
        if width != expected_width {
            return Err(DecodeErrorKind::InvalidValue);
        }
        Ok(value)
    }

    fn encode(self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Single(bits) => {
                let octets = bits.to_be_bytes();
                encode_parts(w, FLOATING_POINT, &[&[SINGLE_EXPONENT_WIDTH], &octets])
            }
            Self::Double(bits) => {
                let octets = bits.to_be_bytes();
                encode_parts(w, FLOATING_POINT, &[&[DOUBLE_EXPONENT_WIDTH], &octets])
            }
        }
    }
}

impl BinaryTime {
    /// Makes a time from its fields.
    #[must_use]
    pub const fn new(milliseconds: u32, days: Option<u16>) -> Self {
        Self { milliseconds, days }
    }

    fn from_content(content: &[u8]) -> Result<Self, DecodeErrorKind> {
        let (milliseconds, days) = content
            .split_first_chunk()
            .ok_or(DecodeErrorKind::InvalidLength)?;
        let days = match days {
            [] => None,
            &[high, low] => Some(u16::from_be_bytes([high, low])),
            _ => return Err(DecodeErrorKind::InvalidLength),
        };
        Ok(Self {
            milliseconds: u32::from_be_bytes(*milliseconds),
            days,
        })
    }

    fn encode(self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let milliseconds = self.milliseconds.to_be_bytes();
        match self.days {
            None => w.octets(BINARY_TIME, &milliseconds),
            Some(days) => encode_parts(w, BINARY_TIME, &[&milliseconds, &days.to_be_bytes()]),
        }
    }
}

impl UtcTime {
    /// Makes a time from its fields.
    #[must_use]
    pub const fn new(seconds: u32, fraction: u32, quality: u8) -> Self {
        Self {
            seconds,
            fraction,
            quality,
        }
    }

    fn from_content(content: &[u8]) -> Result<Self, DecodeErrorKind> {
        let Some((seconds, &[high, middle, low, quality])) = content.split_first_chunk() else {
            return Err(DecodeErrorKind::InvalidLength);
        };
        Ok(Self {
            seconds: u32::from_be_bytes(*seconds),
            fraction: u32::from_be_bytes([0, high, middle, low]),
            quality,
        })
    }

    fn encode(self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let [0, fraction @ ..] = self.fraction.to_be_bytes() else {
            return Err(EncodeError::ValueTooLarge);
        };
        let seconds = self.seconds.to_be_bytes();
        encode_parts(w, UTC_TIME, &[&seconds, &fraction, &[self.quality]])
    }
}

/// Writes an element whose content is these parts, one after the other.
fn encode_parts(w: &mut Writer<'_>, tag: Tag, parts: &[&[u8]]) -> Result<(), EncodeError> {
    w.all_or_none(|w| {
        let start = w.mark();
        for part in parts.iter().rev() {
            w.prepend(part)?;
        }
        w.wrap(tag, start)
    })
}

/// Wraps the values that were written after `mark` in a structure.
///
/// Write the last member first. The function does not examine the values.
///
/// # Errors
///
/// A call that returns an error adds no octets. The errors are those of [`Writer::wrap`].
pub fn wrap_structure(w: &mut Writer<'_>, mark: Mark) -> Result<(), EncodeError> {
    w.wrap(STRUCTURE, mark)
}

/// Wraps the values that were written after `mark` in an array.
///
/// Write the last element first. The function does not examine the values.
///
/// # Errors
///
/// A call that returns an error adds no octets. The errors are those of [`Writer::wrap`].
pub fn wrap_array(w: &mut Writer<'_>, mark: Mark) -> Result<(), EncodeError> {
    w.wrap(ARRAY, mark)
}

/// Decodes a value that is not inside another one. `parent` is the reader that returned `tlv`.
pub(crate) fn decode_data<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Data<'a>, DecodeError> {
    decode_nested(tlv, parent, ctx, ctx.limits.max_mms_data_depth)
}

/// Decodes a value. `depth_left` is the number of levels that the limit permits, with the level of
/// this value.
fn decode_nested<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
    depth_left: u8,
) -> Result<Data<'a>, DecodeError> {
    let depth_left = depth_left
        .checked_sub(1)
        .ok_or(error(DecodeErrorKind::DepthExceeded, tlv.offset))?;
    let mut list = || DataList::examine(tlv.content, parent.enter(tlv)?, ctx, depth_left);
    let decode: fn(&'a [u8]) -> Result<Data<'a>, DecodeErrorKind> = match tlv.tag {
        ARRAY => return list().map(Data::Array),
        STRUCTURE => return list().map(Data::Structure),
        BOOLEAN => |content| decode_bool(content).map(Data::Boolean),
        BIT_STRING => |content| BitString::from_content(content).map(Data::BitString),
        INTEGER => |content| decode_integer(content).map(Data::Integer),
        UNSIGNED => |content| decode_unsigned(content).map(Data::Unsigned),
        FLOATING_POINT => |content| FloatingPoint::from_content(content).map(Data::FloatingPoint),
        REAL => |content| Ok(Data::Real(content)),
        OCTET_STRING => |content| Ok(Data::OctetString(content)),
        VISIBLE_STRING => |content| Ok(Data::VisibleString(content)),
        GENERALIZED_TIME => |content| Ok(Data::GeneralizedTime(content)),
        BINARY_TIME => |content| BinaryTime::from_content(content).map(Data::BinaryTime),
        BCD => |content| decode_integer(content).map(Data::Bcd),
        BOOLEAN_ARRAY => |content| BitString::from_content(content).map(Data::BooleanArray),
        OBJECT_IDENTIFIER => |content| Oid::from_content(content).map(Data::ObjectIdentifier),
        MMS_STRING => |content| Ok(Data::MmsString(content)),
        UTC_TIME => |content| UtcTime::from_content(content).map(Data::UtcTime),
        _ => return Err(error(DecodeErrorKind::InvalidTag, tlv.offset)),
    };
    let max_len = usize::try_from(ctx.limits.max_mms_value_len).unwrap_or(usize::MAX);
    if tlv.content.len() > max_len {
        return Err(error(DecodeErrorKind::SizeLimit, tlv.offset));
    }
    decode(tlv.content).map_err(|kind| error(kind, tlv.offset))
}

#[cfg(test)]
mod tests {
    use std::iter;
    use std::sync::LazyLock;

    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::dialect::{Deviation, DeviationSink, Mode};
    use crate::error::Layer;
    use crate::limits::Limits;
    use crate::mms::testutil::{arb_static, element, written};
    use crate::testdata::hex;

    static LIMITS: LazyLock<Limits> = LazyLock::new(Limits::default);

    type Outcome<'a> = Result<Data<'a>, DecodeError>;

    /// A data value has no deviation, so this sink accepts none.
    struct NoDeviation;

    impl DeviationSink for NoDeviation {
        fn report(&mut self, deviation: Deviation, _layer: Layer, offset: usize) {
            panic!("{deviation:?} at the offset {offset}");
        }
    }

    fn decode_with<'a>(mode: Mode, limits: &Limits, input: &'a [u8]) -> Outcome<'a> {
        Data::decode(input, &mut DecodeCtx::new(mode, limits, &mut NoDeviation))
    }

    fn strict(input: &[u8]) -> Outcome<'_> {
        decode_with(Mode::Strict, &LIMITS, input)
    }

    fn tolerant(input: &[u8]) -> Outcome<'_> {
        decode_with(Mode::Tolerant, &LIMITS, input)
    }

    fn list_with<'a>(limits: &Limits, content: &'a [u8]) -> Result<DataList<'a>, DecodeError> {
        DataList::from_encoded(
            content,
            &mut DecodeCtx::new(Mode::Strict, limits, &mut NoDeviation),
        )
    }

    fn list_from(content: &[u8]) -> Result<DataList<'_>, DecodeError> {
        list_with(&LIMITS, content)
    }

    fn ber_error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
        DecodeError {
            kind,
            layer: Layer::Ber,
            offset,
        }
    }

    /// Asserts that both modes give this result.
    #[track_caller]
    fn assert_both(input: &[u8], expected: &Outcome<'_>) {
        for run in [strict, tolerant] {
            assert_eq!(&run(input), expected, "{input:02X?}");
        }
    }

    /// Returns one or two values for each row of the table of note 20, section 8, with the octets.
    fn kinds() -> [(&'static [u8], Data<'static>); 20] {
        let bits = BitString {
            unused_bits: 3,
            bytes: &[0xA8],
        };
        let oid = Oid::from_content(&[0x51, 0x01]).unwrap();
        let array = list_from(&[0x86, 0x01, 0x05]).unwrap();
        let structure = list_from(&[0x83, 0x01, 0x00, 0xA1, 0x00]).unwrap();
        [
            (&hex!("a103860105"), Data::Array(array)),
            (&hex!("a205830100a100"), Data::Structure(structure)),
            (&hex!("8301ff"), Data::Boolean(true)),
            (&hex!("840203a8"), Data::BitString(bits)),
            (&hex!("8502ff7f"), Data::Integer(-129)),
            (&hex!("860200ff"), Data::Unsigned(255)),
            (
                &hex!("870508c2480000"),
                Data::FloatingPoint(FloatingPoint::Single(0xC248_0000)),
            ),
            (
                &hex!("87090bc049000000000000"),
                Data::FloatingPoint(FloatingPoint::Double(0xC049_0000_0000_0000)),
            ),
            (&hex!("8803800001"), Data::Real(&[0x80, 0x00, 0x01])),
            (&hex!("890200ff"), Data::OctetString(&[0x00, 0xFF])),
            (&hex!("8a024162"), Data::VisibleString(b"Ab")),
            (
                &hex!("8b0f32303236303130323033303430355a"),
                Data::GeneralizedTime(b"20260102030405Z"),
            ),
            (
                &hex!("8c0405265bff"),
                Data::BinaryTime(BinaryTime {
                    milliseconds: 86_399_999,
                    days: None,
                }),
            ),
            (
                &hex!("8c06000000013bff"),
                Data::BinaryTime(BinaryTime {
                    milliseconds: 1,
                    days: Some(0x3BFF),
                }),
            ),
            (&hex!("8d012a"), Data::Bcd(42)),
            (&hex!("8e0203a8"), Data::BooleanArray(bits)),
            (&hex!("8f025101"), Data::ObjectIdentifier(oid)),
            (&hex!("9002c3a9"), Data::MmsString("\u{E9}".as_bytes())),
            (
                &hex!("910801020304800001af"),
                Data::UtcTime(UtcTime {
                    seconds: 0x0102_0304,
                    fraction: 0x80_0001,
                    quality: 0xAF,
                }),
            ),
            (&hex!("8a00"), Data::VisibleString(b"")),
        ]
    }

    #[test]
    fn a_structure_gives_its_members_in_order() {
        // Note 16: the first result of the report example.
        let data = tolerant(&hex!("a2078601008a008a00")).unwrap();
        let Data::Structure(members) = data else {
            panic!("not a structure")
        };
        let seen: Vec<_> = members.iter().collect();
        assert_eq!(
            seen,
            [
                Data::Unsigned(0),
                Data::VisibleString(b""),
                Data::VisibleString(b"")
            ]
        );
        assert_eq!(members.len(), 3);
        assert!(!members.is_empty());
        assert_eq!(members.as_bytes(), hex!("8601008a008a00"));
    }

    #[test]
    fn decodes_floating_point_values_in_both_widths() {
        assert_eq!(
            tolerant(&hex!("87050841200000")),
            Ok(Data::FloatingPoint(FloatingPoint::Single(0x4120_0000)))
        );
        assert_eq!(
            tolerant(&hex!("87090b4024000000000000")),
            Ok(Data::FloatingPoint(FloatingPoint::Double(
                0x4024_0000_0000_0000
            )))
        );
        assert_eq!(FloatingPoint::Single(0x4120_0000).to_f32(), Some(10.0));
        assert_eq!(
            FloatingPoint::Double(0x4024_0000_0000_0000).to_f64(),
            Some(10.0)
        );
        // A double value can lose digits as an `f32`, and a single value loses none as an `f64`.
        assert_eq!(FloatingPoint::Double(0x4024_0000_0000_0000).to_f32(), None);
        assert_eq!(FloatingPoint::Single(0x4120_0000).to_f64(), Some(10.0));
    }

    #[test]
    fn accepts_the_encodings_of_real_peers() {
        assert_eq!(strict(&hex!("830105")), Ok(Data::Boolean(true)));
        assert_eq!(strict(&hex!("8503000080")), Ok(Data::Integer(128)));
        assert_eq!(strict(&hex!("8603000080")), Ok(Data::Unsigned(128)));
        // A structure with an indefinite length.
        let Data::Structure(members) = strict(&hex!("a2808601000000")).unwrap() else {
            panic!("not a structure")
        };
        assert_eq!(members.iter().collect::<Vec<_>>(), [Data::Unsigned(0)]);
        // The same structure as a member of a structure with a definite length.
        let Data::Structure(outer) = strict(&hex!("a207a2808601000000")).unwrap() else {
            panic!("not a structure")
        };
        let Some(Data::Structure(inner)) = outer.iter().next() else {
            panic!("no inner structure")
        };
        assert_eq!(inner.iter().collect::<Vec<_>>(), [Data::Unsigned(0)]);
    }

    #[test]
    fn decodes_each_kind_of_data() {
        for (octets, value) in kinds() {
            assert_both(octets, &Ok(value));
            assert_eq!(written(|w| value.encode(w)), octets);
        }
        assert_both(&hex!("830100"), &Ok(Data::Boolean(false)));
        // The largest unsigned integer has nine octets.
        let octets = hex!("860900ffffffffffffffff");
        assert_both(&octets, &Ok(Data::Unsigned(u64::MAX)));
        assert_eq!(written(|w| Data::Unsigned(u64::MAX).encode(w)), octets);
    }

    #[test]
    fn a_tag_that_is_not_a_kind_of_data_is_an_error() {
        let kinds = kinds().map(|(octets, _)| octets[0]);
        // The universal number 0 is reserved, and 1F starts a longer tag.
        let tags = (0x01..=0xFF).filter(|tag| tag & 0x1F != 0x1F && *tag != 0x20);
        for tag in tags.filter(|tag| !kinds.contains(tag)) {
            let invalid = |offset| Err(error(DecodeErrorKind::InvalidTag, offset));
            assert_both(&[tag, 0x00], &invalid(0));
            assert_both(&[0xA2, 0x05, 0x83, 0x01, 0xFF, tag, 0x00], &invalid(5));
        }
        // The number 128 in the context class.
        let expected = Err(error(DecodeErrorKind::InvalidTag, 0));
        assert_both(&[0x9F, 0x81, 0x00, 0x00], &expected);
        // The tag comes before the size limit.
        let limits = LIMITS.with_max_mms_value_len(1);
        for input in [&hex!("9203010203")[..], &hex!("a9038901ff")] {
            assert_eq!(decode_with(Mode::Strict, &limits, input), expected);
        }
    }

    #[test]
    fn rejects_wrong_lengths_and_values() {
        let length = DecodeErrorKind::InvalidLength;
        let value = DecodeErrorKind::InvalidValue;
        let tag = DecodeErrorKind::InvalidTag;
        let cases: [(&[u8], DecodeErrorKind); 37] = [
            // A floating-point value has 5 or 9 octets with its width.
            (&hex!("8700"), length),
            (&hex!("870108"), length),
            (&hex!("8703084120"), length),
            (&hex!("870408412000"), length),
            (&hex!("8706084120000000"), length),
            (&hex!("87080b40240000000000"), length),
            (&hex!("870a0b402400000000000000"), length),
            // A binary time.
            (&hex!("8c00"), length),
            (&hex!("8c03000000"), length),
            (&hex!("8c050000000000"), length),
            (&hex!("8c0700000000000000"), length),
            // A UTC time.
            (&hex!("9100"), length),
            (&hex!("910700000000000000"), length),
            (&hex!("9109000000000000000000"), length),
            // The width does not agree with the length.
            (&hex!("87050b41200000"), value),
            (&hex!("87050041200000"), value),
            (&hex!("8709084024000000000000"), value),
            (&hex!("8709094024000000000000"), value),
            (&hex!("8300"), value),
            (&hex!("83020000"), value),
            // Bit strings with no count, with 8 unused bits, and with no octet for one unused bit.
            (&hex!("8400"), value),
            (&hex!("84020800"), value),
            (&hex!("840101"), value),
            (&hex!("8e00"), value),
            (&hex!("8e020800"), value),
            (&hex!("8500"), value),
            (&hex!("8509000000000000000000"), value),
            (&hex!("8600"), value),
            (&hex!("8601ff"), value),
            (&hex!("8609010000000000000000"), value),
            (&hex!("8d00"), value),
            (&hex!("8d09000000000000000000"), value),
            (&hex!("8f00"), value),
            (&hex!("8f0180"), value),
            (&hex!("9200"), tag),
            // The constructed form of a string, and the primitive form of a structure.
            (&hex!("a900"), tag),
            (&hex!("8200"), tag),
        ];
        for (input, kind) in cases {
            assert_both(input, &Err(error(kind, 0)));
            // The same value as the second member of an array has its own offset.
            let nested = element(0xA1, &[&[0x8A, 0x00], input].concat());
            assert_both(&nested, &Err(error(kind, 4)));
        }
        // The reader finds these errors.
        for (input, kind, offset) in [
            (&[][..], DecodeErrorKind::Truncated, 0),
            (&hex!("8a024100")[..3], DecodeErrorKind::Truncated, 0),
            (&hex!("8a80"), length, 0),
            (&hex!("a2038a0241"), DecodeErrorKind::Truncated, 2),
            (&hex!("a2808a00"), DecodeErrorKind::Truncated, 0),
        ] {
            assert_both(input, &Err(ber_error(kind, offset)));
        }
    }

    #[test]
    fn octets_after_the_value_are_an_error() {
        for (octets, _) in kinds() {
            for rest in [&[0x8A, 0x00][..], &[0x00], &[0xFF]] {
                let expected = Err(error(DecodeErrorKind::InvalidLength, octets.len()));
                assert_both(&[octets, rest].concat(), &expected);
            }
        }
    }

    #[test]
    fn a_value_over_the_size_limit_is_an_error() {
        let limits = LIMITS.with_max_mms_value_len(8);
        for mode in [Mode::Strict, Mode::Tolerant] {
            let over = element(0x89, &[0xAA; 9]);
            let expected = |offset| Err(error(DecodeErrorKind::SizeLimit, offset));
            assert_eq!(decode_with(mode, &limits, &over), expected(0));
            let nested = element(0xA2, &over);
            assert_eq!(decode_with(mode, &limits, &nested), expected(2));
            let largest = element(0x89, &[0xAA; 8]);
            assert_eq!(
                decode_with(mode, &limits, &largest),
                Ok(Data::OctetString(&[0xAA; 8]))
            );
            // The limit is not about the content of a list.
            let list = element(0xA1, &largest.repeat(3));
            assert!(decode_with(mode, &limits, &list).is_ok());
        }
        // The limit applies to each kind that is not a list.
        let limits = LIMITS.with_max_mms_value_len(0);
        for (octets, value) in kinds() {
            let is_list = matches!(value, Data::Array(_) | Data::Structure(_));
            if !is_list && octets.len() > 2 {
                let expected = Err(error(DecodeErrorKind::SizeLimit, 0));
                assert_eq!(decode_with(Mode::Strict, &limits, octets), expected);
            }
        }
    }

    /// Nested structures with indefinite lengths. The innermost one is empty.
    fn nested_indefinite(levels: usize) -> Vec<u8> {
        [[0xA2, 0x80].repeat(levels), [0x00, 0x00].repeat(levels)].concat()
    }

    /// Nested structures with definite lengths. The innermost one is empty.
    fn nested_definite(levels: usize) -> Vec<u8> {
        written(|w| {
            let start = w.mark();
            (0..levels).try_for_each(|_| wrap_structure(w, start))
        })
    }

    fn first_member<'a>(structure: &Data<'a>) -> Option<Data<'a>> {
        let Data::Structure(members) = structure else {
            panic!("not a structure: {structure:?}")
        };
        assert_eq!(members.len(), members.iter().count());
        members.iter().next()
    }

    /// Returns the number of nested structures. The innermost one is empty.
    fn levels_of(value: Data<'_>) -> usize {
        iter::successors(Some(value), first_member).count()
    }

    #[test]
    fn nesting_over_the_limit_is_an_error() {
        let two = LIMITS.with_max_mms_data_depth(2);
        let largest = LIMITS
            .with_max_mms_data_depth(u8::MAX)
            .with_max_ber_depth(u8::MAX);
        for nested in [nested_definite, nested_indefinite] {
            for mode in [Mode::Strict, Mode::Tolerant] {
                for (limits, levels) in [(*LIMITS, 16), (two, 2)] {
                    let input = nested(levels);
                    let value = decode_with(mode, &limits, &input).unwrap();
                    assert_eq!(levels_of(value), levels);
                    // The headers of these levels have two octets each.
                    let expected = Err(error(DecodeErrorKind::DepthExceeded, 2 * levels));
                    assert_eq!(decode_with(mode, &limits, &nested(levels + 1)), expected);
                }
                let input = nested(255);
                let value = decode_with(mode, &largest, &input).unwrap();
                assert_eq!(levels_of(value), 255);

                for limits in [*LIMITS, largest] {
                    let error = decode_with(mode, &limits, &nested(10_000)).unwrap_err();
                    assert_eq!(error.kind, DecodeErrorKind::DepthExceeded);
                }
            }
        }
    }

    #[test]
    fn a_value_that_is_not_a_list_also_has_a_depth() {
        let limits = LIMITS.with_max_mms_data_depth(1);
        let run = |input| decode_with(Mode::Strict, &limits, input);
        let too_deep = |offset| Err(error(DecodeErrorKind::DepthExceeded, offset));
        assert_eq!(run(&hex!("830100")), Ok(Data::Boolean(false)));
        assert_eq!(run(&hex!("a203830100")), too_deep(2));
        // The members are side by side, so they have the same depth.
        let limits = LIMITS.with_max_mms_data_depth(2);
        let run = |input| decode_with(Mode::Strict, &limits, input);
        assert!(run(&hex!("a20aa100a100830100830100")).is_ok());
        assert_eq!(run(&hex!("a205a103830100")), too_deep(4));

        let limits = LIMITS.with_max_mms_data_depth(0);
        let result = decode_with(Mode::Strict, &limits, &hex!("830100"));
        assert_eq!(result, too_deep(0));
    }

    #[test]
    fn one_budget_applies_to_a_value() {
        let input = hex!("a20aa203830100a203830100");
        let limits = LIMITS.with_max_ber_elements(5);
        assert!(decode_with(Mode::Strict, &limits, &input).is_ok());
        let limits = LIMITS.with_max_ber_elements(4);
        let expected = Err(ber_error(DecodeErrorKind::ElementLimit, 9));
        assert_eq!(decode_with(Mode::Strict, &limits, &input), expected);
    }

    #[test]
    fn a_view_from_encoded_items_examines_them() {
        let values = kinds().map(|(_, value)| value);
        let content = kinds().map(|(octets, _)| octets).concat();
        let list = list_from(&content).unwrap();
        assert_eq!(list.iter().collect::<Vec<_>>(), values);
        assert_eq!((list.len(), list.is_empty()), (values.len(), false));
        assert_eq!(list.as_bytes(), content);
        assert_both(&element(0xA2, &content), &Ok(Data::Structure(list)));

        let empty = list_from(&[]).unwrap();
        assert_eq!((empty.len(), empty.is_empty()), (0, true));
        assert_eq!(empty.iter().next(), None);

        // An item that ends too early, and an item that is not valid.
        let truncated = ber_error(DecodeErrorKind::Truncated, 2);
        assert_eq!(list_from(&hex!("8a008a0241")), Err(truncated));
        let invalid = error(DecodeErrorKind::InvalidLength, 2);
        assert_eq!(list_from(&hex!("8a008c0100")), Err(invalid));

        // The items have the depth 1.
        let limits = LIMITS.with_max_mms_data_depth(1);
        assert!(list_with(&limits, &hex!("830100830100")).is_ok());
        let too_deep = error(DecodeErrorKind::DepthExceeded, 5);
        let result = list_with(&limits, &hex!("830100a103830100"));
        assert_eq!(result, Err(too_deep));
    }

    #[test]
    fn a_view_gives_values_that_need_larger_limits_than_the_default() {
        let limits = LIMITS
            .with_max_mms_data_depth(40)
            .with_max_ber_depth(40)
            .with_max_ber_elements(u32::MAX)
            .with_max_mms_value_len(u32::MAX);
        let string = vec![0x41; 1_048_577];
        let long = [&[0x8A, 0x83, 0x10, 0x00, 0x01], &string[..]].concat();
        let empty = [0x8A, 0x00].repeat(40_000);
        let wide = [&[0xA1, 0x80], &empty[..], &[0x00, 0x00]].concat();
        let content = [&nested_definite(39)[..], &long, &wide].concat();
        let list = list_with(&limits, &content).unwrap();
        let [deep, long, wide] = list.iter().collect::<Vec<_>>().try_into().unwrap();
        assert_eq!(levels_of(deep), 39);
        assert_eq!(long, Data::VisibleString(&string));
        assert!(matches!(wide, Data::Array(items) if items.iter().count() == 40_000));
    }

    #[test]
    fn writes_a_structure_from_its_members() {
        let members = [
            Data::Unsigned(0),
            Data::VisibleString(b""),
            Data::VisibleString(b""),
        ];
        let write = |before: &[u8], wrap: fn(&mut Writer<'_>, Mark) -> Result<(), EncodeError>| {
            written(|w| {
                w.prepend(before)?;
                let start = w.mark();
                for member in members.iter().rev() {
                    member.encode(w)?;
                }
                wrap(w, start)
            })
        };
        assert_eq!(write(&[], wrap_structure), hex!("a2078601008a008a00"));
        assert_eq!(write(&[], wrap_array), hex!("a1078601008a008a00"));
        // The octets that the writer held before the mark stay outside.
        let octets = hex!("a2078601008a008a00aabb");
        assert_eq!(write(&[0xAA, 0xBB], wrap_structure), octets);
        let octets = hex!("a1078601008a008a00aabb");
        assert_eq!(write(&[0xAA, 0xBB], wrap_array), octets);
    }

    #[test]
    fn a_fraction_with_more_than_24_bits_is_too_large() {
        let time = |fraction| Data::UtcTime(UtcTime::new(1, fraction, 0));
        assert_eq!(
            written(|w| time(0xFF_FFFF).encode(w)),
            hex!("910800000001ffffff00")
        );
        let mut buf = [0; 32];
        let mut w = Writer::new(&mut buf);
        for fraction in [0x100_0000, u32::MAX] {
            let result = time(fraction).encode(&mut w);
            assert_eq!(result, Err(EncodeError::ValueTooLarge));
            assert!(w.is_empty());
        }
    }

    #[test]
    fn the_functions_that_make_a_time_set_each_field() {
        let time = BinaryTime {
            milliseconds: 2,
            days: Some(3),
        };
        assert_eq!(BinaryTime::new(2, Some(3)), time);
        let time = UtcTime {
            seconds: 2,
            fraction: 3,
            quality: 4,
        };
        assert_eq!(UtcTime::new(2, 3, 4), time);
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        let before = [0x8A, 0x00];
        let assert_all_or_none = |call: &dyn Fn(&mut Writer<'_>) -> Result<(), EncodeError>| {
            let mut buf = [0; 64];
            let mut w = Writer::new(&mut buf);
            w.prepend(&before).unwrap();
            call(&mut w).unwrap();
            let all = w.as_bytes().to_vec();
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
        };
        for (_, value) in kinds() {
            assert_all_or_none(&|w| value.encode(w));
        }
        // The writer holds two octets, and each call adds two more.
        let start = Writer::new(&mut []).mark();
        assert_all_or_none(&|w| wrap_structure(w, start));
        assert_all_or_none(&|w| wrap_array(w, start));
    }

    /// Asserts that a view gives the values that its decoder examined, at each level.
    fn check_items(list: &DataList<'_>) {
        assert_eq!(list_from(list.as_bytes()).as_ref(), Ok(list));
        assert_eq!(list.iter().count(), list.len());
        assert_eq!(list.is_empty(), list.as_bytes().is_empty());
        for item in list.iter() {
            if let Data::Array(items) | Data::Structure(items) = item {
                check_items(&items);
            }
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        let result = strict(input);
        assert_eq!(tolerant(input), result);
        match result {
            Ok(value) => {
                if let Data::Array(items) | Data::Structure(items) = value {
                    check_items(&items);
                }
                let octets = written(|w| value.encode(w));
                assert!(octets.len() <= input.len());
                assert_eq!(strict(&octets), Ok(value));
            }
            Err(error) => {
                assert!([Layer::Ber, Layer::Mms].contains(&error.layer));
                assert!(error.offset < input.len().max(1));
            }
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        let content = kinds().map(|(octets, _)| octets).concat();
        let vectors = [
            element(0xA2, &content),
            [&[0xA1, 0x80], &content[..], &[0x00, 0x00]].concat(),
            hex!("a207a2808601000000").to_vec(),
        ];
        let singles = kinds().map(|(octets, _)| octets.to_vec());
        for mut input in vectors.into_iter().chain(singles) {
            for cut in 0..=input.len() {
                check(&input[..cut]);
            }
            for position in 0..input.len() {
                let original = input[position];
                for change in 1..=u8::MAX {
                    input[position] = original ^ change;
                    check(&input);
                }
                input[position] = original;
            }
        }
    }

    fn arb_bits() -> impl Strategy<Value = BitString<'static>> {
        (0..8_u8, arb_static(0..=3)).prop_map(|(unused_bits, bytes)| BitString {
            unused_bits: if bytes.is_empty() { 0 } else { unused_bits },
            bytes,
        })
    }

    fn arb_oid() -> impl Strategy<Value = Oid<'static>> {
        arb_static(0..=8).prop_filter_map("the octets are not an object identifier", |octets| {
            Oid::from_content(octets).ok()
        })
    }

    /// A value that is not a list.
    fn arb_primitive() -> impl Strategy<Value = Data<'static>> {
        let integer = || (any::<i64>(), 0..64_u32).prop_map(|(value, shift)| value >> shift);
        let unsigned = (any::<u64>(), 0..64_u32).prop_map(|(value, shift)| value >> shift);
        let binary_time = (any::<u32>(), option::of(any::<u16>()));
        let utc_time = (any::<u32>(), 0..1_u32 << 24, any::<u8>());
        prop_oneof![
            any::<bool>().prop_map(Data::Boolean),
            arb_bits().prop_map(Data::BitString),
            integer().prop_map(Data::Integer),
            unsigned.prop_map(Data::Unsigned),
            any::<u32>().prop_map(|bits| Data::FloatingPoint(FloatingPoint::Single(bits))),
            any::<u64>().prop_map(|bits| Data::FloatingPoint(FloatingPoint::Double(bits))),
            arb_static(0..=9).prop_map(Data::Real),
            arb_static(0..=300).prop_map(Data::OctetString),
            arb_static(0..=40).prop_map(Data::VisibleString),
            arb_static(0..=20).prop_map(Data::GeneralizedTime),
            binary_time.prop_map(|(ms, days)| Data::BinaryTime(BinaryTime::new(ms, days))),
            integer().prop_map(Data::Bcd),
            arb_bits().prop_map(Data::BooleanArray),
            arb_oid().prop_map(Data::ObjectIdentifier),
            arb_static(0..=40).prop_map(Data::MmsString),
            utc_time.prop_map(|(seconds, fraction, quality)| {
                Data::UtcTime(UtcTime::new(seconds, fraction, quality))
            }),
        ]
    }

    /// Returns a view of these values. The test does not free its octets.
    fn list_of(values: &[Data<'_>]) -> DataList<'static> {
        let content = written(|w| values.iter().rev().try_for_each(|value| value.encode(w)));
        let list = list_from(content.leak()).unwrap();
        assert!(list.iter().eq(values.iter().copied()));
        list
    }

    /// A value with at most `depth` lists around another value.
    fn arb_data(depth: u32) -> impl Strategy<Value = Data<'static>> {
        arb_primitive().prop_recursive(depth, 24, 4, |member| {
            (any::<bool>(), vec(member, 0..=4)).prop_map(|(is_array, members)| {
                let kind = if is_array {
                    Data::Array
                } else {
                    Data::Structure
                };
                kind(list_of(&members))
            })
        })
    }

    /// Octets that look like a list of values.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let tags = kinds().map(|(octets, _)| octets[0]);
        let tag = prop_oneof![9 => select(tags.to_vec()), 1 => any::<u8>()];
        let member = (tag, vec(any::<u8>(), 0..10))
            .prop_map(|(tag, content)| element(tag, &content))
            .boxed();
        let list = |member| (select(vec![0xA1, 0xA2]), vec(member, 0..5), any::<bool>());
        let encode = |(tag, members, is_indefinite): (u8, Vec<Vec<u8>>, bool)| {
            let content = members.concat();
            if is_indefinite {
                [&[tag, 0x80], &content[..], &[0x00, 0x00]].concat()
            } else {
                element(tag, &content)
            }
        };
        let inner = list(member.clone()).prop_map(encode);
        list(prop_oneof![member, inner].boxed()).prop_map(encode)
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_octets()],
        ) {
            check(&input);
        }

        #[test]
        fn an_encoded_value_decodes_to_the_same_value(value in arb_data(3)) {
            let octets = written(|w| value.encode(w));
            prop_assert_eq!(strict(&octets), Ok(value));
            prop_assert_eq!(tolerant(&octets), Ok(value));
        }
    }
}
