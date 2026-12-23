// SPDX-License-Identifier: GPL-3.0-or-later

//! The values of elements (X.690, clause 8).

use core::{fmt, iter};

use super::{Reader, Tlv};
use crate::error::{DecodeError, DecodeErrorKind, Layer};

/// The most octets in the content of an integer that fits in an `i64`. A `u64` can need one more,
/// which is zero.
const MAX_INTEGER_OCTETS: usize = 8;

/// Decodes the content of an integer.
///
/// The content is a big-endian two's complement value of 1 to 8 octets. An encoding that is not
/// minimal is valid, because one project reports a peer that sends such integers.
///
/// # Errors
///
/// [`DecodeErrorKind::InvalidValue`] if the content is empty or has more than 8 octets.
pub fn decode_integer(content: &[u8]) -> Result<i64, DecodeErrorKind> {
    let first = content.first().ok_or(DecodeErrorKind::InvalidValue)?;
    if content.len() > MAX_INTEGER_OCTETS {
        return Err(DecodeErrorKind::InvalidValue);
    }
    let sign = if first & 0x80 == 0 { 0 } else { -1 };
    Ok(content
        .iter()
        .fold(sign, |value, &octet| value << 8 | i64::from(octet)))
}

/// Decodes the content of an integer that cannot be negative.
///
/// The content is a big-endian two's complement value of 1 to 9 octets. As for [`decode_integer`],
/// an encoding that is not minimal is valid.
///
/// # Errors
///
/// [`DecodeErrorKind::InvalidValue`] if the content is empty or has more than 9 octets, or if the
/// value is negative. Also if the content has 9 octets and the first one is not zero.
pub fn decode_unsigned(content: &[u8]) -> Result<u64, DecodeErrorKind> {
    let digits = match content {
        [0x00, digits @ ..] => digits,
        [0x01..=0x7F, ..] => content,
        _ => return Err(DecodeErrorKind::InvalidValue),
    };
    if digits.len() > MAX_INTEGER_OCTETS {
        return Err(DecodeErrorKind::InvalidValue);
    }
    Ok(digits
        .iter()
        .fold(0, |value, &octet| value << 8 | u64::from(octet)))
}

/// Decodes the content of a boolean. The octet `0x00` is `false`, and each other octet is `true`.
///
/// # Errors
///
/// [`DecodeErrorKind::InvalidValue`] if the content does not have exactly one octet.
pub fn decode_bool(content: &[u8]) -> Result<bool, DecodeErrorKind> {
    match content {
        [octet] => Ok(*octet != 0),
        _ => Err(DecodeErrorKind::InvalidValue),
    }
}

/// An object identifier. It borrows its content octets, which are always valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oid<'a> {
    content: &'a [u8],
}

impl<'a> Oid<'a> {
    /// Makes an object identifier from the content of an element.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::InvalidValue`] in these cases:
    ///
    /// - The content is empty, or it ends before the end of an arc.
    /// - An arc is not in its shortest form.
    /// - An arc does not fit in a `u64`. The first two arcs share one encoded value, and that value
    ///   must fit.
    pub fn from_content(content: &'a [u8]) -> Result<Self, DecodeErrorKind> {
        let mut rest = content;
        loop {
            (_, rest) = split_arc(rest).ok_or(DecodeErrorKind::InvalidValue)?;
            if rest.is_empty() {
                return Ok(Self { content });
            }
        }
    }

    /// Returns the content octets.
    #[must_use]
    pub fn as_bytes(&self) -> &'a [u8] {
        self.content
    }

    /// Returns the arcs, from the root. There are at least two.
    pub fn arcs(&self) -> impl Iterator<Item = u64> + use<'a> {
        let mut rest = self.content;
        let mut values = iter::from_fn(move || {
            let (value, after) = split_arc(rest)?;
            rest = after;
            Some(value)
        });
        let first_two = values.next().map(|value| match value {
            0..40 => [0, value],
            40..80 => [1, value.saturating_sub(40)],
            80.. => [2, value.saturating_sub(80)],
        });
        first_two.into_iter().flatten().chain(values)
    }
}

/// Writes the arcs in decimal, with a dot between them, for example `1.0.9506.2.3`.
impl fmt::Display for Oid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, arc) in self.arcs().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

/// Decodes the encoded arc at the start of the content of an object identifier. Returns its value
/// and the octets after it, or `None` if the arc is not valid.
fn split_arc(content: &[u8]) -> Option<(u64, &[u8])> {
    if content.first() == Some(&0x80) {
        return None;
    }
    let mut value = 0_u64;
    let mut rest = content;
    while let Some((&octet, after)) = rest.split_first() {
        value = value.checked_mul(0x80)? | u64::from(octet & 0x7F);
        rest = after;
        if octet & 0x80 == 0 {
            return Some((value, rest));
        }
    }
    None
}

/// A bit string. It borrows its data octets.
///
/// `==` compares the octets, and the unused bits count. Two bit strings with the same value can
/// therefore be different. [`bit`](Self::bit) ignores the unused bits, so use it to compare values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BitString<'a> {
    /// The count of bits at the end of the last octet that are not part of the value.
    pub unused_bits: u8,
    /// The data octets.
    pub bytes: &'a [u8],
}

impl<'a> BitString<'a> {
    /// Makes a bit string from the content of a primitive element.
    ///
    /// The unused bits can have any value.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::InvalidValue`] if the content is empty, if the count of unused bits is
    /// more than 7, or if there are unused bits but no data octets.
    pub fn from_content(content: &'a [u8]) -> Result<Self, DecodeErrorKind> {
        let (&unused_bits, bytes) = content.split_first().ok_or(DecodeErrorKind::InvalidValue)?;
        if unused_bits > 7 || (bytes.is_empty() && unused_bits > 0) {
            return Err(DecodeErrorKind::InvalidValue);
        }
        Ok(Self { unused_bits, bytes })
    }

    /// Returns `true` if the bit at this index is set.
    ///
    /// Bit 0 is the most significant bit of the first data octet. An index after the last used bit
    /// gives `false`.
    #[must_use]
    pub fn bit(&self, index: usize) -> bool {
        let used = index.saturating_add(usize::from(self.unused_bits)) / 8 < self.bytes.len();
        let mask = 0x80_u8 >> (index % 8);
        let octet = self.bytes.get(index / 8).copied().unwrap_or_default();
        used && octet & mask != 0
    }
}

/// The parts of a string value.
///
/// A primitive string has one part. A constructed string has one part for each nested string.
///
/// `reader` is the reader that returned `tlv`. A part is the content of its element, so each part
/// of a bit string starts with its own count of unused bits. The function does not check the class
/// and the number of the tag of a part.
///
/// # Errors
///
/// The iterator returns an error of [`Reader::read`], or [`DecodeErrorKind::InvalidTag`] if a part
/// is constructed. It ends after the first error. The outer `Result` holds an error of
/// [`Reader::enter`], which accepts each constructed element at present.
pub fn string_parts<'a, 'b>(
    tlv: &Tlv<'a>,
    reader: &Reader<'a, 'b>,
) -> Result<impl Iterator<Item = Result<&'a [u8], DecodeError>> + use<'a, 'b>, DecodeError> {
    let constructed = tlv.tag.constructed;
    let primitive = (!constructed).then_some(Ok(tlv.content));
    let mut nested = constructed.then(|| reader.enter(tlv)).transpose()?;
    let parts = iter::from_fn(move || {
        let reader = nested.as_mut().filter(|reader| !reader.is_empty())?;
        let part = reader.read().and_then(|part| {
            if part.tag.constructed {
                return Err(DecodeError {
                    kind: DecodeErrorKind::InvalidTag,
                    layer: Layer::Ber,
                    offset: part.offset,
                });
            }
            Ok(part.content)
        });
        if part.is_err() {
            nested = None;
        }
        Some(part)
    });
    Ok(primitive.into_iter().chain(parts))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::ber::{Budget, Tag};
    use crate::limits::Limits;

    const INVALID: DecodeErrorKind = DecodeErrorKind::InvalidValue;

    fn ber_error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
        DecodeError {
            kind,
            layer: Layer::Ber,
            offset,
        }
    }

    /// Reads the first element of the input and returns its parts. An iterator that does not end
    /// gives 16 parts.
    fn parts_of<'a>(input: &'a [u8], limits: &Limits) -> Vec<Result<&'a [u8], DecodeError>> {
        let budget = Budget::new(limits);
        let mut r = Reader::new(input, &budget);
        let tlv = r.read().unwrap();
        string_parts(&tlv, &r).unwrap().take(16).collect()
    }

    #[test]
    fn decodes_the_object_identifiers_of_the_stack() {
        let cases: [(&[u8], &str); 5] = [
            // ACSE abstract syntax.
            (&[0x52, 0x01, 0x00, 0x01], "2.2.1.0.1"),
            // MMS abstract syntax.
            (&[0x28, 0xCA, 0x22, 0x02, 0x01], "1.0.9506.2.1"),
            // BER transfer syntax.
            (&[0x51, 0x01], "2.1.1"),
            // MMS application context.
            (&[0x28, 0xCA, 0x22, 0x02, 0x03], "1.0.9506.2.3"),
            // The context name in the reference capture.
            (&[0x28, 0xCA, 0x22, 0x01, 0x01], "1.0.9506.1.1"),
        ];
        for (bytes, text) in cases {
            assert_eq!(Oid::from_content(bytes).unwrap().to_string(), text);
        }
        assert_eq!(Oid::from_content(&[]), Err(INVALID));
        // An arc that does not end.
        assert_eq!(Oid::from_content(&[0x28, 0xCA]), Err(INVALID));
    }

    #[test]
    fn the_first_octets_of_an_object_identifier_give_two_arcs() {
        let cases: [(&[u8], [u64; 2]); 7] = [
            (&[0x00], [0, 0]),
            (&[0x27], [0, 39]),
            (&[0x28], [1, 0]),
            (&[0x4F], [1, 39]),
            (&[0x50], [2, 0]),
            (&[0x78], [2, 40]),
            (&[0x88, 0x37], [2, 999]),
        ];
        for (bytes, arcs) in cases {
            let oid = Oid::from_content(bytes).unwrap();
            assert_eq!(oid.arcs().collect::<Vec<_>>(), arcs, "{bytes:02X?}");
        }
        assert_eq!(
            Oid::from_content(&[0x88, 0x37]).unwrap().to_string(),
            "2.999"
        );
    }

    #[test]
    fn rejects_an_arc_that_starts_with_a_zero_digit() {
        assert_eq!(Oid::from_content(&[0x80, 0x01]), Err(INVALID));
        assert_eq!(Oid::from_content(&[0x28, 0x80, 0x01]), Err(INVALID));
        // The octet 0x80 is valid after the first octet of an arc.
        let oid = Oid::from_content(&[0x28, 0x81, 0x80, 0x00]).unwrap();
        assert_eq!(oid.to_string(), "1.0.16384");
    }

    #[test]
    fn an_arc_must_fit_in_64_bits() {
        let largest = [0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F];
        let too_large = [0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        let after_first = |arc: &[u8]| [&[0x28], arc].concat();

        let oid = Oid::from_content(&largest).unwrap();
        assert_eq!(oid.arcs().collect::<Vec<_>>(), [2, u64::MAX - 80]);
        let content = after_first(&largest);
        let oid = Oid::from_content(&content).unwrap();
        assert_eq!(oid.arcs().collect::<Vec<_>>(), [1, 0, u64::MAX]);

        assert_eq!(Oid::from_content(&too_large), Err(INVALID));
        assert_eq!(Oid::from_content(&after_first(&too_large)), Err(INVALID));
    }

    #[test]
    fn the_content_and_the_arcs_outlive_the_object_identifier() {
        fn read(content: &[u8]) -> (&[u8], impl Iterator<Item = u64>) {
            let oid = Oid::from_content(content).unwrap();
            (oid.as_bytes(), oid.arcs())
        }
        let (bytes, arcs) = read(&[0x51, 0x01]);
        assert_eq!(bytes, [0x51, 0x01]);
        assert_eq!(arcs.collect::<Vec<_>>(), [2, 1, 1]);
    }

    #[test]
    fn decodes_integers_and_bit_strings() {
        assert_eq!(decode_integer(&[0x00]), Ok(0));
        assert_eq!(decode_integer(&[0x7D, 0x00]), Ok(32_000));
        assert_eq!(decode_integer(&[0xFF]), Ok(-1));
        assert_eq!(decode_integer(&[0x00, 0x80]), Ok(128));
        assert_eq!(decode_integer(&[]), Err(INVALID));
        assert_eq!(decode_integer(&[0; 9]), Err(INVALID));
        let version = BitString::from_content(&[0x07, 0x80]).unwrap();
        assert_eq!(
            (version.unused_bits, version.bit(0), version.bit(1)),
            (7, true, false)
        );
        assert_eq!(BitString::from_content(&[0x08, 0x00]), Err(INVALID));
    }

    #[test]
    fn accepts_an_integer_that_is_not_minimal() {
        assert_eq!(decode_integer(&[0x00, 0x00, 0x80]), Ok(128));
        assert_eq!(decode_integer(&[0xFF, 0xFF]), Ok(-1));
        assert_eq!(decode_integer(&[0, 0, 0, 0, 0, 0, 0, 5]), Ok(5));
    }

    #[test]
    fn decodes_an_unsigned_integer() {
        assert_eq!(decode_unsigned(&[0x00]), Ok(0));
        assert_eq!(decode_unsigned(&[0x7F]), Ok(127));
        assert_eq!(decode_unsigned(&[0x00, 0xFF]), Ok(255));
        assert_eq!(decode_unsigned(&[0x01, 0x00]), Ok(256));
        // Not in the shortest form.
        assert_eq!(decode_unsigned(&[0x00, 0x00, 0x80]), Ok(128));
        let i64_max = i64::MAX.to_be_bytes();
        assert_eq!(decode_unsigned(&i64_max), Ok(i64::MAX.unsigned_abs()));
        assert_eq!(decode_unsigned(&[0; 9]), Ok(0));
        let largest = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(decode_unsigned(&largest), Ok(u64::MAX));

        for content in [
            &[][..],
            // Negative.
            &[0xFF],
            &[0x80],
            &[0x80, 0x00],
            &[0xFF; 8],
            // Nine octets that do not start with zero, and ten octets.
            &[0x01, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0xFF; 9],
            &[0; 10],
        ] {
            assert_eq!(decode_unsigned(content), Err(INVALID), "{content:02X?}");
        }
    }

    #[test]
    fn decodes_the_smallest_and_the_largest_integer() {
        assert_eq!(decode_integer(&i64::MIN.to_be_bytes()), Ok(i64::MIN));
        assert_eq!(decode_integer(&i64::MAX.to_be_bytes()), Ok(i64::MAX));
    }

    #[test]
    fn decodes_booleans() {
        assert_eq!(decode_bool(&[0x00]), Ok(false));
        assert_eq!(decode_bool(&[0xFF]), Ok(true));
        assert_eq!(decode_bool(&[0x01]), Ok(true));
        assert_eq!(decode_bool(&[]), Err(INVALID));
        assert_eq!(decode_bool(&[0x00, 0x00]), Err(INVALID));
    }

    #[test]
    fn a_bit_string_needs_a_valid_count_of_unused_bits() {
        assert_eq!(BitString::from_content(&[]), Err(INVALID));
        assert_eq!(BitString::from_content(&[0x01]), Err(INVALID));
        let empty = BitString::from_content(&[0x00]).unwrap();
        assert_eq!((empty.unused_bits, empty.bytes), (0, &[][..]));
        assert!(!empty.bit(0));
    }

    #[test]
    fn bit_is_false_after_the_last_used_bit() {
        // 13 used bits. The three unused bits are also set.
        let bits = BitString::from_content(&[0x03, 0xFF, 0xFF]).unwrap();
        assert!((0..13).all(|index| bits.bit(index)));
        for index in [13, 14, 15, 16, 24, usize::MAX] {
            assert!(!bits.bit(index), "{index}");
        }
    }

    #[test]
    fn bit_zero_is_the_most_significant_bit_of_the_first_octet() {
        let bits = BitString::from_content(&[0x00, 0x90, 0x01]).unwrap();
        let set: Vec<usize> = (0..16).filter(|&index| bits.bit(index)).collect();
        assert_eq!(set, [0, 3, 15]);
    }

    #[test]
    fn bit_accepts_each_field_value() {
        let bits = |unused_bits| BitString {
            unused_bits,
            bytes: &[0xFF, 0xFF],
        };
        assert!(bits(9).bit(6));
        assert!(!bits(9).bit(7));
        assert!(!bits(16).bit(0));
        assert!(!bits(u8::MAX).bit(0));
    }

    #[test]
    fn a_constructed_string_gives_each_part() {
        // OCTET STRING, constructed: two primitive parts "ab" and "c".
        let input = [0x24, 0x07, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c'];
        let budget = Budget::new(&Limits::default());
        let mut r = Reader::new(&input, &budget);
        let tlv = r.read().unwrap();
        let parts: Vec<&[u8]> = string_parts(&tlv, &r)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(parts, vec![&b"ab"[..], &b"c"[..]]);
    }

    #[test]
    fn each_string_form_gives_its_parts() {
        let cases: [(&[u8], &[&[u8]]); 5] = [
            // Primitive. The content is not a series of elements.
            (&[0x04, 0x02, b'a', b'b'], &[b"ab"]),
            (&[0x04, 0x00], &[b""]),
            // Constructed, with an indefinite length.
            (
                &[
                    0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00,
                ],
                &[b"ab", b"c"],
            ),
            (&[0x24, 0x00], &[]),
            // The class and the number of the tag of a part have no effect.
            (&[0xA1, 0x05, 0x82, 0x01, b'a', 0x0C, 0x00], &[b"a", b""]),
        ];
        for (input, expected) in cases {
            let parts: Result<Vec<_>, _> =
                parts_of(input, &Limits::default()).into_iter().collect();
            assert_eq!(parts.unwrap(), expected, "{input:02X?}");
        }
    }

    #[test]
    fn a_constructed_part_is_an_invalid_tag_and_ends_the_iterator() {
        let input = [
            0x24, 0x0A, 0x04, 0x01, b'a', 0x24, 0x02, 0x04, 0x00, 0x04, 0x01, b'b',
        ];
        assert_eq!(
            parts_of(&input, &Limits::default()),
            [
                Ok(&b"a"[..]),
                Err(ber_error(DecodeErrorKind::InvalidTag, 5))
            ]
        );
    }

    #[test]
    fn a_truncated_part_gives_one_error_and_ends_the_iterator() {
        let input = [0x24, 0x06, 0x04, 0x01, b'a', 0x04, 0x05, b'b'];
        assert_eq!(
            parts_of(&input, &Limits::default()),
            [Ok(&b"a"[..]), Err(ber_error(DecodeErrorKind::Truncated, 5))]
        );
    }

    #[test]
    fn the_parts_do_not_borrow_the_element_or_the_reader() {
        let input = [0x24, 0x03, 0x04, 0x01, b'a', 0x05, 0x00];
        let budget = Budget::new(&Limits::default());
        let mut r = Reader::new(&input, &budget);
        let mut parts = {
            let tlv = r.read().unwrap();
            string_parts(&tlv, &r).unwrap()
        };
        assert_eq!(r.read().unwrap().tag, Tag::universal(5));
        assert_eq!(parts.next(), Some(Ok(&b"a"[..])));
    }

    #[test]
    fn the_parts_count_for_the_limits_of_the_pdu() {
        let input = [0x24, 0x04, 0x04, 0x00, 0x04, 0x00];
        let depth = Limits {
            max_ber_depth: 1,
            ..Limits::default()
        };
        assert_eq!(
            parts_of(&input, &depth),
            [Err(ber_error(DecodeErrorKind::DepthExceeded, 2))]
        );
        let elements = Limits {
            max_ber_elements: 2,
            ..Limits::default()
        };
        assert_eq!(
            parts_of(&input, &elements),
            [
                Ok(&[][..]),
                Err(ber_error(DecodeErrorKind::ElementLimit, 4))
            ]
        );
    }

    proptest! {
        #[test]
        fn no_input_makes_a_value_decoder_panic(
            // A short input is often a valid object identifier or a valid integer.
            bytes in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..12),
                proptest::collection::vec(any::<u8>(), 0..512),
            ],
            unused_bits in any::<u8>(),
            index in any::<usize>(),
            constructed in any::<bool>(),
        ) {
            let _ = decode_integer(&bytes);
            if let Ok(value) = decode_unsigned(&bytes) {
                // A signed integer has the same value, unless it is too large for an `i64`.
                let signed = decode_integer(&bytes).ok().map(i64::cast_unsigned);
                prop_assert!(signed.is_none_or(|signed| signed == value));
            }
            let _ = decode_bool(&bytes);

            if let Ok(oid) = Oid::from_content(&bytes) {
                let ends = bytes.iter().filter(|&&octet| octet < 0x80).count();
                prop_assert_eq!(oid.arcs().count(), ends.saturating_add(1));
                prop_assert_eq!(oid.to_string().split('.').count(), oid.arcs().count());
            }

            let any_fields = BitString { unused_bits, bytes: &bytes };
            for bits in BitString::from_content(&bytes).into_iter().chain([any_fields]) {
                let _ = bits.bit(index);
                let _ = (0..5_000).filter(|&index| bits.bit(index)).count();
            }

            let budget = Budget::new(&Limits::default());
            let reader = Reader::new(&bytes, &budget);
            let tlv = Tlv {
                tag: Tag { constructed, ..Tag::universal(4) },
                content: &bytes,
                indefinite: false,
                offset: 0,
                content_offset: 0,
            };
            // Each part uses two octets or more, so an iterator that ends gives fewer than 512.
            let count = string_parts(&tlv, &reader).unwrap().take(512).count();
            prop_assert!(count < 512);
        }
    }
}
