// SPDX-License-Identifier: GPL-3.0-or-later

//! The identifier octets of an element (X.690, clause 8.1.2).

use crate::error::DecodeErrorKind;

/// The class of a tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "two bits of the first octet hold the class, so BER has exactly four classes"
)]
pub enum Class {
    /// The types that ASN.1 defines.
    Universal,
    /// The types of one application, for example the PDUs of ACSE.
    Application,
    /// The fields of one structure or the alternatives of one choice.
    Context,
    /// The types of one organization.
    Private,
}

/// The tag of an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tag {
    /// The class.
    pub class: Class,
    /// Is `true` if the content is a series of elements, and `false` if it is a value.
    pub constructed: bool,
    /// The number in the class.
    pub number: u32,
}

impl Tag {
    /// Makes a primitive tag of the class [`Class::Universal`].
    #[must_use]
    pub const fn universal(number: u32) -> Self {
        Self::primitive(Class::Universal, number)
    }

    /// Makes a primitive tag of the class [`Class::Application`].
    #[must_use]
    pub const fn application(number: u32) -> Self {
        Self::primitive(Class::Application, number)
    }

    /// Makes a primitive tag of the class [`Class::Context`].
    #[must_use]
    pub const fn context(number: u32) -> Self {
        Self::primitive(Class::Context, number)
    }

    const fn primitive(class: Class, number: u32) -> Self {
        Self {
            class,
            constructed: false,
            number,
        }
    }

    /// Returns the same tag in its constructed form.
    #[must_use]
    pub const fn constructed(self) -> Self {
        Self {
            constructed: true,
            ..self
        }
    }

    /// Decodes the tag at the start of the input.
    ///
    /// Returns the tag and the count of octets that it used.
    ///
    /// # Errors
    ///
    /// - [`DecodeErrorKind::Truncated`] if the input ends before the end of the tag.
    /// - [`DecodeErrorKind::InvalidTag`] if the number is not in its shortest form, or if it does
    ///   not fit in a `u32`.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), DecodeErrorKind> {
        let (&first, rest) = input.split_first().ok_or(DecodeErrorKind::Truncated)?;
        let class = match first >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::Context,
            _ => Class::Private,
        };
        let constructed = first & 0x20 != 0;
        let tag = |number| Self {
            class,
            constructed,
            number,
        };
        let low = first & 0x1F;
        if low != 0x1F {
            return Ok((tag(u32::from(low)), 1));
        }

        if rest.first() == Some(&0x80) {
            return Err(DecodeErrorKind::InvalidTag);
        }
        let mut number = 0_u32;
        for (&octet, used) in rest.iter().zip(2_usize..) {
            let shifted = number
                .checked_mul(0x80)
                .ok_or(DecodeErrorKind::InvalidTag)?;
            number = shifted | u32::from(octet & 0x7F);
            if octet & 0x80 == 0 {
                if number < 0x1F {
                    return Err(DecodeErrorKind::InvalidTag);
                }
                return Ok((tag(number), used));
            }
        }
        Err(DecodeErrorKind::Truncated)
    }

    /// Returns the count of octets that the encoded tag uses.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self.number {
            0..=0x1E => 1,
            0x1F..=0x7F => 2,
            0x80..=0x3FFF => 3,
            0x4000..=0x1F_FFFF => 4,
            0x20_0000..=0x0FFF_FFFF => 5,
            0x1000_0000.. => 6,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_low_and_high_tag_numbers() {
        assert_eq!(
            Tag::decode(&[0xA0]).unwrap(),
            (Tag::context(0).constructed(), 1)
        );
        assert_eq!(
            Tag::decode(&[0x60]).unwrap(),
            (Tag::application(0).constructed(), 1)
        );
        assert_eq!(Tag::decode(&[0x02]).unwrap(), (Tag::universal(2), 1));
        // MMS uses context tags above 30, for example [70].
        assert_eq!(
            Tag::decode(&[0xBF, 0x46]).unwrap(),
            (Tag::context(70).constructed(), 2)
        );
        assert_eq!(
            Tag::decode(&[0x9F, 0x81, 0x00]).unwrap(),
            (Tag::context(128), 3)
        );
    }

    #[test]
    fn rejects_tags_that_ber_forbids() {
        assert_eq!(Tag::decode(&[]), Err(DecodeErrorKind::Truncated));
        assert_eq!(Tag::decode(&[0x1F]), Err(DecodeErrorKind::Truncated));
        // Leading zero. The number of the second one is 31, so only the zero is wrong.
        assert_eq!(
            Tag::decode(&[0x1F, 0x80, 0x01]),
            Err(DecodeErrorKind::InvalidTag)
        );
        assert_eq!(
            Tag::decode(&[0x1F, 0x80, 0x1F]),
            Err(DecodeErrorKind::InvalidTag)
        );
        // Number below 31.
        assert_eq!(Tag::decode(&[0x1F, 0x1E]), Err(DecodeErrorKind::InvalidTag));
        // Above u32.
        assert_eq!(
            Tag::decode(&[0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
            Err(DecodeErrorKind::InvalidTag)
        );
    }

    #[test]
    fn encoded_len_agrees_with_the_shortest_encoding() {
        let encodings: [(u32, &[u8]); 12] = [
            (0, &[0xC0]),
            (30, &[0xDE]),
            (31, &[0xDF, 0x1F]),
            (0x7F, &[0xDF, 0x7F]),
            (0x80, &[0xDF, 0x81, 0x00]),
            (0x3FFF, &[0xDF, 0xFF, 0x7F]),
            (0x4000, &[0xDF, 0x81, 0x80, 0x00]),
            (0x1F_FFFF, &[0xDF, 0xFF, 0xFF, 0x7F]),
            (0x20_0000, &[0xDF, 0x81, 0x80, 0x80, 0x00]),
            (0x0FFF_FFFF, &[0xDF, 0xFF, 0xFF, 0xFF, 0x7F]),
            (0x1000_0000, &[0xDF, 0x81, 0x80, 0x80, 0x80, 0x00]),
            (u32::MAX, &[0xDF, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F]),
        ];
        for (number, octets) in encodings {
            let tag = Tag {
                class: Class::Private,
                constructed: false,
                number,
            };
            assert_eq!(Tag::decode(octets), Ok((tag, octets.len())));
            assert_eq!(tag.encoded_len(), octets.len());
        }
    }
}
