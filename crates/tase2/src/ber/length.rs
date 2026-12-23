// SPDX-License-Identifier: GPL-3.0-or-later

//! The length octets of an element (X.690, clause 8.1.3).

use crate::error::DecodeErrorKind;

/// The most octets that the decoder accepts after the first octet of a long-form length.
///
/// BER permits 126. Four are sufficient for each length up to `u32::MAX`.
const MAX_LONG_FORM_OCTETS: usize = 4;

/// The length of the content of an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a BER length is definite or indefinite, and there is no third form"
)]
pub enum Length {
    /// The content has this count of octets.
    Definite(usize),
    /// The content continues to the end-of-contents octets.
    Indefinite,
}

impl Length {
    /// Decodes the length at the start of the input.
    ///
    /// Returns the length and the count of octets that it used. BER permits a definite length that
    /// is not in its shortest form, so the decoder accepts it. The limit is four octets after the
    /// first one, although BER permits more. The length can be larger than the rest of the input.
    ///
    /// # Errors
    ///
    /// - [`DecodeErrorKind::Truncated`] if the input ends before the end of the length.
    /// - [`DecodeErrorKind::InvalidLength`] if the first octet is the reserved value `0xFF`, if it
    ///   announces more than four octets, or if the length does not fit in a `usize`.
    #[inline]
    pub fn decode(input: &[u8]) -> Result<(Self, usize), DecodeErrorKind> {
        let (&first, rest) = input.split_first().ok_or(DecodeErrorKind::Truncated)?;
        if first < 0x80 {
            return Ok((Self::Definite(usize::from(first)), 1));
        }
        if first == 0x80 {
            return Ok((Self::Indefinite, 1));
        }

        let count = usize::from(first & 0x7F);
        if count > MAX_LONG_FORM_OCTETS {
            return Err(DecodeErrorKind::InvalidLength);
        }
        let octets = rest.get(..count).ok_or(DecodeErrorKind::Truncated)?;
        let value = octets
            .iter()
            .fold(0_u32, |value, &octet| value << 8 | u32::from(octet));
        let length = usize::try_from(value).map_err(|_| DecodeErrorKind::InvalidLength)?;
        Ok((Self::Definite(length), count.saturating_add(1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_each_length_form() {
        assert_eq!(Length::decode(&[0x7F]).unwrap(), (Length::Definite(127), 1));
        assert_eq!(
            Length::decode(&[0x81, 0xA3]).unwrap(),
            (Length::Definite(163), 2)
        );
        assert_eq!(
            Length::decode(&[0x82, 0x01, 0x00]).unwrap(),
            (Length::Definite(256), 3)
        );
        // Not minimal, legal in BER.
        assert_eq!(
            Length::decode(&[0x83, 0x00, 0x00, 0x05]).unwrap(),
            (Length::Definite(5), 4)
        );
        assert_eq!(Length::decode(&[0x80]).unwrap(), (Length::Indefinite, 1));
        // More than 4 octets.
        assert_eq!(
            Length::decode(&[0x85, 1, 2, 3, 4, 5]),
            Err(DecodeErrorKind::InvalidLength)
        );
        // Reserved.
        assert_eq!(Length::decode(&[0xFF]), Err(DecodeErrorKind::InvalidLength));
        assert_eq!(
            Length::decode(&[0x82, 0x01]),
            Err(DecodeErrorKind::Truncated)
        );
    }

    #[test]
    fn decodes_the_largest_length_and_rejects_empty_input() {
        let largest = usize::try_from(u32::MAX).unwrap();
        assert_eq!(
            Length::decode(&[0x84, 0xFF, 0xFF, 0xFF, 0xFF]),
            Ok((Length::Definite(largest), 5))
        );
        assert_eq!(Length::decode(&[]), Err(DecodeErrorKind::Truncated));
    }
}
