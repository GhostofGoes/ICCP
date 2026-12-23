// SPDX-License-Identifier: GPL-3.0-or-later

//! The names of MMS objects.
//!
//! The scope of an object gives the form of its name. In TASE.2, an object of the scope VCC has a
//! VMD-specific name, and an object of the scope ICC has a domain-specific name.
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::mms::name::{Identifier, ObjectName};
//!
//! let name = ObjectName::DomainSpecific {
//!     domain: Identifier::from_bytes(b"TEST"),
//!     item: Identifier::from_bytes(b"A1"),
//! };
//! let mut buf = [0; 16];
//! let mut writer = Writer::new(&mut buf);
//! name.encode(&mut writer)?;
//! assert_eq!(writer.as_bytes(), b"\xA1\x0A\x1A\x04TEST\x1A\x02A1");
//! # Ok::<(), tase2::error::EncodeError>(())
//! ```
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::{mms_error, only_element, read_required, skip_unknown_fields};
use crate::ber::{Reader, Tag, Tlv, Writer};
use crate::dialect::{DecodeCtx, Deviation};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};

/// The tag of an identifier with no context tag, a `VisibleString`.
pub(super) const IDENTIFIER: Tag = Tag::universal(26);

// The three forms of an object name.
const VMD_SPECIFIC: Tag = Tag::context(0);
const DOMAIN_SPECIFIC: Tag = Tag::context(1).constructed();
const AA_SPECIFIC: Tag = Tag::context(2);

/// The largest number of octets in a standard identifier.
const MAX_IDENTIFIER_LEN: usize = 32;

/// An identifier: the name of a domain, or of an object in its scope.
///
/// It can hold any octets, so a user can build each value. [`is_standard`](Self::is_standard) gives
/// the rule of MMS for an identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identifier<'a>(&'a [u8]);

impl<'a> Identifier<'a> {
    /// Makes an identifier from its octets, and applies no rule to them.
    #[must_use]
    pub const fn from_bytes(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Returns the octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Returns the text, or `None` if the octets are not UTF-8. A standard identifier always has a
    /// text.
    #[must_use]
    pub fn as_str(&self) -> Option<&'a str> {
        str::from_utf8(self.0).ok()
    }

    /// Returns `true` for a standard identifier, which has 1 to 32 octets. Each one is a letter, a
    /// digit, `$`, or `_`, and the first one is not a digit. A letter is one of `A` to `Z` and `a`
    /// to `z`.
    #[must_use]
    pub fn is_standard(&self) -> bool {
        (1..=MAX_IDENTIFIER_LEN).contains(&self.0.len()) && first_wrong_octet(self.0).is_none()
    }

    /// Writes the identifier in front of the octets that the writer holds, with the universal tag
    /// `1A`.
    ///
    /// The function applies no rule to the identifier, and a decoder can reject the result.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if the identifier has more than `u32::MAX` octets.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.octets(IDENTIFIER, self.0)
    }
}

/// Returns the first octet that a standard identifier does not have at that position.
fn first_wrong_octet(bytes: &[u8]) -> Option<u8> {
    let is_permitted = |octet: &u8| octet.is_ascii_alphanumeric() || b"$_".contains(octet);
    let first_digit = bytes.first().filter(|octet| octet.is_ascii_digit());
    let wrong = first_digit.or_else(|| bytes.iter().find(|octet| !is_permitted(octet)));
    wrong.copied()
}

/// The name of an object, in one of the three scopes of MMS.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "MMS has exactly three scopes for the name of an object"
)]
pub enum ObjectName<'a> {
    /// The name of an object of the whole virtual manufacturing device (VMD) (`80`).
    VmdSpecific(Identifier<'a>),
    /// The name of an object of one domain (`A1`).
    DomainSpecific {
        /// The name of the domain.
        domain: Identifier<'a>,
        /// The name of the object in the domain.
        item: Identifier<'a>,
    },
    /// The name of an object of one application association (AA) (`82`). The sources disagree on
    /// the form of this name, and the decoder accepts the primitive form only.
    AaSpecific(Identifier<'a>),
}

impl ObjectName<'_> {
    /// Writes the name in front of the octets that the writer holds.
    ///
    /// The function applies no rule to the identifiers, and a decoder can reject the result.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::VmdSpecific(name) => w.octets(VMD_SPECIFIC, name.as_bytes()),
            Self::DomainSpecific { domain, item } => w.all_or_none(|w| {
                let start = w.mark();
                item.encode(w)?;
                domain.encode(w)?;
                w.wrap(DOMAIN_SPECIFIC, start)
            }),
            Self::AaSpecific(name) => w.octets(AA_SPECIFIC, name.as_bytes()),
        }
    }

    /// Writes the name inside an element with this explicit tag.
    pub(super) fn encode_explicit(&self, tag: Tag, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.all_or_none(|w| {
            let start = w.mark();
            self.encode(w)?;
            w.wrap(tag, start)
        })
    }
}

/// Decodes the object name inside `tlv`, which has an explicit tag. `parent` is the reader that
/// returned `tlv`.
pub(super) fn decode_explicit_name<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ObjectName<'a>, DecodeError> {
    let (name, content) = only_element(tlv, parent)?;
    decode_object_name(&name, &content, ctx)
}

/// Decodes an object name. `parent` is the reader that returned `tlv`.
pub(crate) fn decode_object_name<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ObjectName<'a>, DecodeError> {
    match tlv.tag {
        VMD_SPECIFIC => decode_identifier(tlv, ctx).map(ObjectName::VmdSpecific),
        DOMAIN_SPECIFIC => {
            let mut fields = parent.enter(tlv)?;
            let domain = decode_identifier(&read_required(&mut fields, tlv, IDENTIFIER)?, ctx)?;
            let item = decode_identifier(&read_required(&mut fields, tlv, IDENTIFIER)?, ctx)?;
            skip_unknown_fields(&mut fields, ctx)?;
            Ok(ObjectName::DomainSpecific { domain, item })
        }
        AA_SPECIFIC => decode_identifier(tlv, ctx).map(ObjectName::AaSpecific),
        _ => Err(mms_error(DecodeErrorKind::InvalidTag, tlv.offset)),
    }
}

/// Decodes the content of an identifier. The caller examines the tag, which must be primitive.
pub(super) fn decode_identifier<'a>(
    tlv: &Tlv<'a>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Identifier<'a>, DecodeError> {
    let bytes = tlv.content;
    if bytes.is_empty() {
        return Err(mms_error(DecodeErrorKind::InvalidValue, tlv.offset));
    }
    if bytes.len() > MAX_IDENTIFIER_LEN {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let deviation = Deviation::MmsIdentifierTooLong { len };
        ctx.tolerate(deviation, Layer::Mms, tlv.offset)?;
    }
    if let Some(octet) = first_wrong_octet(bytes) {
        let deviation = Deviation::MmsIdentifierCharacter { octet };
        ctx.tolerate(deviation, Layer::Mms, tlv.offset)?;
    }
    Ok(Identifier(bytes))
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;
    use crate::dialect::Mode;
    use crate::mms::testutil::{
        LIMITS, arb_name, assert_all_or_none, assert_both, assert_deviations, ber_error,
        check_modes, decode_first, domain_specific, element, for_each_change, id, run, tags_except,
        unknown_field, written,
    };
    use crate::testdata::hex;

    type Outcome<'a> = Result<ObjectName<'a>, DecodeError>;

    fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<'a> {
        decode_first(decode_object_name, input, ctx)
    }

    fn wrong(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(mms_error(kind, offset))
    }

    /// One name of each form, with its encoding.
    const VECTORS: [(&[u8], ObjectName<'_>); 3] = [
        (
            &hex!("800d54415345325f56657273696f6e"),
            ObjectName::VmdSpecific(id(b"TASE2_Version")),
        ),
        (
            &hex!("a10b1a04544553541a03415f24"),
            domain_specific(b"TEST", b"A_$"),
        ),
        (&hex!("82026139"), ObjectName::AaSpecific(id(b"a9"))),
    ];

    #[test]
    fn decodes_the_three_forms_of_an_object_name() {
        for (octets, name) in VECTORS {
            assert_both(decode, octets, &Ok(name));
            assert_eq!(written(|w| name.encode(w)), octets);
        }
        // The same domain-specific name with an indefinite length.
        assert_both(
            decode,
            &hex!("a1801a04544553541a03415f240000"),
            &Ok(domain_specific(b"TEST", b"A_$")),
        );
    }

    #[test]
    fn a_name_with_another_tag_is_an_error() {
        for tag in tags_except(&[]) {
            let expected = wrong(DecodeErrorKind::InvalidTag, 0);
            if ![0x80, 0xA1, 0x82].contains(&tag) {
                assert_both(decode, &[tag, 0x03, 0x1A, 0x01, b'A'], &expected);
            }
            // A field of a domain-specific name.
            if tag != 0x1A {
                let expected = wrong(DecodeErrorKind::InvalidTag, 2);
                assert_both(
                    decode,
                    &[0xA1, 0x06, tag, 1, b'A', 0x1A, 1, b'B'],
                    &expected,
                );
                let expected = wrong(DecodeErrorKind::InvalidTag, 5);
                assert_both(
                    decode,
                    &[0xA1, 0x06, 0x1A, 1, b'A', tag, 1, b'B'],
                    &expected,
                );
            }
        }
    }

    #[test]
    fn an_identifier_follows_the_two_modes() {
        let too_long = |len| Deviation::MmsIdentifierTooLong { len };
        let character = |octet| Deviation::MmsIdentifierCharacter { octet };
        let letters = [b'A'; 200];
        // Each row has an identifier with its deviations, in the order of the reports.
        let cases: [(&[u8], &[Deviation]); 13] = [
            (b"TASE2_Version", &[]),
            (b"$", &[]),
            (b"_9z", &[]),
            (&letters[..32], &[]),
            (&letters[..33], &[too_long(33)]),
            (&letters[..127], &[too_long(127)]),
            (&letters, &[too_long(200)]),
            (b"TASE.2_Version", &[character(0x2E)]),
            (b"9A", &[character(0x39)]),
            // The deviation has the first wrong octet only.
            (b"9.A", &[character(0x39)]),
            (b"A.9-", &[character(0x2E)]),
            (b"\xFF\x00", &[character(0xFF)]),
            (
                b"A-0123456789012345678901234567890",
                &[too_long(33), character(0x2D)],
            ),
        ];
        for (bytes, deviations) in cases {
            let at = |offset| deviations.iter().map(move |deviation| (*deviation, offset));
            let assert_name = |input: &[u8], seen: Vec<_>, name| {
                if seen.is_empty() {
                    assert_both(decode, input, &Ok(name));
                } else {
                    assert_deviations(decode, input, &seen, &Ok(name));
                }
            };
            let name = ObjectName::VmdSpecific(id(bytes));
            assert_name(&element(0x80, bytes), at(0).collect(), name);
            let name = ObjectName::AaSpecific(id(bytes));
            assert_name(&element(0x82, bytes), at(0).collect(), name);

            // Both parts of a domain-specific name follow the same rule.
            let part = element(0x1A, bytes);
            if part.len() < 60 {
                let input = element(0xA1, &[&part[..], &part].concat());
                let seen = at(2).chain(at(2 + part.len())).collect();
                assert_name(&input, seen, domain_specific(bytes, bytes));
            }
        }
    }

    #[test]
    fn an_empty_identifier_is_an_error_in_both_modes() {
        for (input, offset) in [
            (&[0x80, 0x00][..], 0),
            (&[0x82, 0x00], 0),
            (&[0xA1, 0x05, 0x1A, 0x00, 0x1A, 0x01, b'A'], 2),
            (&[0xA1, 0x05, 0x1A, 0x01, b'A', 0x1A, 0x00], 5),
        ] {
            assert_both(decode, input, &wrong(DecodeErrorKind::InvalidValue, offset));
        }
    }

    #[test]
    fn an_unknown_field_follows_the_two_modes() {
        // A third identifier, and a context field with the number 5.
        let input = [
            0xA1, 0x0D, 0x1A, 1, b'A', 0x1A, 1, b'B', 0x1A, 1, b'.', 0xA5, 2, 0x05, 0x00,
        ];
        assert_deviations(
            decode,
            &input,
            &[(unknown_field(26), 8), (unknown_field(5), 11)],
            &Ok(domain_specific(b"A", b"B")),
        );
        // The unknown field does not end. The error has the layer of the reader.
        let input = [0xA1, 0x08, 0x1A, 1, b'A', 0x1A, 1, b'B', 0x05, 0x01];
        let truncated = Err(ber_error(DecodeErrorKind::Truncated, 8));
        assert_both(decode, &input, &truncated);
    }

    #[test]
    fn a_missing_field_is_an_error() {
        for fields in [&[][..], &[0x1A, 0x01, b'A']] {
            let definite = element(0xA1, fields);
            let indefinite = [&[0xA1, 0x80], fields, &[0x00, 0x00]].concat();
            for input in [definite, indefinite] {
                assert_both(decode, &input, &wrong(DecodeErrorKind::InvalidValue, 0));
            }
        }
    }

    #[test]
    fn an_identifier_gives_its_text_and_its_rule() {
        let name = id(b"TASE2_Version");
        assert!(name.is_standard());
        assert_eq!(name.as_str(), Some("TASE2_Version"));
        assert_eq!(name.as_bytes(), b"TASE2_Version");
        assert!(!id(b"9x").is_standard());
        assert_eq!(id(b"9x").as_str(), Some("9x"));
        assert_eq!(id(&[0xFF]).as_str(), None);
        assert_eq!(written(|w| id(b"A").encode(w)), [0x1A, 0x01, 0x41]);

        let letters = [b'z'; 33];
        for (bytes, is_standard) in [
            (&b""[..], false),
            (b"9", false),
            (b"_", true),
            (b"$9", true),
            (b"a.", false),
            (&letters[..32], true),
            (&letters, false),
        ] {
            assert_eq!(id(bytes).is_standard(), is_standard, "{bytes:02X?}");
        }
        for octet in 0..=u8::MAX {
            let is_permitted =
                matches!(octet, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'$' | b'_');
            assert_eq!(
                id(&[b'A', octet]).is_standard(),
                is_permitted,
                "{octet:02X}"
            );
        }
    }

    #[test]
    fn the_encoders_apply_no_rule_to_an_identifier() {
        for bytes in [&b""[..], b"9", b"\xFF.", &[b'A'; 40]] {
            assert_eq!(written(|w| id(bytes).encode(w)), element(0x1A, bytes));
            let name = ObjectName::VmdSpecific(id(bytes));
            assert_eq!(written(|w| name.encode(w)), element(0x80, bytes));
            let name = ObjectName::AaSpecific(id(bytes));
            assert_eq!(written(|w| name.encode(w)), element(0x82, bytes));
            let name = domain_specific(bytes, b"A");
            let fields = [&element(0x1A, bytes)[..], &[0x1A, 0x01, b'A']].concat();
            assert_eq!(written(|w| name.encode(w)), element(0xA1, &fields));
        }
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        assert_all_or_none(|w| id(b"ABC").encode(w));
        for (_, name) in VECTORS {
            assert_all_or_none(|w| name.encode(w));
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        if let Some(name) = check_modes(decode, input) {
            let octets = written(|w| name.encode(w));
            assert!(octets.len() <= input.len());
            assert_eq!(run(decode, Mode::Tolerant, &LIMITS, &octets).0, Ok(name));
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        for (vector, _) in VECTORS {
            for_each_change(vector, check);
        }
    }

    /// Octets that look like a domain-specific name.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let tag = prop_oneof![4 => Just(0x1A), 1 => any::<u8>()];
        let field = (tag, vec(any::<u8>(), 0..10)).prop_map(|(tag, octets)| element(tag, &octets));
        vec(field, 0..5).prop_map(|fields| element(0xA1, &fields.concat()))
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_octets()],
        ) {
            check(&input);
        }

        #[test]
        fn an_encoded_name_decodes_to_the_same_name(name in arb_name()) {
            let octets = written(|w| name.encode(w));
            let (result, deviations) = run(decode, Mode::Tolerant, &LIMITS, &octets);
            prop_assert_eq!(result, Ok(name));

            let identifiers = match name {
                ObjectName::VmdSpecific(id) | ObjectName::AaSpecific(id) => vec![id],
                ObjectName::DomainSpecific { domain, item } => vec![domain, item],
            };
            let is_standard = identifiers.iter().all(Identifier::is_standard);
            prop_assert_eq!(is_standard, deviations.is_empty());
            prop_assert_eq!(is_standard, run(decode, Mode::Strict, &LIMITS, &octets).0.is_ok());
        }
    }
}
