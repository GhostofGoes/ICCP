// SPDX-License-Identifier: GPL-3.0-or-later

//! ACSE, the association control (X.227), with its five application protocol data units (APDUs).
//!
//! The input of [`decode`] is one value of the presentation context of ACSE. The user data of a
//! session SPDU holds it:
//!
//! | APDU | Purpose | SPDU |
//! |---|---|---|
//! | [`Apdu::Aarq`] | Asks for an association | CONNECT |
//! | [`Apdu::Aare`] | Accepts or rejects an association | ACCEPT or REFUSE |
//! | [`Apdu::Rlrq`] | Asks for the release of an association | FINISH |
//! | [`Apdu::Rlre`] | Answers the request for a release | DISCONNECT or NOT FINISHED |
//! | [`Apdu::Abrt`] | Ends an association at once | ABORT |
//!
//! ```
//! use tase2::acse::{self, Aarq, AeQualifier, Apdu, AppContext, External};
//! use tase2::ber::{Oid, Writer};
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//!
//! // The user information is one value of the presentation context 3.
//! let mut information = External::new(&[0xA8, 0x00]);
//! information.indirect_reference = Some(3);
//! // The context name is 1.0.9506.2.3.
//! let mut aarq = Aarq::new(Oid::from_content(&[0x28, 0xCA, 0x22, 0x02, 0x03])?);
//! aarq.called_ae_qualifier = Some(AeQualifier::Form2(2));
//! aarq.user_information = Some(information);
//!
//! let mut buf = [0; 128];
//! let mut writer = Writer::new(&mut buf);
//! Apdu::Aarq(aarq).encode(&mut writer)?;
//!
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! assert_eq!(acse::decode(writer.as_bytes(), &mut ctx)?, Apdu::Aarq(aarq));
//! assert_eq!(AppContext::of(&aarq.context_name), AppContext::Mms2_3);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Rules of the decoder
//!
//! - A field that the decoder reads has one accepted form. A field with an explicit tag, a list, or
//!   a group is constructed. An integer, an object identifier, or a bit string with an implicit tag
//!   is primitive. X.690 also permits a bit string in the constructed form, but a borrowed field
//!   cannot hold it. The decoder does not support that form.
//! - A field of an APDU that the decoder skips can have either form. The data value descriptor of
//!   an `EXTERNAL` must be primitive, although the decoder also skips it.
//! - The decoder skips some of the fields that X.227 and X.227 bis define, because this crate does
//!   not use them. The documentation of [`decode`] names them for each APDU. Such a field is not an
//!   unknown field, but the decoded value does not show that it was there.
//! - In an AARQ, the decoder also skips each field that X.227 does not define, because X.227 7.4
//!   tells a receiver to ignore it. In each other APDU, an unknown field is an error (X.227
//!   7.3.3.4). It is the deviation [`Deviation::UnknownField`], and the tolerant mode skips the
//!   field.
//! - The fields of an APDU have the order of their definition. This is not always the order of the
//!   tag numbers. A field that comes after a later one, or after an equal one, is the deviation
//!   [`Deviation::FieldOrder`]. An unknown field has no position in this order.
//! - An `EXTERNAL` has a fixed order of fields. A wrong order or an unknown field there is
//!   [`DecodeErrorKind::InvalidTag`] in both modes.
//! - The user information of an APDU holds at most one value. X.227 permits more of them.
//! - The decoder does not judge the values, for example the protocol version, the context name, a
//!   result, or a reason. It accepts each combination of the forms of a title and a qualifier.
//! - The decoder does not look into a directory name, a relative distinguished name, or an
//!   authentication value. The authentication of a peer is the work of a later layer.
//!
//! The tolerant mode can report a deviation and then return an error.
//!
//! # Errors of the decoder
//!
//! An error of the BER reader has [`Layer::Ber`], and each other error has [`Layer::Acse`]. The
//! offset is the position of the element that is wrong, from the start of the input.
//!
//! - [`DecodeErrorKind::UnknownPdu`] if the outer element is not one of the five APDUs.
//! - [`DecodeErrorKind::InvalidTag`] if an element has a tag or a form that is not permitted at its
//!   position.
//! - [`DecodeErrorKind::InvalidLength`] if octets follow the APDU.
//! - [`DecodeErrorKind::InvalidValue`] in these cases:
//!   - A value is not valid.
//!   - A field that the decoder reads occurs two times.
//!   - An element that must hold exactly one element holds none, or more than one.
//!   - A required field is missing. The offset is the position of the element that must hold it.
//! - [`DecodeErrorKind::Rejected`] in the strict mode for each deviation.
//! - Each error of [`Reader::read`].
//!
//! # Evidence
//!
//! The tolerant mode accepts two deviations. Each one has a fact behind it, with a status and the
//! sources in the [evidence register][evidence]:
//!
//! - [`Deviation::FieldOrder`]: a real product sends the fields of an AARQ and an AARE in the order
//!   of the definition. Status: Confirmed.
//! - [`Deviation::UnknownField`]: a receiver ignores an undefined field in an AARQ only. Status:
//!   Unverified.
//!
//! The decoder accepts these variations in both modes, and it reports nothing:
//!
//! - The name of the application context is 1.0.9506.2.3 or 1.0.9506.1.1. Status: Confirmed.
//! - An AARE has no [`diagnostic`](Aare::diagnostic), although X.227 requires the field. No source
//!   shows a peer that omits it.
//! - An `EXTERNAL` has no reference, although X.690 8.18.4 requires one or both. No source shows a
//!   peer that omits both.
//! - An AP title and an AE qualifier have different forms, although X.227 9.1 requires the same
//!   form. No source shows a peer that mixes them.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

use crate::ber::{BitString, Budget, Class, Oid, Reader, Tag, Tlv, Writer, decode_integer};
use crate::dialect::{DecodeCtx, Deviation};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};
use crate::presentation::{encode_bit_string, encode_integer, encode_octets};

const INTEGER: Tag = Tag::universal(2);
const OBJECT_IDENTIFIER: Tag = Tag::universal(6);
const OBJECT_DESCRIPTOR: Tag = Tag::universal(7);
const EXTERNAL: Tag = Tag::universal(8).constructed();

/// A directory name, which is a sequence.
const DIRECTORY_NAME: Tag = Tag::universal(16).constructed();

/// A relative distinguished name, which is a set.
const RELATIVE_NAME: Tag = Tag::universal(17).constructed();

// The APDUs.
const AARQ: Tag = Tag::application(0).constructed();
const AARE: Tag = Tag::application(1).constructed();
const RLRQ: Tag = Tag::application(2).constructed();
const RLRE: Tag = Tag::application(3).constructed();
const ABRT: Tag = Tag::application(4).constructed();

// The fields that more than one APDU has.
const PROTOCOL_VERSION: Tag = Tag::context(0);
const CONTEXT_NAME: Tag = Tag::context(1).constructed();
const USER_INFORMATION: Tag = Tag::context(30).constructed();

// The fields of an AARQ.
const CALLED_AP_TITLE: Tag = Tag::context(2).constructed();
const CALLED_AE_QUALIFIER: Tag = Tag::context(3).constructed();
const CALLING_AP_TITLE: Tag = Tag::context(6).constructed();
const CALLING_AE_QUALIFIER: Tag = Tag::context(7).constructed();
const CALLING_REQUIREMENTS: Tag = Tag::context(10);
const CALLING_MECHANISM_NAME: Tag = Tag::context(11);
const CALLING_AUTHENTICATION_VALUE: Tag = Tag::context(12).constructed();

// The fields of an AARE.
const RESULT: Tag = Tag::context(2).constructed();
const DIAGNOSTIC: Tag = Tag::context(3).constructed();
const RESPONDING_AP_TITLE: Tag = Tag::context(4).constructed();
const RESPONDING_AE_QUALIFIER: Tag = Tag::context(5).constructed();
const RESPONDING_REQUIREMENTS: Tag = Tag::context(8);
const RESPONDING_MECHANISM_NAME: Tag = Tag::context(9);
const RESPONDING_AUTHENTICATION_VALUE: Tag = Tag::context(10).constructed();

// The two sources of a diagnostic.
const SERVICE_USER: Tag = Tag::context(1).constructed();
const SERVICE_PROVIDER: Tag = Tag::context(2).constructed();

// The fields of a release and of an abort.
const RELEASE_REASON: Tag = Tag::context(0);
const ABORT_SOURCE: Tag = Tag::context(0);
const ABORT_DIAGNOSTIC: Tag = Tag::context(1);

// The three forms of the value of an `EXTERNAL`.
const SINGLE_ASN1: Tag = Tag::context(0).constructed();
const OCTET_ALIGNED: Tag = Tag::context(1);
const ARBITRARY: Tag = Tag::context(2);

/// The fields of an APDU.
struct Layout<const N: usize> {
    /// The fields that the decoder reads, in the order of the result of `read_fields`. Each one has
    /// a context tag with a number of `defined`.
    read: [Tag; N],
    /// The number of each defined context tag, in the order of the definition. The decoder skips a
    /// field that is not in `read`.
    defined: &'static [u32],
    /// `true` if the decoder also skips a field that is not in `defined`. If it is `false`, such a
    /// field is a deviation.
    ignores_undefined: bool,
}

impl<const N: usize> Layout<N> {
    /// Returns the position of a field in the definition, or `None` if the field is not defined.
    fn position(&self, tag: Tag) -> Option<usize> {
        let mut defined = self.defined.iter();
        defined.position(|&number| tag.class == Class::Context && number == tag.number)
    }
}

/// The fields of an AARQ (X.227 9.1).
///
/// X.227 bis adds the tag numbers 14, 15, and 16. They are not in `defined`, because the decoder
/// ignores them by X.227 7.4.
const AARQ_FIELDS: Layout<10> = Layout {
    read: [
        PROTOCOL_VERSION,
        CONTEXT_NAME,
        CALLED_AP_TITLE,
        CALLED_AE_QUALIFIER,
        CALLING_AP_TITLE,
        CALLING_AE_QUALIFIER,
        CALLING_REQUIREMENTS,
        CALLING_MECHANISM_NAME,
        CALLING_AUTHENTICATION_VALUE,
        USER_INFORMATION,
    ],
    defined: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 29, 30],
    ignores_undefined: true,
};

/// The fields of an AARE (X.227 9.1). X.227 bis adds 12, 13, and 14 after 29.
const AARE_FIELDS: Layout<10> = Layout {
    read: [
        PROTOCOL_VERSION,
        CONTEXT_NAME,
        RESULT,
        DIAGNOSTIC,
        RESPONDING_AP_TITLE,
        RESPONDING_AE_QUALIFIER,
        RESPONDING_REQUIREMENTS,
        RESPONDING_MECHANISM_NAME,
        RESPONDING_AUTHENTICATION_VALUE,
        USER_INFORMATION,
    ],
    defined: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 29, 12, 13, 14, 30],
    ignores_undefined: false,
};

/// The fields of an RLRQ and an RLRE (X.227 9.1). X.227 bis adds 13 and 14.
const RELEASE_FIELDS: Layout<2> = Layout {
    read: [RELEASE_REASON, USER_INFORMATION],
    defined: &[0, 13, 14, 30],
    ignores_undefined: false,
};

/// The fields of an ABRT (X.227 9.1). X.227 bis adds 13 and 14.
const ABORT_FIELDS: Layout<3> = Layout {
    read: [ABORT_SOURCE, ABORT_DIAGNOSTIC, USER_INFORMATION],
    defined: &[0, 1, 13, 14, 30],
    ignores_undefined: false,
};

/// An application protocol data unit (APDU) of ACSE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Apdu<'a> {
    /// A request for an association (AARQ).
    Aarq(Aarq<'a>),
    /// The response to an AARQ (AARE).
    Aare(Aare<'a>),
    /// A request for the release of an association (RLRQ).
    Rlrq(Release<'a>),
    /// The response to an RLRQ (RLRE).
    Rlre(Release<'a>),
    /// An abort of an association (ABRT).
    Abrt(Abort<'a>),
}

/// The title of an application process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ApTitle<'a> {
    /// A directory name: a whole element with the tag `30`. The decoder does not look into it.
    Form1(&'a [u8]),
    /// An object identifier.
    Form2(Oid<'a>),
}

/// The qualifier that selects an application entity of an application process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AeQualifier<'a> {
    /// A relative distinguished name: a whole element with the tag `31`. The decoder does not look
    /// into it.
    Form1(&'a [u8]),
    /// An integer.
    Form2(i64),
}

/// The user information of an APDU: one value of the layer above, with its references.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct External<'a> {
    /// The name of the transfer syntax (`06`).
    pub direct_reference: Option<Oid<'a>>,
    /// The identifier of the presentation context (`02`).
    pub indirect_reference: Option<i64>,
    /// The value: one whole BER element, with its tag.
    pub single_asn1: &'a [u8],
}

impl<'a> External<'a> {
    /// Makes a value with no reference.
    ///
    /// X.690 8.18.4 requires one or both of the references. Set them before you encode the value.
    #[must_use]
    pub const fn new(single_asn1: &'a [u8]) -> Self {
        Self {
            direct_reference: None,
            indirect_reference: None,
            single_asn1,
        }
    }
}

/// The fields of an AARQ, which asks for an association.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Aarq<'a> {
    /// The protocol versions (`80`). Bit 0 is version 1. If the field is absent, the version is 1.
    pub protocol_version: Option<BitString<'a>>,
    /// The name of the application context (`A1`). [`AppContext::of`] gives its meaning.
    pub context_name: Oid<'a>,
    /// The title of the called application process (`A2`).
    pub called_ap_title: Option<ApTitle<'a>>,
    /// The qualifier of the called application entity (`A3`).
    pub called_ae_qualifier: Option<AeQualifier<'a>>,
    /// The title of the calling application process (`A6`).
    pub calling_ap_title: Option<ApTitle<'a>>,
    /// The qualifier of the calling application entity (`A7`).
    pub calling_ae_qualifier: Option<AeQualifier<'a>>,
    /// The ACSE requirements (`8A`): the functional units that the caller asks for. Bit 0 is the
    /// authentication, and bit 1 is the negotiation of the application context.
    ///
    /// The decoder does not judge this field, [`mechanism_name`](Self::mechanism_name), or
    /// [`authentication_value`](Self::authentication_value). The authentication of a peer is the
    /// work of a later layer.
    pub acse_requirements: Option<BitString<'a>>,
    /// The name of the authentication mechanism (`8B`). The decoder does not judge it.
    pub mechanism_name: Option<Oid<'a>>,
    /// The authentication value (`AC`): the whole element in the field, with its tag. The decoder
    /// does not look into it.
    pub authentication_value: Option<&'a [u8]>,
    /// The user information (`BE`), which holds the MMS initiate request.
    pub user_information: Option<External<'a>>,
}

impl<'a> Aarq<'a> {
    /// Makes an AARQ with no other field.
    #[must_use]
    pub const fn new(context_name: Oid<'a>) -> Self {
        Self {
            protocol_version: None,
            context_name,
            called_ap_title: None,
            called_ae_qualifier: None,
            calling_ap_title: None,
            calling_ae_qualifier: None,
            acse_requirements: None,
            mechanism_name: None,
            authentication_value: None,
            user_information: None,
        }
    }
}

/// The source of the result of an AARE, with the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "X.227 has exactly two sources of a diagnostic"
)]
pub enum Diagnostic {
    /// The peer application gives the result (`A1`). The value 0 is "no diagnostic", and 1 is "no
    /// reason". The value 2 is "context name not supported".
    ServiceUser(i64),
    /// The ACSE layer of the peer gives the result (`A2`). The value 0 is "no diagnostic", and 1 is
    /// "no reason". The value 2 is "no common ACSE version".
    ServiceProvider(i64),
}

/// The fields of an AARE, which accepts or rejects an association.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Aare<'a> {
    /// The protocol version (`80`). Bit 0 is version 1. If the field is absent, the version is 1.
    pub protocol_version: Option<BitString<'a>>,
    /// The name of the application context (`A1`). [`AppContext::of`] gives its meaning.
    pub context_name: Oid<'a>,
    /// The result (`A2`): 0 if the peer accepts the association, 1 for a permanent rejection, and 2
    /// for a transient rejection.
    pub result: i64,
    /// The source of the result, with the reason (`A3`). X.227 requires this field, but the decoder
    /// accepts an AARE without it in both modes.
    pub diagnostic: Option<Diagnostic>,
    /// The title of the application process that responds (`A4`).
    pub responding_ap_title: Option<ApTitle<'a>>,
    /// The qualifier of the application entity that responds (`A5`).
    pub responding_ae_qualifier: Option<AeQualifier<'a>>,
    /// The ACSE requirements (`88`): the functional units that the responder selects, with the bits
    /// of [`Aarq::acse_requirements`].
    ///
    /// The decoder does not judge this field, [`mechanism_name`](Self::mechanism_name), or
    /// [`authentication_value`](Self::authentication_value). The authentication of a peer is the
    /// work of a later layer.
    pub acse_requirements: Option<BitString<'a>>,
    /// The name of the authentication mechanism (`89`). The decoder does not judge it.
    pub mechanism_name: Option<Oid<'a>>,
    /// The authentication value (`AA`): the whole element in the field, with its tag. The decoder
    /// does not look into it.
    pub authentication_value: Option<&'a [u8]>,
    /// The user information (`BE`), which holds the MMS initiate response.
    pub user_information: Option<External<'a>>,
}

impl<'a> Aare<'a> {
    /// Makes an AARE with no other field.
    ///
    /// X.227 also requires [`diagnostic`](Self::diagnostic). Set it before you encode the value.
    #[must_use]
    pub const fn new(context_name: Oid<'a>, result: i64) -> Self {
        Self {
            protocol_version: None,
            context_name,
            result,
            diagnostic: None,
            responding_ap_title: None,
            responding_ae_qualifier: None,
            acse_requirements: None,
            mechanism_name: None,
            authentication_value: None,
            user_information: None,
        }
    }
}

/// The fields of an RLRQ or an RLRE, which release an association.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Release<'a> {
    /// The reason (`80`): 0 for a normal release, and 30 for a reason that the user defines. The
    /// value 1 is "urgent" in an RLRQ, and "not finished" in an RLRE.
    pub reason: Option<i64>,
    /// The user information (`BE`).
    pub user_information: Option<External<'a>>,
}

/// The fields of an ABRT, which ends an association at once.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Abort<'a> {
    /// The source of the abort (`80`): 0 for the user of ACSE, and 1 for the ACSE layer.
    pub source: i64,
    /// The reason (`81`): 1 for no reason, and 2 for a protocol error. The values 3 to 6 are about
    /// authentication.
    pub diagnostic: Option<i64>,
    /// The user information (`BE`).
    pub user_information: Option<External<'a>>,
}

impl Abort<'_> {
    /// Makes an abort with no other field.
    #[must_use]
    pub const fn new(source: i64) -> Self {
        Self {
            source,
            diagnostic: None,
            user_information: None,
        }
    }
}

/// The meaning of the name of an application context.
///
/// Peers send one of two names for MMS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AppContext {
    /// The name 1.0.9506.2.3.
    Mms2_3,
    /// The name 1.0.9506.1.1.
    Mms1_1,
    /// Each other name.
    Other,
}

impl AppContext {
    /// Returns the context that has this name.
    #[must_use]
    pub fn of(name: &Oid<'_>) -> Self {
        let has_name = |arcs: &[u64]| name.arcs().eq(arcs.iter().copied());
        let mut known = [Self::Mms2_3, Self::Mms1_1].into_iter();
        known
            .find(|context| context.arcs().is_some_and(has_name))
            .unwrap_or(Self::Other)
    }

    /// Returns the arcs of the name, from the root, or `None` for [`AppContext::Other`].
    #[must_use]
    pub const fn arcs(self) -> Option<&'static [u64]> {
        match self {
            Self::Mms2_3 => Some(&[1, 0, 9506, 2, 3]),
            Self::Mms1_1 => Some(&[1, 0, 9506, 1, 1]),
            Self::Other => None,
        }
    }
}

/// Decodes an APDU, which is one value of the presentation context of ACSE.
///
/// The decoder skips these defined fields, because this crate does not use them. The number after
/// each one is its tag number.
///
/// - In an AARQ:
///   - The invocation identifiers of the called process (4) and of the called entity (5).
///   - The invocation identifiers of the calling process (8) and of the calling entity (9).
///   - The list of application context names (13).
///   - The implementation information (29).
/// - In an AARE:
///   - The invocation identifiers of the process (6) and of the entity (7) that respond.
///   - The list of application context names (11).
///   - The implementation information (29).
///   - Three fields of X.227 bis: the results for the presentation contexts (12), and the tags of a
///     nested association (13 and 14).
/// - In an RLRQ, an RLRE, and an ABRT: two fields of X.227 bis, which select a nested association
///   (13 and 14).
/// - In the user information of each APDU: the data value descriptor, with the universal tag `07`.
///
/// In an AARQ, the decoder also skips each field that X.227 does not define, because X.227 7.4
/// tells a receiver to ignore it. This includes the three fields that X.227 bis adds to an AARQ:
/// the list of presentation contexts (14), and the tags of a nested association (15 and 16).
///
/// A sender can select one of three encodings for the value in the user information (X.690
/// 8.18.6): a single ASN.1 type (`A0`), a series of octets (`81`), or a series of bits (`82`). Each
/// one gives the same [`External::single_asn1`].
///
/// # Errors
///
/// See the [module documentation](self#errors-of-the-decoder).
pub fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Apdu<'a>, DecodeError> {
    let budget = Budget::new(ctx.limits);
    let mut pdu = Reader::new(input, &budget);
    let apdu = pdu.read()?;
    if ![AARQ, AARE, RLRQ, RLRE, ABRT].contains(&apdu.tag) {
        return Err(error(DecodeErrorKind::UnknownPdu, apdu.offset));
    }
    if !pdu.is_empty() {
        return Err(error(DecodeErrorKind::InvalidLength, pdu.offset()));
    }

    let mut fields = pdu.enter(&apdu)?;
    // The error for each required field.
    let missing = error(DecodeErrorKind::InvalidValue, apdu.offset);
    match apdu.tag {
        AARQ => aarq(&mut fields, missing, ctx).map(Apdu::Aarq),
        AARE => aare(&mut fields, missing, ctx).map(Apdu::Aare),
        RLRQ => release(&mut fields, ctx).map(Apdu::Rlrq),
        RLRE => release(&mut fields, ctx).map(Apdu::Rlre),
        // Only the tag of an ABRT is left.
        _ => abort(&mut fields, missing, ctx).map(Apdu::Abrt),
    }
}

const fn error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Acse,
        offset,
    }
}

fn aarq<'a>(
    fields: &mut Reader<'a, '_>,
    missing: DecodeError,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Aarq<'a>, DecodeError> {
    let [
        protocol_version,
        name,
        called_ap_title,
        called_ae_qualifier,
        calling_ap_title,
        calling_ae_qualifier,
        requirements,
        mechanism_name,
        value,
        information,
    ] = read_fields(fields, &AARQ_FIELDS, ctx)?;
    Ok(Aarq {
        protocol_version: protocol_version.map(bit_string).transpose()?,
        context_name: context_name(fields, name.ok_or(missing)?)?,
        called_ap_title: ap_title(fields, called_ap_title)?,
        called_ae_qualifier: ae_qualifier(fields, called_ae_qualifier)?,
        calling_ap_title: ap_title(fields, calling_ap_title)?,
        calling_ae_qualifier: ae_qualifier(fields, calling_ae_qualifier)?,
        acse_requirements: requirements.map(bit_string).transpose()?,
        mechanism_name: mechanism_name.map(oid).transpose()?,
        authentication_value: authentication_value(fields, value)?,
        user_information: user_information(fields, information)?,
    })
}

fn aare<'a>(
    fields: &mut Reader<'a, '_>,
    missing: DecodeError,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Aare<'a>, DecodeError> {
    let [
        protocol_version,
        name,
        result,
        source,
        responding_ap_title,
        responding_ae_qualifier,
        requirements,
        mechanism_name,
        value,
        information,
    ] = read_fields(fields, &AARE_FIELDS, ctx)?;
    Ok(Aare {
        protocol_version: protocol_version.map(bit_string).transpose()?,
        context_name: context_name(fields, name.ok_or(missing)?)?,
        result: explicit_integer(fields, result.ok_or(missing)?)?,
        diagnostic: diagnostic(fields, source)?,
        responding_ap_title: ap_title(fields, responding_ap_title)?,
        responding_ae_qualifier: ae_qualifier(fields, responding_ae_qualifier)?,
        acse_requirements: requirements.map(bit_string).transpose()?,
        mechanism_name: mechanism_name.map(oid).transpose()?,
        authentication_value: authentication_value(fields, value)?,
        user_information: user_information(fields, information)?,
    })
}

fn release<'a>(
    fields: &mut Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Release<'a>, DecodeError> {
    let [reason, information] = read_fields(fields, &RELEASE_FIELDS, ctx)?;
    Ok(Release {
        reason: reason.map(integer).transpose()?,
        user_information: user_information(fields, information)?,
    })
}

fn abort<'a>(
    fields: &mut Reader<'a, '_>,
    missing: DecodeError,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Abort<'a>, DecodeError> {
    let [source, diagnostic, information] = read_fields(fields, &ABORT_FIELDS, ctx)?;
    Ok(Abort {
        source: integer(source.ok_or(missing)?)?,
        diagnostic: diagnostic.map(integer).transpose()?,
        user_information: user_information(fields, information)?,
    })
}

/// Reads all fields of an APDU. Returns the ones of `layout.read`, in the same order.
fn read_fields<'a, const N: usize>(
    fields: &mut Reader<'a, '_>,
    layout: &Layout<N>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<[Option<Tlv<'a>>; N], DecodeError> {
    let mut values = [None; N];
    let mut latest = None;
    while !fields.is_empty() {
        let field = fields.read()?;
        let Some(position) = layout.position(field.tag) else {
            if !layout.ignores_undefined {
                let deviation = Deviation::UnknownField {
                    layer: Layer::Acse,
                    tag: field.tag.number,
                };
                ctx.tolerate(deviation, Layer::Acse, field.offset)?;
            }
            continue;
        };
        let mut slots = layout.read.iter().zip(&mut values);
        let slot = slots.find(|(read, _)| read.number == field.tag.number);
        if slot.as_ref().is_some_and(|(read, _)| **read != field.tag) {
            return Err(error(DecodeErrorKind::InvalidTag, field.offset));
        }
        if latest >= Some(position) {
            let deviation = Deviation::FieldOrder { layer: Layer::Acse };
            ctx.tolerate(deviation, Layer::Acse, field.offset)?;
        }
        latest = latest.max(Some(position));
        if let Some((_, value)) = slot
            && value.replace(field).is_some()
        {
            return Err(error(DecodeErrorKind::InvalidValue, field.offset));
        }
    }
    Ok(values)
}

/// Returns the element that `parent` holds, and the reader of that element. There must be exactly
/// one.
fn only_element<'a, 'b>(
    fields: &Reader<'a, 'b>,
    parent: Tlv<'a>,
) -> Result<(Reader<'a, 'b>, Tlv<'a>), DecodeError> {
    let mut content = fields.enter(&parent)?;
    if !content.is_empty() {
        let element = content.read()?;
        if content.is_empty() {
            return Ok((content, element));
        }
    }
    Err(error(DecodeErrorKind::InvalidValue, parent.offset))
}

fn explicit_integer<'a>(fields: &Reader<'a, '_>, parent: Tlv<'a>) -> Result<i64, DecodeError> {
    let (_, value) = only_element(fields, parent)?;
    if value.tag != INTEGER {
        return Err(error(DecodeErrorKind::InvalidTag, value.offset));
    }
    integer(value)
}

fn context_name<'a>(fields: &Reader<'a, '_>, parent: Tlv<'a>) -> Result<Oid<'a>, DecodeError> {
    let (_, name) = only_element(fields, parent)?;
    if name.tag != OBJECT_IDENTIFIER {
        return Err(error(DecodeErrorKind::InvalidTag, name.offset));
    }
    oid(name)
}

/// Decodes a title. X.227 bis adds a third form, a string, which the decoder does not support.
fn ap_title<'a>(
    fields: &Reader<'a, '_>,
    parent: Option<Tlv<'a>>,
) -> Result<Option<ApTitle<'a>>, DecodeError> {
    let Some(parent) = parent else {
        return Ok(None);
    };
    let (_, title) = only_element(fields, parent)?;
    match title.tag {
        DIRECTORY_NAME => Ok(Some(ApTitle::Form1(parent.content))),
        OBJECT_IDENTIFIER => Ok(Some(ApTitle::Form2(oid(title)?))),
        _ => Err(error(DecodeErrorKind::InvalidTag, title.offset)),
    }
}

/// Decodes a qualifier. X.227 bis adds a third form, a string, which the decoder does not support.
fn ae_qualifier<'a>(
    fields: &Reader<'a, '_>,
    parent: Option<Tlv<'a>>,
) -> Result<Option<AeQualifier<'a>>, DecodeError> {
    let Some(parent) = parent else {
        return Ok(None);
    };
    let (_, qualifier) = only_element(fields, parent)?;
    match qualifier.tag {
        RELATIVE_NAME => Ok(Some(AeQualifier::Form1(parent.content))),
        INTEGER => Ok(Some(AeQualifier::Form2(integer(qualifier)?))),
        _ => Err(error(DecodeErrorKind::InvalidTag, qualifier.offset)),
    }
}

fn diagnostic<'a>(
    fields: &Reader<'a, '_>,
    parent: Option<Tlv<'a>>,
) -> Result<Option<Diagnostic>, DecodeError> {
    let Some(parent) = parent else {
        return Ok(None);
    };
    let (sources, source) = only_element(fields, parent)?;
    let diagnostic: fn(i64) -> Diagnostic = match source.tag {
        SERVICE_USER => Diagnostic::ServiceUser,
        SERVICE_PROVIDER => Diagnostic::ServiceProvider,
        _ => return Err(error(DecodeErrorKind::InvalidTag, source.offset)),
    };
    explicit_integer(&sources, source).map(diagnostic).map(Some)
}

/// Returns the element that an authentication value holds. It can have each tag.
fn authentication_value<'a>(
    fields: &Reader<'a, '_>,
    parent: Option<Tlv<'a>>,
) -> Result<Option<&'a [u8]>, DecodeError> {
    let Some(parent) = parent else {
        return Ok(None);
    };
    only_element(fields, parent)?;
    Ok(Some(parent.content))
}

/// Decodes the user information, which is a list of `EXTERNAL` elements. The decoder supports one.
fn user_information<'a>(
    fields: &Reader<'a, '_>,
    list: Option<Tlv<'a>>,
) -> Result<Option<External<'a>>, DecodeError> {
    let Some(list) = list.filter(|list| !list.content.is_empty()) else {
        return Ok(None);
    };
    let (items, item) = only_element(fields, list)?;
    external(&items, &item).map(Some)
}

/// Decodes an `EXTERNAL` (X.690 8.18).
fn external<'a>(items: &Reader<'a, '_>, item: &Tlv<'a>) -> Result<External<'a>, DecodeError> {
    if item.tag != EXTERNAL {
        return Err(error(DecodeErrorKind::InvalidTag, item.offset));
    }
    let mut fields = items.enter(item)?;
    let direct_reference = read_optional(&mut fields, OBJECT_IDENTIFIER)?;
    let direct_reference = direct_reference.map(oid).transpose()?;
    let indirect_reference = read_optional(&mut fields, INTEGER)?;
    let indirect_reference = indirect_reference.map(integer).transpose()?;
    read_optional(&mut fields, OBJECT_DESCRIPTOR)?;
    if fields.is_empty() {
        return Err(error(DecodeErrorKind::InvalidValue, item.offset));
    }
    let value = fields.read()?;
    let single_asn1 = single_asn1(&fields, value)?;
    if !fields.is_empty() {
        return Err(error(DecodeErrorKind::InvalidTag, fields.offset()));
    }
    Ok(External {
        direct_reference,
        indirect_reference,
        single_asn1,
    })
}

/// Reads the next field if it has this tag.
fn read_optional<'a>(
    fields: &mut Reader<'a, '_>,
    tag: Tag,
) -> Result<Option<Tlv<'a>>, DecodeError> {
    let is_next = fields.peek_tag()? == Some(tag);
    is_next.then(|| fields.read()).transpose()
}

/// Returns the one BER element that the value of an `EXTERNAL` holds, in each of its three forms
/// (X.690 8.18.6).
fn single_asn1<'a>(fields: &Reader<'a, '_>, value: Tlv<'a>) -> Result<&'a [u8], DecodeError> {
    let (content, content_offset) = match (value.tag, value.content) {
        (SINGLE_ASN1 | OCTET_ALIGNED, content) => (content, value.content_offset),
        // The first octet is the count of unused bits, and the element has whole octets.
        (ARBITRARY, [0, content @ ..]) => (content, value.content_offset.saturating_add(1)),
        (ARBITRARY, _) => return Err(error(DecodeErrorKind::InvalidValue, value.offset)),
        _ => return Err(error(DecodeErrorKind::InvalidTag, value.offset)),
    };
    // A reader enters only a constructed element, but two of the forms are primitive.
    let value = Tlv {
        tag: SINGLE_ASN1,
        content,
        content_offset,
        ..value
    };
    only_element(fields, value)?;
    Ok(content)
}

fn integer(field: Tlv<'_>) -> Result<i64, DecodeError> {
    decode_integer(field.content).map_err(|kind| error(kind, field.offset))
}

fn oid(field: Tlv<'_>) -> Result<Oid<'_>, DecodeError> {
    Oid::from_content(field.content).map_err(|kind| error(kind, field.offset))
}

fn bit_string(field: Tlv<'_>) -> Result<BitString<'_>, DecodeError> {
    BitString::from_content(field.content).map_err(|kind| error(kind, field.offset))
}

impl Apdu<'_> {
    /// Writes the APDU in front of the octets that the writer holds.
    ///
    /// Use an empty writer. The function writes the fields in the ascending order of the tag
    /// numbers, with definite lengths in the shortest form. It omits a field that is `None`. It
    /// writes [`External::single_asn1`] as a single ASN.1 type (`A0`). It does not change the
    /// octets of that value, of an authentication value, or of a title or a qualifier of form 1.
    ///
    /// The function does not examine the values. [`decode`] can reject the result, for example if a
    /// raw value is not exactly one element.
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
            let tag = match self {
                Self::Aarq(aarq) => {
                    encode_aarq(w, aarq)?;
                    AARQ
                }
                Self::Aare(aare) => {
                    encode_aare(w, aare)?;
                    AARE
                }
                Self::Rlrq(release) => {
                    encode_release(w, release)?;
                    RLRQ
                }
                Self::Rlre(release) => {
                    encode_release(w, release)?;
                    RLRE
                }
                Self::Abrt(abort) => {
                    encode_user_information(w, abort.user_information)?;
                    encode_integer(w, ABORT_DIAGNOSTIC, abort.diagnostic)?;
                    w.integer(ABORT_SOURCE, abort.source)?;
                    ABRT
                }
            };
            w.wrap(tag, start)
        })
    }
}

// The functions below write the last field first. After an error, they can leave a part of their
// octets in the writer.

fn encode_aarq(w: &mut Writer<'_>, aarq: &Aarq<'_>) -> Result<(), EncodeError> {
    encode_user_information(w, aarq.user_information)?;
    encode_octets(w, CALLING_AUTHENTICATION_VALUE, aarq.authentication_value)?;
    encode_oid(w, CALLING_MECHANISM_NAME, aarq.mechanism_name)?;
    encode_bit_string(w, CALLING_REQUIREMENTS, aarq.acse_requirements)?;
    encode_ae_qualifier(w, CALLING_AE_QUALIFIER, aarq.calling_ae_qualifier)?;
    encode_ap_title(w, CALLING_AP_TITLE, aarq.calling_ap_title)?;
    encode_ae_qualifier(w, CALLED_AE_QUALIFIER, aarq.called_ae_qualifier)?;
    encode_ap_title(w, CALLED_AP_TITLE, aarq.called_ap_title)?;
    encode_context_name(w, aarq.context_name)?;
    encode_bit_string(w, PROTOCOL_VERSION, aarq.protocol_version)
}

fn encode_aare(w: &mut Writer<'_>, aare: &Aare<'_>) -> Result<(), EncodeError> {
    encode_user_information(w, aare.user_information)?;
    encode_octets(
        w,
        RESPONDING_AUTHENTICATION_VALUE,
        aare.authentication_value,
    )?;
    encode_oid(w, RESPONDING_MECHANISM_NAME, aare.mechanism_name)?;
    encode_bit_string(w, RESPONDING_REQUIREMENTS, aare.acse_requirements)?;
    encode_ae_qualifier(w, RESPONDING_AE_QUALIFIER, aare.responding_ae_qualifier)?;
    encode_ap_title(w, RESPONDING_AP_TITLE, aare.responding_ap_title)?;
    if let Some(diagnostic) = aare.diagnostic {
        let (source, value) = match diagnostic {
            Diagnostic::ServiceUser(value) => (SERVICE_USER, value),
            Diagnostic::ServiceProvider(value) => (SERVICE_PROVIDER, value),
        };
        let start = w.mark();
        encode_explicit_integer(w, source, value)?;
        w.wrap(DIAGNOSTIC, start)?;
    }
    encode_explicit_integer(w, RESULT, aare.result)?;
    encode_context_name(w, aare.context_name)?;
    encode_bit_string(w, PROTOCOL_VERSION, aare.protocol_version)
}

fn encode_release(w: &mut Writer<'_>, release: &Release<'_>) -> Result<(), EncodeError> {
    encode_user_information(w, release.user_information)?;
    encode_integer(w, RELEASE_REASON, release.reason)
}

fn encode_context_name(w: &mut Writer<'_>, name: Oid<'_>) -> Result<(), EncodeError> {
    let start = w.mark();
    w.octets(OBJECT_IDENTIFIER, name.as_bytes())?;
    w.wrap(CONTEXT_NAME, start)
}

fn encode_oid(w: &mut Writer<'_>, tag: Tag, name: Option<Oid<'_>>) -> Result<(), EncodeError> {
    encode_octets(w, tag, name.map(|name| name.as_bytes()))
}

fn encode_explicit_integer(w: &mut Writer<'_>, tag: Tag, value: i64) -> Result<(), EncodeError> {
    let start = w.mark();
    w.integer(INTEGER, value)?;
    w.wrap(tag, start)
}

fn encode_ap_title(
    w: &mut Writer<'_>,
    tag: Tag,
    title: Option<ApTitle<'_>>,
) -> Result<(), EncodeError> {
    let start = w.mark();
    match title {
        None => return Ok(()),
        Some(ApTitle::Form1(name)) => w.prepend(name)?,
        Some(ApTitle::Form2(name)) => w.octets(OBJECT_IDENTIFIER, name.as_bytes())?,
    }
    w.wrap(tag, start)
}

fn encode_ae_qualifier(
    w: &mut Writer<'_>,
    tag: Tag,
    qualifier: Option<AeQualifier<'_>>,
) -> Result<(), EncodeError> {
    let start = w.mark();
    match qualifier {
        None => return Ok(()),
        Some(AeQualifier::Form1(name)) => w.prepend(name)?,
        Some(AeQualifier::Form2(value)) => w.integer(INTEGER, value)?,
    }
    w.wrap(tag, start)
}

fn encode_user_information(
    w: &mut Writer<'_>,
    information: Option<External<'_>>,
) -> Result<(), EncodeError> {
    let Some(external) = information else {
        return Ok(());
    };
    let start = w.mark();
    w.octets(SINGLE_ASN1, external.single_asn1)?;
    encode_integer(w, INTEGER, external.indirect_reference)?;
    encode_oid(w, OBJECT_IDENTIFIER, external.direct_reference)?;
    w.wrap(EXTERNAL, start)?;
    w.wrap(USER_INFORMATION, start)
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::dialect::{DeviationSink, Discard, Mode};
    use crate::limits::Limits;
    use crate::testdata::{ACCEPT, CONNECT};

    static LIMITS: LazyLock<Limits> = LazyLock::new(Limits::default);

    /// The context name 1.0.
    const NAME: &[u8] = &[0xA1, 0x03, 0x06, 0x01, 0x28];

    /// The context name 1.0 and the result 0.
    const NAME_AND_RESULT: &[u8] = &[0xA1, 0x03, 0x06, 0x01, 0x28, 0xA2, 0x03, 0x02, 0x01, 0x00];

    /// User information with one value, `05 00`.
    const INFORMATION: &[u8] = &[0xBE, 0x06, 0x28, 0x04, 0xA0, 0x02, 0x05, 0x00];

    fn strict_ctx() -> DecodeCtx<'static> {
        DecodeCtx::new(Mode::Strict, &LIMITS, Box::leak(Box::new(Discard)))
    }

    type Outcome<'a> = Result<Apdu<'a>, DecodeError>;

    /// Keeps each deviation with its offset.
    #[derive(Default)]
    struct Seen(Vec<(Deviation, usize)>);

    impl DeviationSink for Seen {
        fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize) {
            assert_eq!(layer, Layer::Acse);
            self.0.push((deviation, offset));
        }
    }

    fn decode_with<'a>(
        mode: Mode,
        limits: &Limits,
        input: &'a [u8],
    ) -> (Outcome<'a>, Vec<(Deviation, usize)>) {
        let mut seen = Seen::default();
        let result = decode(input, &mut DecodeCtx::new(mode, limits, &mut seen));
        (result, seen.0)
    }

    fn strict(input: &[u8]) -> (Outcome<'_>, Vec<(Deviation, usize)>) {
        decode_with(Mode::Strict, &LIMITS, input)
    }

    fn tolerant(input: &[u8]) -> (Outcome<'_>, Vec<(Deviation, usize)>) {
        decode_with(Mode::Tolerant, &LIMITS, input)
    }

    fn wrong(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(DecodeError {
            kind,
            layer: Layer::Acse,
            offset,
        })
    }

    fn ber_error(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(DecodeError {
            kind,
            layer: Layer::Ber,
            offset,
        })
    }

    /// Asserts that both modes give this result, and that the tolerant mode reports nothing.
    #[track_caller]
    fn assert_both(input: &[u8], expected: &Outcome<'_>) {
        for run in [strict, tolerant] {
            let (result, deviations) = run(input);
            assert_eq!(&result, expected, "{input:02X?}");
            assert_eq!(deviations, [], "{input:02X?}");
        }
    }

    /// Asserts that the strict mode rejects the deviation, and that the tolerant mode reports it
    /// and gives this result.
    #[track_caller]
    fn assert_deviation(input: &[u8], deviation: Deviation, offset: usize, expected: &Outcome<'_>) {
        let rejected = wrong(DecodeErrorKind::Rejected(deviation), offset);
        assert_eq!(strict(input), (rejected, vec![]), "{input:02X?}");
        let (result, reported) = tolerant(input);
        assert_eq!(&result, expected, "{input:02X?}");
        assert_eq!(reported, [(deviation, offset)], "{input:02X?}");
    }

    const ORDER: Deviation = Deviation::FieldOrder { layer: Layer::Acse };

    const fn unknown(tag: u32) -> Deviation {
        Deviation::UnknownField {
            layer: Layer::Acse,
            tag,
        }
    }

    /// Returns an element with a definite length in its shortest form.
    fn element(tag: u8, content: &[u8]) -> Vec<u8> {
        let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
        let header = match (high, low) {
            (0, 0..=0x7F) => vec![tag, low],
            (0, _) => vec![tag, 0x81, low],
            _ => vec![tag, 0x82, high, low],
        };
        [&header, content].concat()
    }

    /// Returns each octet that is a whole tag and that the reader accepts.
    fn tags_of_one_octet() -> impl Iterator<Item = u8> {
        // The universal number 0 is reserved, and 1F starts a longer tag.
        (0x01..=0xFF).filter(|tag| tag & 0x1F != 0x1F && *tag != 0x20)
    }

    /// Returns the same elements with each length of a constructed one in the indefinite form.
    fn indefinite(input: &[u8]) -> Vec<u8> {
        let budget = Budget::new(&LIMITS);
        let mut reader = Reader::new(input, &budget);
        let mut output = Vec::new();
        while !reader.is_empty() {
            let tlv = reader.read().unwrap();
            if tlv.tag.constructed {
                output.extend(&input[tlv.offset..][..tlv.tag.encoded_len()]);
                output.push(0x80);
                output.extend(indefinite(tlv.content));
                output.extend([0x00, 0x00]);
            } else {
                output.extend(&input[tlv.offset..reader.offset()]);
            }
        }
        output
    }

    fn identifier(content: &[u8]) -> Oid<'_> {
        Oid::from_content(content).unwrap()
    }

    /// The value of an AARQ with only `NAME`.
    fn only_name() -> Aarq<'static> {
        Aarq::new(identifier(&[0x28]))
    }

    /// The value of an AARE with only `NAME_AND_RESULT`.
    fn name_and_result() -> Aare<'static> {
        Aare::new(identifier(&[0x28]), 0)
    }

    /// Returns an AARQ with `NAME` and these fields. The first one is at offset 7.
    fn aarq_with(fields: &[u8]) -> Vec<u8> {
        element(0x60, &[NAME, fields].concat())
    }

    /// Returns an AARE with `NAME_AND_RESULT` and these fields. The first one is at offset 12.
    fn aare_with(fields: &[u8]) -> Vec<u8> {
        element(0x61, &[NAME_AND_RESULT, fields].concat())
    }

    fn aarq_of_the_capture() -> &'static [u8] {
        &CONNECT[101..]
    }

    fn aare_of_the_capture() -> &'static [u8] {
        &ACCEPT[65..]
    }

    #[test]
    fn decodes_the_aarq_of_the_capture() {
        let Apdu::Aarq(aarq) = decode(aarq_of_the_capture(), &mut strict_ctx()).unwrap() else {
            panic!("not AARQ")
        };
        assert_eq!(aarq.context_name.to_string(), "1.0.9506.1.1");
        assert_eq!(AppContext::of(&aarq.context_name), AppContext::Mms1_1);
        assert!(
            matches!(aarq.called_ap_title, Some(ApTitle::Form2(ref o)) if o.to_string() == "1.1.2")
        );
        assert_eq!(aarq.called_ae_qualifier, Some(AeQualifier::Form2(2)));
        assert!(
            matches!(aarq.calling_ap_title, Some(ApTitle::Form2(ref o)) if o.to_string() == "1.1.1")
        );
        assert_eq!(aarq.calling_ae_qualifier, Some(AeQualifier::Form2(1)));
        let info = aarq.user_information.unwrap();
        assert_eq!(
            (
                info.direct_reference.map(|o| o.to_string()),
                info.indirect_reference
            ),
            (Some("2.1.1".to_string()), Some(3))
        );
        // The MMS initiate request.
        assert_eq!((info.single_asn1[0], info.single_asn1.len()), (0xA8, 39));
        assert_eq!(aarq.protocol_version.map(|v| v.bit(0)), Some(true));
        assert!(aarq.acse_requirements.is_none() && aarq.mechanism_name.is_none());
        assert_eq!(aarq.authentication_value, None);
    }

    #[test]
    fn decodes_the_aare_of_the_capture() {
        let Apdu::Aare(aare) = decode(aare_of_the_capture(), &mut strict_ctx()).unwrap() else {
            panic!("not AARE")
        };
        assert_eq!(
            (aare.result, aare.diagnostic),
            (0, Some(Diagnostic::ServiceUser(0)))
        );
        assert_eq!(aare.responding_ae_qualifier, Some(AeQualifier::Form2(2)));
        let info = aare.user_information.unwrap();
        assert_eq!(
            (
                info.direct_reference.is_none(),
                info.indirect_reference,
                info.single_asn1[0]
            ),
            (true, Some(3), 0xA9)
        );
        assert_eq!(aare.protocol_version.map(|v| v.bit(0)), Some(true));
        assert_eq!(AppContext::of(&aare.context_name), AppContext::Mms1_1);
        let title = ApTitle::Form2(identifier(&[0x29, 0x02]));
        assert_eq!(aare.responding_ap_title, Some(title));
        assert!(aare.acse_requirements.is_none() && aare.mechanism_name.is_none());
        assert_eq!(aare.authentication_value, None);
    }

    #[test]
    fn decodes_release_and_abort() {
        assert_eq!(
            decode(&[0x62, 0x03, 0x80, 0x01, 0x00], &mut strict_ctx()).unwrap(),
            Apdu::Rlrq(Release {
                reason: Some(0),
                user_information: None
            })
        );
        assert_eq!(
            decode(&[0x63, 0x00], &mut strict_ctx()).unwrap(),
            Apdu::Rlre(Release {
                reason: None,
                user_information: None
            })
        );
        assert_eq!(
            decode(&[0x64, 0x03, 0x80, 0x01, 0x01], &mut strict_ctx()).unwrap(),
            Apdu::Abrt(Abort {
                source: 1,
                diagnostic: None,
                user_information: None
            })
        );
        assert_eq!(
            decode(&[0x65, 0x00], &mut strict_ctx()).unwrap_err().kind,
            DecodeErrorKind::UnknownPdu
        );
    }

    #[test]
    fn accepts_an_aarq_with_no_titles_and_the_other_context_name() {
        let aarq = [
            0x60, 0x09, 0xA1, 0x07, 0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x03,
        ];
        let Apdu::Aarq(aarq) = decode(&aarq, &mut strict_ctx()).unwrap() else {
            panic!("not AARQ")
        };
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

    #[test]
    fn a_context_name_must_have_all_arcs() {
        for (name, context) in [
            (&[0x28, 0xCA, 0x22, 0x02, 0x03][..], AppContext::Mms2_3),
            (&[0x28, 0xCA, 0x22, 0x01, 0x01], AppContext::Mms1_1),
            (&[0x28, 0xCA, 0x22, 0x02], AppContext::Other),
            (&[0x28, 0xCA, 0x22, 0x02, 0x03, 0x00], AppContext::Other),
            (&[0x28, 0xCA, 0x22, 0x01, 0x03], AppContext::Other),
            (&[0x29, 0xCA, 0x22, 0x02, 0x03], AppContext::Other),
        ] {
            assert_eq!(AppContext::of(&identifier(name)), context, "{name:02X?}");
        }
        assert_eq!(AppContext::Mms1_1.arcs(), Some(&[1, 0, 9506, 1, 1][..]));
        assert_eq!(AppContext::Other.arcs(), None);
    }

    #[test]
    fn the_outer_element_has_the_tag_of_an_apdu() {
        for tag in tags_of_one_octet().filter(|tag| !(0x60..=0x64).contains(tag)) {
            let expected = wrong(DecodeErrorKind::UnknownPdu, 0);
            assert_both(&[tag, 0x00], &expected);
            // The tag comes before the octets after the element.
            assert_both(&[tag, 0x00, 0xFF], &expected);
        }
        // The number 128 in the application class.
        let expected = wrong(DecodeErrorKind::UnknownPdu, 0);
        assert_both(&[0x7F, 0x81, 0x00, 0x00], &expected);
        assert_both(&[], &ber_error(DecodeErrorKind::Truncated, 0));
    }

    #[test]
    fn octets_after_the_apdu_are_an_error() {
        for apdu in [
            aarq_of_the_capture(),
            aare_of_the_capture(),
            &[0x62, 0x00],
            &[0x63, 0x00],
            &[0x64, 0x03, 0x80, 0x01, 0x00],
        ] {
            assert!(strict(apdu).0.is_ok());
            let expected = wrong(DecodeErrorKind::InvalidLength, apdu.len());
            // The first octet of the last two rows is not a valid tag.
            for rest in [apdu, &[0x05, 0x00], &[0x00], &[0xFF]] {
                assert_both(&[apdu, rest].concat(), &expected);
            }
        }
    }

    #[test]
    fn a_missing_required_field_is_an_error_at_the_apdu() {
        let result = &NAME_AND_RESULT[NAME.len()..];
        for input in [
            &[0x60, 0x00][..],
            &element(0x60, INFORMATION),
            &[0x61, 0x00],
            &element(0x61, NAME),
            &element(0x61, result),
            &[0x64, 0x00],
            &[0x64, 0x03, 0x81, 0x01, 0x01],
        ] {
            assert_both(input, &wrong(DecodeErrorKind::InvalidValue, 0));
        }
        // X.227 also requires the diagnostic, but the decoder accepts an AARE without it.
        assert_both(&aare_with(&[]), &Ok(Apdu::Aare(name_and_result())));
    }

    type Field = (u8, &'static [u8]);

    /// The fields of an APDU.
    struct Definition {
        apdu: u8,
        /// The number of each tag, in the order of the definition.
        order: &'static [u8],
        /// The fields that the decoder reads, with a content.
        read: &'static [Field],
        /// The required fields, which are not in `read`.
        required: &'static [Field],
    }

    const VALUE: &[u8] = &[0x28, 0x04, 0xA0, 0x02, 0x05, 0x00];

    const DEFINITIONS: [Definition; 5] = [
        Definition {
            apdu: 0x60,
            order: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 29, 30],
            read: &[
                (0x80, &[0x07, 0x80]),
                (0xA2, &[0x06, 0x01, 0x29]),
                (0xA3, &[0x02, 0x01, 0x05]),
                (0xA6, &[0x30, 0x00]),
                (0xA7, &[0x31, 0x00]),
                (0x8A, &[0x06, 0x80]),
                (0x8B, &[0x2A]),
                (0xAC, &[0x80, 0x01, 0x41]),
                (0xBE, VALUE),
            ],
            required: &[(0xA1, &[0x06, 0x01, 0x28])],
        },
        Definition {
            apdu: 0x61,
            order: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 29, 12, 13, 14, 30],
            read: &[
                (0x80, &[0x07, 0x80]),
                (0xA3, &[0xA1, 0x03, 0x02, 0x01, 0x00]),
                (0xA4, &[0x06, 0x01, 0x29]),
                (0xA5, &[0x02, 0x01, 0x05]),
                (0x88, &[0x06, 0x80]),
                (0x89, &[0x2A]),
                (0xAA, &[0x80, 0x01, 0x41]),
                (0xBE, VALUE),
            ],
            required: &[(0xA1, &[0x06, 0x01, 0x28]), (0xA2, &[0x02, 0x01, 0x00])],
        },
        Definition {
            apdu: 0x62,
            order: &[0, 13, 14, 30],
            read: &[(0x80, &[0x01]), (0xBE, VALUE)],
            required: &[],
        },
        Definition {
            apdu: 0x63,
            order: &[0, 13, 14, 30],
            read: &[(0x80, &[0x01]), (0xBE, VALUE)],
            required: &[],
        },
        Definition {
            apdu: 0x64,
            order: &[0, 1, 13, 14, 30],
            read: &[(0x81, &[0x02]), (0xBE, VALUE)],
            required: &[(0x80, &[0x01])],
        },
    ];

    impl Definition {
        fn position(&self, tag: u8) -> Option<usize> {
            let is_context = tag & 0xC0 == 0x80;
            let mut order = self.order.iter();
            order.position(|&number| is_context && number == tag & 0x1F)
        }

        /// Returns the field with this tag number and a valid content. A field that the decoder
        /// skips has the primitive form.
        fn field(&self, number: u8) -> Field {
            let mut fields = self.read.iter().chain(self.required);
            let field = fields.find(|(tag, _)| tag & 0x1F == number);
            field.copied().unwrap_or((0x80 | number, &[]))
        }

        /// Returns these fields and the required ones in the order of the definition. An unknown
        /// field is last.
        fn with_required(&self, fields: &[Field]) -> Vec<Field> {
            let mut fields = [self.required, fields].concat();
            fields.sort_by_key(|(tag, _)| self.position(*tag).unwrap_or(usize::MAX));
            fields
        }

        /// Returns an APDU with these fields.
        fn apdu(&self, fields: &[Field]) -> Vec<u8> {
            element(self.apdu, &concat(fields))
        }
    }

    fn concat(fields: &[Field]) -> Vec<u8> {
        let elements = fields.iter().map(|(tag, content)| element(*tag, content));
        elements.collect::<Vec<_>>().concat()
    }

    /// Returns the offset of the first field with this tag in an APDU with these fields.
    fn offset_of(tag: u8, fields: &[Field]) -> usize {
        let before = fields.iter().take_while(|(other, _)| *other != tag);
        let before = concat(&before.copied().collect::<Vec<_>>());
        // The tag and the length of the APDU have two octets.
        [&[0x00, 0x00], &before[..]].concat().len()
    }

    #[test]
    fn each_apdu_accepts_only_the_fields_of_its_list() {
        for definition in DEFINITIONS {
            let required = definition.apdu(&definition.with_required(&[]));
            let required = strict(&required).0;
            assert!(required.is_ok());
            for tag in tags_of_one_octet() {
                let is_required = |tag| definition.required.iter().any(|field| field.0 == tag);
                if is_required(tag) {
                    continue;
                }
                let read = |tag| definition.read.iter().find(|field| field.0 == tag);
                // The decoder does not look into a field that it does not read.
                let field = read(tag).copied().unwrap_or((tag, &[0xFF]));
                let fields = definition.with_required(&[field]);
                let (input, offset) = (definition.apdu(&fields), offset_of(tag, &fields));
                let other_form = tag ^ 0x20;
                if read(tag).is_some() {
                    let (result, _) = strict(&input);
                    assert!(result.is_ok() && result != required, "{input:02X?}");
                    assert_both(&input, &result);
                } else if is_required(other_form) || read(other_form).is_some() {
                    assert_both(&input, &wrong(DecodeErrorKind::InvalidTag, offset));
                } else if definition.position(tag).is_some() || definition.apdu == 0x60 {
                    assert_both(&input, &required);
                } else {
                    let deviation = unknown((tag & 0x1F).into());
                    assert_deviation(&input, deviation, offset, &required);
                }
            }
        }
    }

    #[test]
    fn a_field_after_a_field_of_a_later_position_is_a_deviation() {
        for definition in DEFINITIONS {
            for (index, &later) in definition.order.iter().enumerate() {
                for &earlier in &definition.order[..index] {
                    let (first, second) = (definition.field(earlier), definition.field(later));
                    let mut fields = definition.with_required(&[first, second]);
                    // A required field can be in the list two times.
                    fields.dedup();
                    let in_order = definition.apdu(&fields);
                    let expected = strict(&in_order).0;
                    assert!(expected.is_ok(), "{in_order:02X?}");
                    assert_both(&in_order, &expected);

                    fields.retain(|field| *field != first);
                    fields.push(first);
                    let (input, offset) = (definition.apdu(&fields), offset_of(first.0, &fields));
                    assert_deviation(&input, ORDER, offset, &expected);
                }
            }
        }
    }

    #[test]
    fn a_field_that_occurs_two_times_is_an_error_if_the_decoder_reads_it() {
        for definition in DEFINITIONS {
            for &number in definition.order {
                let field = definition.field(number);
                let mut fields = definition.with_required(&[field]);
                fields.dedup();
                let once = definition.apdu(&fields);
                let index = fields.iter().position(|other| *other == field).unwrap();
                fields.insert(index, field);
                let input = definition.apdu(&fields);
                let offset = offset_of(field.0, &fields) + concat(&[field]).len();
                let is_read = [definition.read, definition.required]
                    .concat()
                    .contains(&field);
                let expected = if is_read {
                    wrong(DecodeErrorKind::InvalidValue, offset)
                } else {
                    strict(&once).0
                };
                assert_deviation(&input, ORDER, offset, &expected);
            }
        }
    }

    #[test]
    fn the_order_rule_compares_with_the_latest_position() {
        // Each field after A3 is a deviation, not only the first one: A3, 80, A1, A2.
        let input = [
            &[0x61, 0x15, 0xA3, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x00][..],
            &[0x80, 0x02, 0x07, 0x80],
            NAME_AND_RESULT,
        ]
        .concat();
        let bits = BitString {
            unused_bits: 7,
            bytes: &[0x80],
        };
        let expected = Aare {
            protocol_version: Some(bits),
            diagnostic: Some(Diagnostic::ServiceUser(0)),
            ..name_and_result()
        };
        let (result, deviations) = tolerant(&input);
        assert_eq!(result, Ok(Apdu::Aare(expected)));
        assert_eq!(deviations, [(ORDER, 9), (ORDER, 13), (ORDER, 18)]);
    }

    #[test]
    fn the_order_of_an_aare_is_not_the_order_of_the_tag_numbers() {
        // The field 29 comes before the field 12.
        let input = aare_with(&[0x9D, 0x01, 0x41, 0xAC, 0x00]);
        assert_both(&input, &Ok(Apdu::Aare(name_and_result())));
        let input = aare_with(&[0xAC, 0x00, 0x9D, 0x01, 0x41]);
        assert_deviation(&input, ORDER, 14, &Ok(Apdu::Aare(name_and_result())));
    }

    #[test]
    fn an_aarq_can_have_fields_that_x227_does_not_define() {
        // The tag numbers 20, 14, and 31, which take no part in the order rule. The first one holds
        // octets that look like a field that the decoder reads.
        let input = [
            &[0xB4, 0x05, 0x80, 0x03, 0xFF, 0xFF, 0xFF][..],
            &[0x80, 0x02, 0x07, 0x80],
            &[0xAE, 0x02, 0x30, 0x00],
            NAME,
            &[0x9F, 0x1F, 0x00],
            // Tags of the other classes, with the numbers of the called AP title.
            &[0x02, 0x01, 0x01, 0x62, 0x00, 0xC2, 0x00],
            &[0xA3, 0x03, 0x02, 0x01, 0x05],
            &[0xAE, 0x02, 0x30, 0x00],
        ]
        .concat();
        let expected = Aarq {
            protocol_version: BitString::from_content(&[0x07, 0x80]).ok(),
            called_ae_qualifier: Some(AeQualifier::Form2(5)),
            ..only_name()
        };
        assert_both(&element(0x60, &input), &Ok(Apdu::Aarq(expected)));
    }

    #[test]
    fn an_unknown_field_is_a_deviation_in_each_other_apdu() {
        let release = Release {
            reason: Some(1),
            user_information: None,
        };
        let abort = Abort {
            diagnostic: Some(2),
            ..Abort::new(1)
        };
        // The unknown tag numbers are 20, 1, 29, and 31.
        let cases = [
            (
                aare_with(&[0xB4, 0x00]),
                20,
                12,
                Apdu::Aare(name_and_result()),
            ),
            (
                vec![0x62, 0x06, 0x81, 0x01, 0x05, 0x80, 0x01, 0x01],
                1,
                2,
                Apdu::Rlrq(release),
            ),
            (
                vec![0x63, 0x05, 0x80, 0x01, 0x01, 0x9D, 0x00],
                29,
                5,
                Apdu::Rlre(release),
            ),
            (
                vec![0x64, 0x09, 0x80, 1, 1, 0x9F, 0x1F, 0x00, 0x81, 1, 2],
                31,
                5,
                Apdu::Abrt(abort),
            ),
        ];
        for (input, tag, offset, expected) in cases {
            assert_deviation(&input, unknown(tag), offset, &Ok(expected));
        }
    }

    #[test]
    fn the_decoder_skips_the_defined_fields_that_it_does_not_read() {
        // The tag numbers 4, 5, 8, 9, 13, and 29.
        let fields = [
            0xA4, 0x03, 0x02, 0x01, 0x01, 0xA5, 0x03, 0x02, 0x01, 0x02, 0xA8, 0x03, 0x02, 0x01,
            0x03, 0xA9, 0x03, 0x02, 0x01, 0x04, 0xAD, 0x03, 0x06, 0x01, 0x28, 0x9D, 0x01, 0x41,
        ];
        assert_both(&aarq_with(&fields), &Ok(Apdu::Aarq(only_name())));
        // The tag numbers 6, 7, 11, 29, and 12 to 14.
        let fields = [
            0xA6, 0x03, 0x02, 0x01, 0x01, 0xA7, 0x03, 0x02, 0x01, 0x02, 0xAB, 0x03, 0x06, 0x01,
            0x28, 0x9D, 0x01, 0x41, 0xAC, 0x00, 0xAD, 0x00, 0xAE, 0x00,
        ];
        assert_both(&aare_with(&fields), &Ok(Apdu::Aare(name_and_result())));
        // The tag numbers 13 and 14.
        let fields = [0xAD, 0x03, 0x02, 0x01, 0x01, 0x8E, 0x01, 0x02];
        for tag in [0x62, 0x63, 0x64] {
            let input = element(tag, &[&[0x80, 0x01, 0x01], &fields[..]].concat());
            let release = Release {
                reason: Some(1),
                user_information: None,
            };
            let expected = match tag {
                0x62 => Apdu::Rlrq(release),
                0x63 => Apdu::Rlre(release),
                _ => Apdu::Abrt(Abort::new(1)),
            };
            assert_both(&input, &Ok(expected));
        }
    }

    /// The elements around an element of an APDU, from the outer one. Each one has a tag, and the
    /// octets in front of the next element.
    type Path = &'static [(u8, &'static [u8])];

    /// Returns an APDU with these octets at the end of the path, and the offset of the first one.
    /// Each length must fit in one octet.
    fn nested(path: Path, octets: &[u8]) -> (Vec<u8>, usize) {
        let apdu = path
            .iter()
            .rev()
            .fold(octets.to_vec(), |content, (tag, before)| {
                element(*tag, &[before, &content[..]].concat())
            });
        let headers = path
            .iter()
            .map(|(tag, before)| [&[*tag, 0x00], *before].concat());
        (apdu, headers.flatten().count())
    }

    /// Each element that holds exactly one element, and the inner elements that the decoder
    /// accepts.
    const EXPLICIT: [(Path, &[&[u8]]); 14] = [
        (&[(0x60, &[]), (0xA1, &[])], &[&[0x06, 0x01, 0x28]]),
        (&[(0x61, &[]), (0xA1, &[])], &[&[0x06, 0x01, 0x28]]),
        (&[(0x61, NAME), (0xA2, &[])], &[&[0x02, 0x01, 0x00]]),
        (&[(0x60, NAME), (0xA2, &[])], TITLES),
        (&[(0x60, NAME), (0xA3, &[])], QUALIFIERS),
        (&[(0x60, NAME), (0xA6, &[])], TITLES),
        (&[(0x60, NAME), (0xA7, &[])], QUALIFIERS),
        (&[(0x61, NAME_AND_RESULT), (0xA4, &[])], TITLES),
        (&[(0x61, NAME_AND_RESULT), (0xA5, &[])], QUALIFIERS),
        (
            &[(0x61, NAME_AND_RESULT), (0xA3, &[])],
            &[
                &[0xA1, 0x03, 0x02, 0x01, 0x00],
                &[0xA2, 0x03, 0x02, 0x01, 0x00],
            ],
        ),
        (
            &[(0x61, NAME_AND_RESULT), (0xA3, &[]), (0xA1, &[])],
            &[&[0x02, 0x01, 0x00]],
        ),
        (
            &[(0x61, NAME_AND_RESULT), (0xA3, &[]), (0xA2, &[])],
            &[&[0x02, 0x01, 0x00]],
        ),
        (&[(0x60, NAME), (0xBE, &[])], &[VALUE]),
        (&[(0x62, &[]), (0xBE, &[])], &[VALUE]),
    ];

    const TITLES: &[&[u8]] = &[&[0x06, 0x01, 0x29], &[0x30, 0x02, 0x31, 0x00]];
    const QUALIFIERS: &[&[u8]] = &[&[0x02, 0x01, 0x05], &[0x31, 0x02, 0x30, 0x00]];

    /// The two authentication values, which hold one element with any tag.
    const AUTHENTICATION_VALUES: [(Path, &[&[u8]]); 2] = [
        (&[(0x60, NAME), (0xAC, &[])], &[&[0x80, 0x01, 0x41]]),
        (
            &[(0x61, NAME_AND_RESULT), (0xAA, &[])],
            &[&[0x80, 0x01, 0x41]],
        ),
    ];

    /// Returns `true` if the APDU needs another field before it is valid.
    fn needs_a_result(path: Path) -> bool {
        path[0] == (0x61, &[][..])
    }

    #[test]
    fn an_explicit_field_accepts_only_the_tags_of_its_type() {
        for (path, accepted) in EXPLICIT {
            for inner in accepted {
                let (input, _) = nested(path, inner);
                let (result, _) = strict(&input);
                assert!(result.is_ok() || needs_a_result(path), "{input:02X?}");
                assert_both(&input, &result);
            }
            for tag in tags_of_one_octet() {
                if accepted.iter().all(|inner| inner[0] != tag) {
                    let (input, offset) = nested(path, &[tag, 0x01, 0x00]);
                    assert_both(&input, &wrong(DecodeErrorKind::InvalidTag, offset));
                }
            }
        }
    }

    #[test]
    fn an_explicit_field_holds_exactly_one_element() {
        for (path, accepted) in EXPLICIT.into_iter().chain(AUTHENTICATION_VALUES) {
            for inner in accepted {
                // The last row has octets that are not an element.
                for octets in [
                    &[][..],
                    &[*inner, *inner].concat(),
                    &[*inner, &[0x05, 0x00]].concat(),
                    &[*inner, &[0x00]].concat(),
                ] {
                    let is_user_information = path.last().unwrap().0 == 0xBE;
                    if is_user_information && octets.is_empty() {
                        continue;
                    }
                    let (input, offset) = nested(path, octets);
                    assert_both(&input, &wrong(DecodeErrorKind::InvalidValue, offset - 2));
                }
            }
        }
    }

    #[test]
    fn a_value_that_is_not_valid_is_an_error_at_its_element() {
        let integers: &[&[u8]] = &[&[], &[0; 9]];
        let names: &[&[u8]] = &[&[], &[0x80], &[0x28, 0xCA]];
        let bit_strings: &[&[u8]] = &[&[], &[0x08, 0x00], &[0x01]];
        // Each row has a path, a tag, and the contents that are not valid.
        let cases: [(Path, u8, &[&[u8]]); 17] = [
            (&[(0x60, &[]), (0xA1, &[])], 0x06, names),
            (&[(0x61, &[]), (0xA1, &[])], 0x06, names),
            (&[(0x61, NAME), (0xA2, &[])], 0x02, integers),
            (&[(0x60, NAME), (0xA2, &[])], 0x06, names),
            (&[(0x60, NAME), (0xA3, &[])], 0x02, integers),
            (&[(0x60, NAME), (0xA6, &[])], 0x06, names),
            (&[(0x60, NAME), (0xA7, &[])], 0x02, integers),
            (&[(0x61, NAME_AND_RESULT), (0xA4, &[])], 0x06, names),
            (&[(0x61, NAME_AND_RESULT), (0xA5, &[])], 0x02, integers),
            (
                &[(0x61, NAME_AND_RESULT), (0xA3, &[]), (0xA1, &[])],
                0x02,
                integers,
            ),
            (&[(0x60, NAME)], 0x8A, bit_strings),
            (&[(0x60, NAME)], 0x8B, names),
            (&[(0x61, NAME_AND_RESULT)], 0x88, bit_strings),
            (&[(0x61, NAME_AND_RESULT)], 0x89, names),
            (&[(0x62, &[])], 0x80, integers),
            (&[(0x64, &[])], 0x80, integers),
            (&[(0x64, &[0x80, 0x01, 0x00])], 0x81, integers),
        ];
        for (path, tag, contents) in cases {
            for content in contents {
                let (input, offset) = nested(path, &element(tag, content));
                assert_both(&input, &wrong(DecodeErrorKind::InvalidValue, offset));
            }
        }
        for content in bit_strings {
            let version = element(0x80, content);
            for (tag, required) in [(0x60, NAME), (0x61, NAME_AND_RESULT)] {
                let input = element(tag, &[&version[..], required].concat());
                assert_both(&input, &wrong(DecodeErrorKind::InvalidValue, 2));
            }
        }
    }

    #[test]
    fn a_title_and_a_qualifier_have_two_forms() {
        // The titles are 1.1.2 and a directory name, and the qualifiers are -1 and a relative
        // distinguished name. The decoder does not look into the names.
        let fields = [
            0xA2, 0x04, 0x06, 0x02, 0x29, 0x02, 0xA3, 0x04, 0x31, 0x02, 0xFF, 0xFF, 0xA6, 0x04,
            0x30, 0x02, 0xFF, 0xFF, 0xA7, 0x03, 0x02, 0x01, 0xFF,
        ];
        let expected = Aarq {
            called_ap_title: Some(ApTitle::Form2(identifier(&[0x29, 0x02]))),
            called_ae_qualifier: Some(AeQualifier::Form1(&[0x31, 0x02, 0xFF, 0xFF])),
            calling_ap_title: Some(ApTitle::Form1(&[0x30, 0x02, 0xFF, 0xFF])),
            calling_ae_qualifier: Some(AeQualifier::Form2(-1)),
            ..only_name()
        };
        assert_both(&aarq_with(&fields), &Ok(Apdu::Aarq(expected)));

        // The name has the end-of-contents octets of an indefinite element.
        let fields = [
            0xA4, 0x80, 0x30, 0x80, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA5, 0x02, 0x31, 0x00,
        ];
        let expected = Aare {
            responding_ap_title: Some(ApTitle::Form1(&[0x30, 0x80, 0x31, 0x00, 0x00, 0x00])),
            responding_ae_qualifier: Some(AeQualifier::Form1(&[0x31, 0x00])),
            ..name_and_result()
        };
        assert_both(&aare_with(&fields), &Ok(Apdu::Aare(expected)));

        let fields = [0xA4, 0x03, 0x06, 0x01, 0x29, 0xA5, 0x03, 0x02, 0x01, 0x07];
        let expected = Aare {
            responding_ap_title: Some(ApTitle::Form2(identifier(&[0x29]))),
            responding_ae_qualifier: Some(AeQualifier::Form2(7)),
            ..name_and_result()
        };
        assert_both(&aare_with(&fields), &Ok(Apdu::Aare(expected)));
    }

    #[test]
    fn a_diagnostic_has_two_sources() {
        for (tag, diagnostic) in [
            (0xA1, Diagnostic::ServiceUser(9)),
            (0xA2, Diagnostic::ServiceProvider(9)),
        ] {
            let expected = Aare {
                result: 1,
                diagnostic: Some(diagnostic),
                ..name_and_result()
            };
            let mut input = aare_with(&[0xA3, 0x05, tag, 0x03, 0x02, 0x01, 0x09]);
            // The value of the result.
            input[11] = 1;
            assert_both(&input, &Ok(Apdu::Aare(expected)));
        }
    }

    #[test]
    fn an_aarq_and_an_aare_have_three_authentication_fields() {
        let bits = BitString {
            unused_bits: 6,
            bytes: &[0x80],
        };
        // The value in the last row has its end-of-contents octets. The decoder does not look into
        // the value.
        for (value, octets) in [
            (&[0x80, 0x01, 0x41][..], &[0x03, 0x80, 0x01, 0x41][..]),
            (&[0xA2, 0x01, 0xFF], &[0x03, 0xA2, 0x01, 0xFF]),
            (
                &[0xA3, 0x80, 0x05, 0x00, 0x00, 0x00],
                &[0x80, 0xA3, 0x80, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00],
            ),
        ] {
            // Each choice of the three fields.
            for choice in 0..8 {
                let has = |bit: u8| choice & bit != 0;
                let acse_requirements = has(1).then_some(bits);
                let mechanism_name = has(2).then(|| identifier(&[0x2A, 0x03]));
                let authentication_value = has(4).then_some(value);
                let fields = |[requirements, name, value]: [u8; 3]| {
                    let elements = [
                        (has(1), vec![requirements, 0x02, 0x06, 0x80]),
                        (has(2), vec![name, 0x02, 0x2A, 0x03]),
                        (has(4), [&[value], octets].concat()),
                    ];
                    let elements = elements.into_iter().filter(|(is_present, _)| *is_present);
                    let elements = elements.flat_map(|(_, element)| element);
                    elements
                        .chain(INFORMATION.iter().copied())
                        .collect::<Vec<_>>()
                };
                let user_information = Some(External::new(&[0x05, 0x00]));
                let expected = Aarq {
                    acse_requirements,
                    mechanism_name,
                    authentication_value,
                    user_information,
                    ..only_name()
                };
                let input = aarq_with(&fields([0x8A, 0x8B, 0xAC]));
                assert_both(&input, &Ok(Apdu::Aarq(expected)));
                let expected = Aare {
                    acse_requirements,
                    mechanism_name,
                    authentication_value,
                    user_information,
                    ..name_and_result()
                };
                let input = aare_with(&fields([0x88, 0x89, 0xAA]));
                assert_both(&input, &Ok(Apdu::Aare(expected)));
            }
        }
    }

    #[test]
    fn an_undefined_field_can_be_between_the_authentication_fields() {
        let [requirements, name, value]: [&[u8]; 3] = [
            &[0x8A, 0x02, 0x06, 0x80],
            &[0x8B, 0x02, 0x2A, 0x03],
            &[0xAC, 0x03, 0x80, 0x01, 0x41],
        ];
        let expected = Aarq {
            acse_requirements: BitString::from_content(&[0x06, 0x80]).ok(),
            mechanism_name: Some(identifier(&[0x2A, 0x03])),
            authentication_value: Some(&[0x80, 0x01, 0x41]),
            ..only_name()
        };
        let expected = Ok(Apdu::Aarq(expected));
        // The undefined tag numbers are 20 and 31.
        let undefined = [0xB4, 0x02, 0x05, 0x00, 0x9F, 0x1F, 0x00];
        for fields in [
            [requirements, &undefined, name, value],
            [requirements, name, &undefined, value],
        ] {
            assert_both(&aarq_with(&fields.concat()), &expected);
        }
    }

    #[test]
    fn an_authentication_value_can_have_each_tag() {
        for (path, _) in AUTHENTICATION_VALUES {
            for tag in tags_of_one_octet() {
                let (input, _) = nested(path, &[tag, 0x01, 0xFF]);
                let value = match strict(&input).0 {
                    Ok(Apdu::Aarq(aarq)) => aarq.authentication_value,
                    Ok(Apdu::Aare(aare)) => aare.authentication_value,
                    other => panic!("{other:?}"),
                };
                assert_eq!(value, Some(&[tag, 0x01, 0xFF][..]));
            }
        }
    }

    /// Returns an AARQ with the user information `28` that has this content. The content starts at
    /// offset 11.
    fn aarq_with_external(content: &[u8]) -> Vec<u8> {
        aarq_with(&element(0xBE, &element(0x28, content)))
    }

    #[test]
    fn user_information_holds_at_most_one_value() {
        for tag in 0x60..=0x64 {
            let required = match tag {
                0x60 => NAME,
                0x61 => NAME_AND_RESULT,
                0x64 => &[0x80, 0x01, 0x00],
                _ => &[],
            };
            let with = |fields: &[u8]| element(tag, &[required, fields].concat());
            let without_field = with(&[]);
            let absent = strict(&without_field).0;
            assert!(absent.is_ok());
            assert_both(&with(&[0xBE, 0x00]), &absent);
            assert_both(&with(&[0xBE, 0x80, 0x00, 0x00]), &absent);
            let expected = wrong(DecodeErrorKind::InvalidValue, 2 + required.len());
            assert_both(&with(&element(0xBE, &VALUE.repeat(2))), &expected);
        }
    }

    #[test]
    fn an_external_has_three_optional_fields_and_a_value() {
        for choice in 0..8 {
            let has = |bit: u8| choice & bit != 0;
            let fields = [
                if has(1) {
                    &[0x06, 0x02, 0x51, 0x01][..]
                } else {
                    &[]
                },
                if has(2) { &[0x02, 0x01, 0x03] } else { &[] },
                if has(4) {
                    &[0x07, 0x02, 0x41, 0x42]
                } else {
                    &[]
                },
            ]
            .concat();
            let information = External {
                direct_reference: has(1).then(|| identifier(&[0x51, 0x01])),
                indirect_reference: has(2).then_some(3),
                single_asn1: &[0x30, 0x02, 0x05, 0x00],
            };
            let expected = Aarq {
                user_information: Some(information),
                ..only_name()
            };
            // The three forms of a value. They give the same result.
            for value in [
                &[0xA0, 0x04, 0x30, 0x02, 0x05, 0x00][..],
                &[0x81, 0x04, 0x30, 0x02, 0x05, 0x00],
                &[0x82, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00],
                &[0xA0, 0x80, 0x30, 0x02, 0x05, 0x00, 0x00, 0x00],
            ] {
                let input = aarq_with_external(&[&fields[..], value].concat());
                assert_both(&input, &Ok(Apdu::Aarq(expected)));
            }
        }
        // The value has its end-of-contents octets in each form.
        for (tag, before) in [(0xA0, &[][..]), (0x81, &[]), (0x82, &[0x00])] {
            let single_asn1 = &[0x30, 0x80, 0x05, 0x00, 0x00, 0x00];
            let value = element(tag, &[before, single_asn1].concat());
            let expected = Aarq {
                user_information: Some(External::new(single_asn1)),
                ..only_name()
            };
            assert_both(&aarq_with_external(&value), &Ok(Apdu::Aarq(expected)));
        }
    }

    #[test]
    fn an_external_that_is_not_valid_is_an_error() {
        let invalid_tag = DecodeErrorKind::InvalidTag;
        let invalid_value = DecodeErrorKind::InvalidValue;
        // Each row has the content of 28. The element is at offset 9, and its content at 11.
        let cases: [(&[u8], DecodeErrorKind, usize); 32] = [
            // No value.
            (&[], invalid_value, 9),
            (&[6, 1, 0x28], invalid_value, 9),
            (&[2, 1, 3], invalid_value, 9),
            (&[7, 1, 0x41], invalid_value, 9),
            (&[6, 1, 0x28, 2, 1, 3, 7, 0], invalid_value, 9),
            // A field is at a wrong position, or occurs two times.
            (&[2, 1, 3, 6, 1, 0x28, 0xA0, 2, 5, 0], invalid_tag, 14),
            (&[7, 0, 2, 1, 3, 0xA0, 2, 5, 0], invalid_tag, 13),
            (&[6, 1, 0x28, 6, 1, 0x28, 0xA0, 2, 5, 0], invalid_tag, 14),
            // The constructed form of the data value descriptor.
            (&[0x27, 0, 0xA0, 2, 5, 0], invalid_tag, 11),
            // Not one of the three forms of a value.
            (&[0x80, 2, 5, 0], invalid_tag, 11),
            (&[0xA1, 2, 5, 0], invalid_tag, 11),
            (&[0xA2, 3, 0, 5, 0], invalid_tag, 11),
            (&[0x83, 2, 5, 0], invalid_tag, 11),
            (&[2, 1, 3, 0x30, 2, 5, 0], invalid_tag, 14),
            // One more element after the value.
            (&[0xA0, 2, 5, 0, 5, 0], invalid_tag, 15),
            (&[0x81, 2, 5, 0, 0x81, 2, 5, 0], invalid_tag, 15),
            (&[0x82, 3, 0, 5, 0, 2, 1, 3], invalid_tag, 16),
            // The value is not exactly one element.
            (&[0xA0, 0], invalid_value, 11),
            (&[0x81, 0], invalid_value, 11),
            (&[2, 1, 3, 0x82, 1, 0], invalid_value, 14),
            (&[0xA0, 4, 5, 0, 5, 0], invalid_value, 11),
            (&[0x81, 4, 5, 0, 5, 0], invalid_value, 11),
            (&[2, 1, 3, 0x82, 5, 0, 5, 0, 5, 0], invalid_value, 14),
            (&[0x81, 3, 5, 0, 0], invalid_value, 11),
            // The bits do not fill a whole number of octets, or the count of bits is not there.
            (&[0x82, 0], invalid_value, 11),
            (&[0x82, 3, 1, 5, 0], invalid_value, 11),
            (&[2, 1, 3, 0x82, 3, 7, 5, 0], invalid_value, 14),
            (&[0x82, 3, 8, 5, 0], invalid_value, 11),
            (&[0x82, 2, 5, 0], invalid_value, 11),
            (&[0x82, 1, 1], invalid_value, 11),
            // A reference that is not valid.
            (&[6, 1, 0x80, 0xA0, 2, 5, 0], invalid_value, 11),
            (&[6, 1, 0x28, 2, 0, 0xA0, 2, 5, 0], invalid_value, 14),
        ];
        for (content, kind, offset) in cases {
            assert_both(&aarq_with_external(content), &wrong(kind, offset));
        }
        // The inner element does not end. Its offset is the position in the input.
        for (content, offset) in [
            (&[0xA0, 2, 5, 1][..], 13),
            (&[0x81, 2, 5, 1], 13),
            (&[0x82, 3, 0, 5, 1], 14),
        ] {
            let expected = ber_error(DecodeErrorKind::Truncated, offset);
            assert_both(&aarq_with_external(content), &expected);
        }
    }

    #[test]
    fn each_length_can_be_in_the_indefinite_form() {
        let input = indefinite(aarq_of_the_capture());
        assert_eq!(input[..2], [0x60, 0x80]);
        let Ok(Apdu::Aarq(capture)) = strict(aarq_of_the_capture()).0 else {
            panic!("not AARQ")
        };
        let information = capture.user_information.unwrap();
        // The value is also in the indefinite form. Each other field is equal.
        let single_asn1 = indefinite(information.single_asn1);
        let expected = Aarq {
            user_information: Some(External {
                single_asn1: &single_asn1,
                ..information
            }),
            ..capture
        };
        assert_both(&input, &Ok(Apdu::Aarq(expected)));

        let input = indefinite(aare_of_the_capture());
        let Ok(Apdu::Aare(capture)) = strict(aare_of_the_capture()).0 else {
            panic!("not AARE")
        };
        let information = capture.user_information.unwrap();
        let single_asn1 = indefinite(information.single_asn1);
        let expected = Aare {
            user_information: Some(External {
                single_asn1: &single_asn1,
                ..information
            }),
            ..capture
        };
        assert_both(&input, &Ok(Apdu::Aare(expected)));
    }

    #[test]
    fn one_budget_applies_to_an_apdu() {
        let octet_aligned = aarq_with_external(&[0x07, 0x00, 0x81, 0x02, 0x05, 0x00]);
        let arbitrary = aarq_with_external(&[0x82, 0x03, 0x00, 0x05, 0x00]);
        let diagnostic = aare_with(&[0xA3, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x00]);
        let authentication = aarq_with(&[0xAC, 0x03, 0x80, 0x01, 0x41]);
        // Each row has the depth and the number of the elements that the decoder reads.
        for (input, depth, elements) in [
            (aarq_of_the_capture(), 5, 18),
            (aare_of_the_capture(), 5, 18),
            (&octet_aligned[..], 5, 8),
            (&arbitrary, 5, 7),
            (&diagnostic, 4, 8),
            (&authentication, 3, 5),
            (&[0x62, 0x03, 0x80, 0x01, 0x00], 2, 2),
            (&[0x63, 0x03, 0x80, 0x01, 0x00], 2, 2),
            (&[0x64, 0x06, 0x80, 0x01, 0x00, 0x81, 0x01, 0x01], 2, 3),
        ] {
            let indefinite = indefinite(input);
            for input in [input, &indefinite] {
                let expected = strict(input).0;
                assert!(expected.is_ok());
                let kind_within = |max_depth, max_elements| {
                    let limits = LIMITS
                        .with_max_ber_depth(max_depth)
                        .with_max_ber_elements(max_elements);
                    match decode_with(Mode::Strict, &limits, input).0 {
                        Err(error) => {
                            assert_eq!(error.layer, Layer::Ber);
                            Some(error.kind)
                        }
                        result => {
                            assert_eq!(result, expected);
                            None
                        }
                    }
                };
                // The scan for the end of the outer element goes into the user information.
                if input[1] != 0x80 {
                    assert_eq!(kind_within(depth, elements), None);
                    assert_eq!(
                        kind_within(depth - 1, elements),
                        Some(DecodeErrorKind::DepthExceeded)
                    );
                }
                assert_eq!(kind_within(32, elements), None);
                assert_eq!(
                    kind_within(32, elements - 1),
                    Some(DecodeErrorKind::ElementLimit)
                );
            }
        }
    }

    /// Returns the octets that `encode` writes.
    fn encoded(apdu: &Apdu<'_>) -> Vec<u8> {
        let mut buf = vec![0xEE; 10_000];
        let mut w = Writer::new(&mut buf);
        apdu.encode(&mut w).unwrap();
        w.as_bytes().to_vec()
    }

    /// Asserts that the value encodes to these octets, and that they decode to the value.
    #[track_caller]
    fn assert_canonical(apdu: Apdu<'_>, octets: &[u8]) {
        assert_eq!(encoded(&apdu), octets, "{apdu:?}");
        assert_both(octets, &Ok(apdu));
    }

    /// Returns an APDU of each type with each field.
    fn full_apdus() -> [Apdu<'static>; 5] {
        let protocol_version = BitString::from_content(&[0x06, 0x40]).ok();
        let acse_requirements = BitString::from_content(&[0x07, 0x80]).ok();
        let mechanism_name = Some(identifier(&[0x2A, 0x03]));
        let authentication_value = Some(&[0x80, 0x01, 0x41][..]);
        let user_information = Some(External {
            direct_reference: Some(identifier(&[0x51, 0x01])),
            indirect_reference: Some(300),
            single_asn1: &[0x05, 0x00],
        });
        let release = Release {
            reason: Some(30),
            user_information,
        };
        [
            Apdu::Aarq(Aarq {
                protocol_version,
                context_name: identifier(&[0x28]),
                called_ap_title: Some(ApTitle::Form2(identifier(&[0x29, 0x02]))),
                called_ae_qualifier: Some(AeQualifier::Form1(&[0x31, 0x00])),
                calling_ap_title: Some(ApTitle::Form1(&[0x30, 0x00])),
                calling_ae_qualifier: Some(AeQualifier::Form2(-2)),
                acse_requirements,
                mechanism_name,
                authentication_value,
                user_information,
            }),
            Apdu::Aare(Aare {
                protocol_version,
                context_name: identifier(&[0x28]),
                result: 1,
                diagnostic: Some(Diagnostic::ServiceProvider(2)),
                responding_ap_title: Some(ApTitle::Form1(&[0x30, 0x00])),
                responding_ae_qualifier: Some(AeQualifier::Form1(&[0x31, 0x00])),
                acse_requirements,
                mechanism_name,
                authentication_value,
                user_information,
            }),
            Apdu::Rlrq(release),
            Apdu::Rlre(release),
            Apdu::Abrt(Abort {
                source: 1,
                diagnostic: Some(3),
                user_information,
            }),
        ]
    }

    #[test]
    fn each_apdu_has_one_canonical_form() {
        let information = [
            0xBE, 0x0E, 0x28, 0x0C, 0x06, 0x02, 0x51, 0x01, 0x02, 0x02, 0x01, 0x2C, 0xA0, 0x02,
            0x05, 0x00,
        ];
        let fields: [&[u8]; 5] = [
            &[
                0x80, 0x02, 0x06, 0x40, 0xA1, 0x03, 0x06, 0x01, 0x28, 0xA2, 0x04, 0x06, 0x02, 0x29,
                0x02, 0xA3, 0x02, 0x31, 0x00, 0xA6, 0x02, 0x30, 0x00, 0xA7, 0x03, 0x02, 0x01, 0xFE,
                0x8A, 0x02, 0x07, 0x80, 0x8B, 0x02, 0x2A, 0x03, 0xAC, 0x03, 0x80, 0x01, 0x41,
            ],
            &[
                0x80, 0x02, 0x06, 0x40, 0xA1, 0x03, 0x06, 0x01, 0x28, 0xA2, 0x03, 0x02, 0x01, 0x01,
                0xA3, 0x05, 0xA2, 0x03, 0x02, 0x01, 0x02, 0xA4, 0x02, 0x30, 0x00, 0xA5, 0x02, 0x31,
                0x00, 0x88, 0x02, 0x07, 0x80, 0x89, 0x02, 0x2A, 0x03, 0xAA, 0x03, 0x80, 0x01, 0x41,
            ],
            &[0x80, 0x01, 0x1E],
            &[0x80, 0x01, 0x1E],
            &[0x80, 0x01, 0x01, 0x81, 0x01, 0x03],
        ];
        for ((apdu, tag), fields) in full_apdus().into_iter().zip(0x60..).zip(fields) {
            let octets = element(tag, &[fields, &information].concat());
            assert_canonical(apdu, &octets);
        }

        assert_canonical(Apdu::Aarq(only_name()), &aarq_with(&[]));
        assert_canonical(Apdu::Aare(name_and_result()), &aare_with(&[]));
        assert_canonical(Apdu::Rlrq(Release::default()), &[0x62, 0x00]);
        assert_canonical(Apdu::Rlre(Release::default()), &[0x63, 0x00]);
        assert_canonical(Apdu::Abrt(Abort::new(0)), &[0x64, 0x03, 0x80, 0x01, 0x00]);
        let release = Release {
            reason: None,
            user_information: Some(External::new(&[0x05, 0x00])),
        };
        assert_canonical(Apdu::Rlrq(release), &element(0x62, INFORMATION));
    }

    #[test]
    fn encode_writes_the_shortest_definite_lengths_and_keeps_raw_values() {
        // The lengths are in the indefinite form, also in the raw values.
        let title = [0x30, 0x80, 0x31, 0x80, 0x00, 0x00, 0x00, 0x00];
        let authentication = [0xA2, 0x80, 0x05, 0x00, 0x00, 0x00];
        let input = [
            &[0x60, 0x80, 0xA1, 0x81, 0x03, 0x06, 0x01, 0x28, 0xA6, 0x80][..],
            &title,
            &[0x00, 0x00, 0xAC, 0x80],
            &authentication,
            &[0x00, 0x00],
            // The integer is not in its shortest form, and the value has the form 82.
            &[0xBE, 0x80, 0x28, 0x80, 0x02, 0x02, 0x00, 0x03],
            &[0x82, 0x03, 0x00, 0x05, 0x00],
            &[0x00; 6],
        ]
        .concat();
        let (result, deviations) = strict(&input);
        assert_eq!(deviations, []);
        let expected = [
            NAME,
            &element(0xA6, &title),
            &element(0xAC, &authentication),
            &[
                0xBE, 0x09, 0x28, 0x07, 0x02, 0x01, 0x03, 0xA0, 0x02, 0x05, 0x00,
            ],
        ]
        .concat();
        assert_canonical(result.unwrap(), &element(0x60, &expected));
    }

    #[test]
    fn encode_writes_all_octets_or_none() {
        let before = [0x05, 0x00];
        let provider = Aare {
            diagnostic: Some(Diagnostic::ServiceUser(1)),
            ..name_and_result()
        };
        for apdu in full_apdus().into_iter().chain([Apdu::Aare(provider)]) {
            let alone = encoded(&apdu);
            for free in 0..=alone.len() {
                let mut buf = vec![0; free + before.len()];
                let mut w = Writer::new(&mut buf);
                w.prepend(&before).unwrap();
                let result = apdu.encode(&mut w);
                if free < alone.len() {
                    assert_eq!(result, Err(EncodeError::BufferFull), "{free}");
                    assert_eq!((w.as_bytes(), w.len()), (&before[..], before.len()));
                } else {
                    let expected = [&alone[..], &before].concat();
                    assert_eq!((result, w.as_bytes()), (Ok(()), &expected[..]));
                }
            }
        }
    }

    #[test]
    fn the_functions_that_make_a_value_set_the_required_fields() {
        let context_name = identifier(&[0x28, 0xCA, 0x22, 0x02, 0x03]);
        let request = Aarq {
            protocol_version: None,
            context_name,
            called_ap_title: None,
            called_ae_qualifier: None,
            calling_ap_title: None,
            calling_ae_qualifier: None,
            acse_requirements: None,
            mechanism_name: None,
            authentication_value: None,
            user_information: None,
        };
        assert_eq!(Aarq::new(context_name), request);
        let response = Aare {
            protocol_version: None,
            context_name,
            result: 2,
            diagnostic: None,
            responding_ap_title: None,
            responding_ae_qualifier: None,
            acse_requirements: None,
            mechanism_name: None,
            authentication_value: None,
            user_information: None,
        };
        assert_eq!(Aare::new(context_name, 2), response);
        let abort = Abort {
            source: 1,
            diagnostic: None,
            user_information: None,
        };
        assert_eq!(Abort::new(1), abort);
        let external = External {
            direct_reference: None,
            indirect_reference: None,
            single_asn1: &[0x05, 0x00],
        };
        assert_eq!(External::new(&[0x05, 0x00]), external);
        let release = Release {
            reason: None,
            user_information: None,
        };
        assert_eq!(Release::default(), release);
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        let (in_strict, in_tolerant) = (strict(input), tolerant(input));
        assert_eq!(in_strict.1, []);
        match in_strict.0 {
            Err(DecodeError {
                kind: DecodeErrorKind::Rejected(deviation),
                offset,
                ..
            }) => assert_eq!(in_tolerant.1.first(), Some(&(deviation, offset))),
            _ => assert_eq!(in_strict, in_tolerant),
        }
        for (result, _) in [in_strict, in_tolerant] {
            match result {
                Ok(apdu) => {
                    let octets = encoded(&apdu);
                    assert!(octets.len() <= input.len());
                    assert_eq!(tolerant(&octets).0, Ok(apdu));
                }
                Err(error) => {
                    assert!([Layer::Ber, Layer::Acse].contains(&error.layer));
                    assert!(error.offset < input.len().max(1));
                }
            }
        }
    }

    #[test]
    fn no_change_to_a_capture_vector_makes_the_decoder_panic() {
        for vector in [aarq_of_the_capture(), aare_of_the_capture()] {
            let mut input = vector.to_vec();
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

    /// A tag with one octet.
    fn arb_tag() -> impl Strategy<Value = u8> {
        select(tags_of_one_octet().collect::<Vec<_>>())
    }

    /// Octets that look like an APDU, and that the decoder often accepts.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let field = (0..5_usize, any::<prop::sample::Index>(), arb_tag());
        let fields = vec(field, 0..=6);
        let flags = any::<[bool; 2]>();
        (0..5_usize, fields, flags).prop_map(|(apdu, choices, [sorted, in_indefinite_form])| {
            let definition = &DEFINITIONS[apdu];
            let mut fields = definition.required.to_vec();
            for (kind, index, tag) in choices {
                fields.push(match kind {
                    0 => (tag, &[0x05, 0x00]),
                    1 => definition.field(*index.get(definition.order)),
                    _ => *index.get(definition.read),
                });
            }
            if sorted {
                fields = definition.with_required(&fields[definition.required.len()..]);
                fields.dedup_by_key(|field| field.0);
            }
            let octets = definition.apdu(&fields);
            if in_indefinite_form {
                indefinite(&octets)
            } else {
                octets
            }
        })
    }

    /// Octets that a value can borrow. The test does not free them.
    fn arb_static(max_len: usize) -> impl Strategy<Value = &'static [u8]> {
        vec(any::<u8>(), 0..=max_len).prop_map(|octets| &*octets.leak())
    }

    /// An element with this tag and with random content.
    fn arb_element(tag: u8, max_len: usize) -> impl Strategy<Value = &'static [u8]> {
        arb_static(max_len).prop_map(move |content| &*element(tag, content).leak())
    }

    fn arb_oid() -> impl Strategy<Value = Oid<'static>> {
        let first_two = prop_oneof![(0_u64..2, 0_u64..40), (Just(2), 0..=u64::MAX - 80)];
        (first_two, vec(any::<u64>(), 0..4)).prop_map(|((root, second), rest)| {
            let mut buf = [0; 64];
            let mut w = Writer::new(&mut buf);
            let arcs = [vec![root, second], rest].concat();
            w.oid(OBJECT_IDENTIFIER, &arcs).unwrap();
            // The tag and the length have two octets.
            identifier(w.as_bytes()[2..].to_vec().leak())
        })
    }

    fn arb_bits() -> impl Strategy<Value = BitString<'static>> {
        (0..8_u8, arb_static(3)).prop_map(|(unused_bits, bytes)| BitString {
            unused_bits: if bytes.is_empty() { 0 } else { unused_bits },
            bytes,
        })
    }

    fn arb_title() -> impl Strategy<Value = ApTitle<'static>> {
        prop_oneof![
            arb_element(0x30, 40).prop_map(ApTitle::Form1),
            arb_oid().prop_map(ApTitle::Form2),
        ]
    }

    fn arb_qualifier() -> impl Strategy<Value = AeQualifier<'static>> {
        prop_oneof![
            arb_element(0x31, 40).prop_map(AeQualifier::Form1),
            any::<i64>().prop_map(AeQualifier::Form2),
        ]
    }

    /// The three authentication fields, each one present or absent.
    fn arb_authentication() -> impl Strategy<
        Value = (
            Option<BitString<'static>>,
            Option<Oid<'static>>,
            Option<&'static [u8]>,
        ),
    > {
        let value = arb_tag().prop_flat_map(|tag| arb_element(tag, 40));
        (
            option::of(arb_bits()),
            option::of(arb_oid()),
            option::of(value),
        )
    }

    fn arb_external() -> impl Strategy<Value = Option<External<'static>>> {
        let single_asn1 = arb_tag().prop_flat_map(|tag| arb_element(tag, 300));
        let fields = (option::of(arb_oid()), any::<Option<i64>>(), single_asn1);
        let external =
            fields.prop_map(
                |(direct_reference, indirect_reference, single_asn1)| External {
                    direct_reference,
                    indirect_reference,
                    single_asn1,
                },
            );
        option::of(external)
    }

    fn arb_aarq() -> impl Strategy<Value = Apdu<'static>> {
        let titles = (option::of(arb_title()), option::of(arb_title()));
        let qualifiers = (option::of(arb_qualifier()), option::of(arb_qualifier()));
        let others = (option::of(arb_bits()), arb_oid(), arb_authentication());
        (others, titles, qualifiers, arb_external()).prop_map(
            |(others, titles, qualifiers, user_information)| {
                let (protocol_version, context_name, authentication) = others;
                let (acse_requirements, mechanism_name, authentication_value) = authentication;
                Apdu::Aarq(Aarq {
                    protocol_version,
                    context_name,
                    called_ap_title: titles.0,
                    called_ae_qualifier: qualifiers.0,
                    calling_ap_title: titles.1,
                    calling_ae_qualifier: qualifiers.1,
                    acse_requirements,
                    mechanism_name,
                    authentication_value,
                    user_information,
                })
            },
        )
    }

    fn arb_aare() -> impl Strategy<Value = Apdu<'static>> {
        let diagnostic = prop_oneof![
            any::<i64>().prop_map(Diagnostic::ServiceUser),
            any::<i64>().prop_map(Diagnostic::ServiceProvider),
        ];
        let fields = (
            option::of(arb_bits()),
            arb_oid(),
            any::<i64>(),
            option::of(diagnostic),
            option::of(arb_title()),
            option::of(arb_qualifier()),
            arb_authentication(),
            arb_external(),
        );
        fields.prop_map(|fields| {
            let (acse_requirements, mechanism_name, authentication_value) = fields.6;
            Apdu::Aare(Aare {
                protocol_version: fields.0,
                context_name: fields.1,
                result: fields.2,
                diagnostic: fields.3,
                responding_ap_title: fields.4,
                responding_ae_qualifier: fields.5,
                acse_requirements,
                mechanism_name,
                authentication_value,
                user_information: fields.7,
            })
        })
    }

    fn arb_release() -> impl Strategy<Value = Release<'static>> {
        (any::<Option<i64>>(), arb_external()).prop_map(|(reason, user_information)| Release {
            reason,
            user_information,
        })
    }

    fn arb_abort() -> impl Strategy<Value = Apdu<'static>> {
        let fields = (any::<i64>(), any::<Option<i64>>(), arb_external());
        fields.prop_map(|(source, diagnostic, user_information)| {
            Apdu::Abrt(Abort {
                source,
                diagnostic,
                user_information,
            })
        })
    }

    fn arb_apdu() -> impl Strategy<Value = Apdu<'static>> {
        prop_oneof![
            3 => arb_aarq(),
            3 => arb_aare(),
            1 => arb_release().prop_map(Apdu::Rlrq),
            1 => arb_release().prop_map(Apdu::Rlre),
            1 => arb_abort(),
        ]
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_octets()],
        ) {
            check(&input);
        }

        #[test]
        fn an_apdu_decodes_to_the_same_value(apdu in arb_apdu()) {
            let octets = encoded(&apdu);
            prop_assert_eq!(strict(&octets), (Ok(apdu), vec![]));
        }
    }
}
