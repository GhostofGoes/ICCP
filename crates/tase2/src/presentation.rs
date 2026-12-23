// SPDX-License-Identifier: GPL-3.0-or-later

//! The presentation layer (X.226), with the presentation PDUs (PPDUs) of the normal mode.
//!
//! The input of a decoder is the user data of one SPDU. A CP and a CPA have the same tag, so the
//! caller selects the decoder from the type of the SPDU:
//!
//! | SPDU | PPDU | Decoder |
//! |---|---|---|
//! | CONNECT | CP | [`decode_cp`] |
//! | ACCEPT | CPA | [`decode_cpa`] |
//! | REFUSE | CPR | [`decode_cpr`] |
//! | ABORT | user abort (ARU) or provider abort (ARP) | [`decode_abort`] |
//! | Each other one | user data only | [`decode_user_data`] |
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::presentation::{self, CpParams};
//!
//! let mut params = CpParams::default();
//! params.called_psel = &[0, 0, 0, 1];
//! params.contexts = &[(1, &[2, 2, 1, 0, 1]), (3, &[1, 0, 9506, 2, 1])];
//!
//! // The user data of the CP is one value of the context 1.
//! let mut buf = [0; 128];
//! let mut writer = Writer::new(&mut buf);
//! writer.prepend(&[0x60, 0x00])?;
//! presentation::wrap_user_data(&mut writer, 1)?;
//! presentation::wrap_cp(&mut writer, &params)?;
//!
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! let cp = presentation::decode_cp(writer.as_bytes(), &mut ctx)?;
//! assert_eq!(cp.called_psel, Some(&[0, 0, 0, 1][..]));
//! assert!(cp.contexts().map(|context| context.id).eq([1, 3]));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Rules of the decoders
//!
//! - A field that a decoder reads has one accepted form. A list or a group is constructed. An
//!   integer, an object identifier, or a string is primitive. X.690 also permits a string in the
//!   constructed form, but a borrowed field cannot hold it. The decoders do not support that form.
//! - The user data of a PPDU must have the full encoding, with the tag `61`. The decoders do not
//!   support the simple encoding, with the tag `40` or `60`.
//! - A decoder skips some of the fields that X.226 and its first amendment define, because this
//!   crate does not use them. The documentation of each decoder names them. Such a field is not an
//!   unknown field, but the decoded value does not show that it was there.
//! - In a CP, the decoder also skips each field that X.226 does not define, because X.226 8.5.1
//!   tells a receiver to ignore it. The exception is an item of the context definition list, where
//!   such a field is [`DecodeErrorKind::InvalidTag`]. In each other PPDU, X.226 6.4.4.3 makes an
//!   unknown field an error. It is the deviation [`Deviation::UnknownField`], and the tolerant mode
//!   skips the field. In an item of the user data of each PPDU, such a field is
//!   [`DecodeErrorKind::InvalidTag`] in both modes.
//! - A sequence of fields with context tags has the ascending order of the tag numbers, with the
//!   user data last. A field that comes after a later one, or after an equal one, is the deviation
//!   [`Deviation::FieldOrder`]. An unknown field, and a field that the decoder skips in a CP, have
//!   no position in this order. The outer members of a CP and a CPA are a set, with no order.
//! - A context definition and an item of the user data have a fixed order of fields. A wrong order
//!   there is [`DecodeErrorKind::InvalidTag`] in both modes.
//! - The decoders do not judge the values, for example the protocol version, the identifier of a
//!   context, or a result.
//!
//! The tolerant mode can report a deviation and then return an error.
//!
//! # Limits of the encoders
//!
//! [`wrap_user_data`] writes user data with one presentation data value (PDV), which is a single
//! ASN.1 value. No function of this module makes user data with more than one PDV, or a PDV with
//! another form or a transfer syntax name. [`decode_user_data`] reads all of these. The encoders of
//! the PPDUs copy the user data that they get.
//!
//! # Errors of the decoders
//!
//! An error of the BER reader has [`Layer::Ber`], and each other error has [`Layer::Presentation`].
//! The offset is the position of the element that is wrong, from the start of the input.
//!
//! - [`DecodeErrorKind::InvalidTag`] if an element has a tag or a form that is not permitted at its
//!   position.
//! - [`DecodeErrorKind::InvalidLength`] if octets follow the PPDU.
//! - [`DecodeErrorKind::InvalidValue`] if a value is not valid, if a field that the decoder reads
//!   occurs two times, or if the user data of a PPDU has the simple encoding. Also if a required
//!   field is missing. The offset is then the position of the element that must hold the field.
//! - [`DecodeErrorKind::Rejected`] in the strict mode for each deviation.
//! - Each error of [`Reader::read`].
//!
//! # Evidence
//!
//! The tolerant mode accepts two deviations. Each one has a fact behind it, with a status and the
//! sources in the [evidence register][evidence]:
//!
//! - [`Deviation::FieldOrder`]: a real product sends the fields of a CP and a CPA in the order of
//!   the definition. Status: Confirmed.
//! - [`Deviation::UnknownField`]: a receiver ignores an undefined field in a CP only. Status:
//!   Unverified.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

use core::iter;

use crate::ber::{BitString, Budget, Class, Mark, Oid, Reader, Tag, Tlv, Writer, decode_integer};
use crate::dialect::{DecodeCtx, Deviation, Discard, Mode};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};
use crate::limits::Limits;

const INTEGER: Tag = Tag::universal(2);
const OBJECT_IDENTIFIER: Tag = Tag::universal(6);
const SEQUENCE: Tag = Tag::universal(16).constructed();
const SET: Tag = Tag::universal(17).constructed();

/// The tag of a user abort. A provider abort has the tag `SEQUENCE`.
const USER_ABORT: Tag = Tag::context(0).constructed();

/// User data with the full encoding.
const USER_DATA: Tag = Tag::application(1).constructed();

/// User data with the simple encoding, which is primitive or constructed.
const SIMPLE_USER_DATA: [Tag; 2] = [Tag::application(0), Tag::application(0).constructed()];

// The members of a CP and a CPA.
const MODE_SELECTOR: Tag = Tag::context(0).constructed();
const PARAMETERS: Tag = Tag::context(2).constructed();

/// The member of the mode selector.
const MODE: Tag = Tag::context(0);
const NORMAL_MODE: i64 = 1;

// The fields of the PPDUs for the connection.
const PROTOCOL_VERSION: Tag = Tag::context(0);
const CALLING_SELECTOR: Tag = Tag::context(1);
const CALLED_SELECTOR: Tag = Tag::context(2);
const RESPONDING_SELECTOR: Tag = Tag::context(3);
const CONTEXT_DEFINITIONS: Tag = Tag::context(4).constructed();
const CONTEXT_RESULTS: Tag = Tag::context(5).constructed();
const DEFAULT_CONTEXT: Tag = Tag::context(6).constructed();
const REQUIREMENTS: Tag = Tag::context(8);
const REJECT_REASON: Tag = Tag::context(10);

// The fields of the default context.
const DEFAULT_ABSTRACT_SYNTAX: Tag = Tag::context(0);
const DEFAULT_TRANSFER_SYNTAX: Tag = Tag::context(1);

// The fields of a context result.
const RESULT: Tag = Tag::context(0);
const RESULT_TRANSFER_SYNTAX: Tag = Tag::context(1);
const RESULT_REASON: Tag = Tag::context(2);
const ACCEPTANCE: i64 = 0;
const PROVIDER_REJECTION: i64 = 2;

/// The provider reason "not specified".
const REASON_NOT_SPECIFIED: i64 = 0;

// The fields of a provider abort.
const ABORT_REASON: Tag = Tag::context(0);
const ABORT_EVENT: Tag = Tag::context(1);

// The three forms of the value of a PDV.
const SINGLE_ASN1: Tag = Tag::context(0).constructed();
const OCTET_ALIGNED: Tag = Tag::context(1);
const ARBITRARY: Tag = Tag::context(2);

/// The content of a bit string with the protocol version 1.
const VERSION_1: [u8; 2] = [0x07, 0x80];

/// The BER transfer syntax.
const BER: [u64; 3] = [2, 1, 1];

/// The fields of a PPDU, or of a group in it.
struct Layout<const N: usize> {
    /// The fields that the decoder reads, in the order of the result of `read_fields`.
    read: [Tag; N],
    /// The numbers of the context tags that X.226 defines and the decoder skips. These fields have
    /// a position in the order.
    skip: &'static [u32],
    /// `true` if the order of the fields has a meaning.
    is_sequence: bool,
}

/// The members of a CP and a CPA. They are a set (X.226 8.2).
const MEMBERS: Layout<2> = Layout {
    read: [MODE_SELECTOR, PARAMETERS],
    skip: &[],
    is_sequence: false,
};

/// The members of the mode selector, which is also a set (X.226 8.2).
const MODE_SELECTOR_MEMBERS: Layout<1> = Layout {
    read: [MODE],
    skip: &[],
    is_sequence: false,
};

/// The normal-mode parameters of a CP.
///
/// X.226 and its first amendment also define the tag numbers 9, 11, 12, and 14, which this crate
/// does not use. They are not in `skip`, because a field that the decoder skips in a CP has no
/// position in the order.
const CP_PARAMETERS: Layout<7> = Layout {
    read: [
        PROTOCOL_VERSION,
        CALLING_SELECTOR,
        CALLED_SELECTOR,
        CONTEXT_DEFINITIONS,
        DEFAULT_CONTEXT,
        REQUIREMENTS,
        USER_DATA,
    ],
    skip: &[],
    is_sequence: true,
};

/// The fields of the default context in a CP.
const DEFAULT_CONTEXT_FIELDS: Layout<2> = Layout {
    read: [DEFAULT_ABSTRACT_SYNTAX, DEFAULT_TRANSFER_SYNTAX],
    skip: &[],
    is_sequence: true,
};

/// The normal-mode parameters of a CPA. The first amendment of X.226 adds 11 and 13.
const CPA_PARAMETERS: Layout<5> = Layout {
    read: [
        PROTOCOL_VERSION,
        RESPONDING_SELECTOR,
        CONTEXT_RESULTS,
        REQUIREMENTS,
        USER_DATA,
    ],
    skip: &[9, 11, 13],
    is_sequence: true,
};

const CONTEXT_RESULT_FIELDS: Layout<3> = Layout {
    read: [RESULT, RESULT_TRANSFER_SYNTAX, RESULT_REASON],
    skip: &[],
    is_sequence: true,
};

const CPR_FIELDS: Layout<3> = Layout {
    read: [RESPONDING_SELECTOR, REJECT_REASON, USER_DATA],
    skip: &[0, 5, 7],
    is_sequence: true,
};

const USER_ABORT_FIELDS: Layout<1> = Layout {
    read: [USER_DATA],
    skip: &[0],
    is_sequence: true,
};

const PROVIDER_ABORT_FIELDS: Layout<2> = Layout {
    read: [ABORT_REASON, ABORT_EVENT],
    skip: &[],
    is_sequence: true,
};

/// What a decoder does with a field that is not in its layout.
#[derive(Clone, Copy)]
enum Unknown {
    /// The rule for a CP. X.226 8.5.1 gives it for a field that X.226 does not define.
    Ignore,
    /// The rule for each other PPDU (X.226 6.4.4.3). The field is a deviation.
    Tolerate,
}

/// A presentation context that a CP proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ContextDef<'a> {
    /// The identifier of the context.
    pub id: i64,
    /// The name of the abstract syntax.
    pub abstract_syntax: Oid<'a>,
    /// The names of the transfer syntaxes: one or more elements with the tag `06`, each one a valid
    /// object identifier. A [`Reader`] reads them.
    pub transfer_syntaxes: &'a [u8],
}

impl<'a> ContextDef<'a> {
    /// Makes a context definition from its fields.
    #[must_use]
    pub const fn new(id: i64, abstract_syntax: Oid<'a>, transfer_syntaxes: &'a [u8]) -> Self {
        Self {
            id,
            abstract_syntax,
            transfer_syntaxes,
        }
    }
}

/// The default context that a CP names.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DefaultContext<'a> {
    /// The name of the abstract syntax (`80`).
    pub abstract_syntax: Oid<'a>,
    /// The name of the transfer syntax (`81`).
    pub transfer_syntax: Oid<'a>,
}

impl<'a> DefaultContext<'a> {
    /// Makes a default context from its fields.
    #[must_use]
    pub const fn new(abstract_syntax: Oid<'a>, transfer_syntax: Oid<'a>) -> Self {
        Self {
            abstract_syntax,
            transfer_syntax,
        }
    }
}

/// The answer of a CPA to one proposed presentation context.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ContextResult<'a> {
    /// The result (`80`): 0 for acceptance, 1 for a rejection by the user, and 2 for a rejection by
    /// the provider.
    pub result: i64,
    /// The name of the transfer syntax of an accepted context (`81`).
    pub transfer_syntax: Option<Oid<'a>>,
    /// The reason of the provider for a rejection (`82`).
    pub provider_reason: Option<i64>,
}

impl ContextResult<'_> {
    /// Makes a context result with no other field.
    #[must_use]
    pub const fn new(result: i64) -> Self {
        Self {
            result,
            transfer_syntax: None,
            provider_reason: None,
        }
    }
}

/// The fields of a CP, which asks for a connection.
///
/// The number in each description is the octet of the tag, in hexadecimal. Two values are equal
/// only if their context lists have the same octets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Cp<'a> {
    /// The protocol versions (`80`). Bit 0 is version 1.
    pub protocol_version: Option<BitString<'a>>,
    /// The presentation selector of the caller (`81`).
    pub calling_psel: Option<&'a [u8]>,
    /// The presentation selector of the called side (`82`).
    pub called_psel: Option<&'a [u8]>,
    /// The default context (`A6`). A responder that does not support it must reject the connection
    /// with a CPR that has two fields: the provider reason 5, and the default context result 2 (tag
    /// number 7). X.226 6.2.6.2 requires both. A [`Cpr`] does not hold the default context result.
    pub default_context: Option<DefaultContext<'a>>,
    /// The functional units of the presentation layer (`88`): bit 0 for the context management, and
    /// bit 1 for the context restoration.
    pub requirements: Option<BitString<'a>>,
    /// The user data: a whole element with the tag `61`. [`decode_user_data`] decodes it.
    pub user_data: Option<&'a [u8]>,
    /// The content of the list `A4`. A decoder examined each item.
    context_list: Option<&'a [u8]>,
}

impl<'a> Cp<'a> {
    /// Returns the proposed contexts, in the order of the PDU.
    pub fn contexts(&self) -> impl Iterator<Item = ContextDef<'a>> + use<'a> {
        decoded_items(self.context_list, |items, item, _| context_def(items, item))
    }
}

/// The fields of a CPA, which accepts a connection.
///
/// The number in each description is the octet of the tag, in hexadecimal. Two values are equal
/// only if their result lists have the same octets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Cpa<'a> {
    /// The protocol version (`80`). Bit 0 is version 1.
    pub protocol_version: Option<BitString<'a>>,
    /// The presentation selector of the side that responds (`83`).
    pub responding_psel: Option<&'a [u8]>,
    /// The functional units of the presentation layer (`88`), with the bits of
    /// [`Cp::requirements`].
    pub requirements: Option<BitString<'a>>,
    /// The user data: a whole element with the tag `61`. [`decode_user_data`] decodes it.
    pub user_data: Option<&'a [u8]>,
    /// The content of the list `A5`. A decoder examined each item.
    result_list: Option<&'a [u8]>,
}

impl<'a> Cpa<'a> {
    /// Returns the results. They have the order of the contexts in the CP.
    pub fn results(&self) -> impl Iterator<Item = ContextResult<'a>> + use<'a> {
        decoded_items(self.result_list, context_result)
    }
}

/// The fields of a CPR, which rejects a connection.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Cpr<'a> {
    /// The presentation selector of the side that responds (`83`).
    pub responding_psel: Option<&'a [u8]>,
    /// The reason of the provider (`8A`). It is absent if the user rejects the connection.
    pub provider_reason: Option<i64>,
    /// The user data: a whole element with the tag `61`. [`decode_user_data`] decodes it.
    pub user_data: Option<&'a [u8]>,
}

/// An abort, which ends a connection at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "X.226 has exactly two abort PPDUs in the normal mode"
)]
pub enum Abort<'a> {
    /// An abort by the user (ARU).
    User {
        /// The user data: a whole element with the tag `61`. [`decode_user_data`] decodes it.
        user_data: Option<&'a [u8]>,
    },
    /// An abort by the provider (ARP).
    Provider {
        /// The reason (`80`).
        reason: Option<i64>,
        /// The identifier of the event that caused the abort (`81`).
        event: Option<i64>,
    },
}

/// The value of a [`Pdv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "X.226 has exactly three forms of a presentation data value"
)]
pub enum PdvValue<'a> {
    /// One BER element, with its tag (`A0`).
    SingleAsn1(&'a [u8]),
    /// A series of octets (`81`).
    OctetAligned(&'a [u8]),
    /// A series of bits (`82`).
    Arbitrary(BitString<'a>),
}

/// A presentation data value (PDV): a PDU of the layer above, with its presentation context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Pdv<'a> {
    /// The name of the transfer syntax.
    pub transfer_syntax: Option<Oid<'a>>,
    /// The identifier of the presentation context.
    pub context_id: i64,
    /// The value.
    pub value: PdvValue<'a>,
}

impl<'a> Pdv<'a> {
    /// Makes a value with no transfer syntax.
    #[must_use]
    pub const fn new(context_id: i64, value: PdvValue<'a>) -> Self {
        Self {
            transfer_syntax: None,
            context_id,
            value,
        }
    }
}

/// Decodes a CP, which is the user data of a session CONNECT.
///
/// More user data elements can follow the CP element (X.226 8.3.3). They repeat the user data in
/// other transfer syntaxes. The decoder examines only the tag and the length of each one.
///
/// The decoder skips these fields, which X.226 and its first amendment define: the user session
/// requirements (tag number 9), the protocol options (11), the nominated context (12), and the
/// extensions (14). It also skips the parameters of the X.410 mode, and each field that X.226 does
/// not define. The exception is an item of the context definition list, where a field that X.226
/// does not define is [`DecodeErrorKind::InvalidTag`].
///
/// This decoder reports only the deviation [`Deviation::FieldOrder`].
///
/// # Errors
///
/// See the [module documentation](self#errors-of-the-decoders). In addition:
///
/// - [`DecodeErrorKind::InvalidValue`] if the mode is not the normal mode.
/// - [`DecodeErrorKind::SizeLimit`] if the CP has more contexts than
///   [`Limits::max_presentation_contexts`].
pub fn decode_cp<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Cp<'a>, DecodeError> {
    let budget = Budget::new(ctx.limits);
    let mut pdu = Reader::new(input, &budget);
    let cp = read_outer(&mut pdu, &[SET])?;
    while let Ok(Some(tag)) = pdu.peek_tag() {
        if tag != USER_DATA && !SIMPLE_USER_DATA.contains(&tag) {
            break;
        }
        pdu.read()?;
    }
    check_end(&pdu)?;

    let Some(mut fields) = enter_normal_mode(&pdu, &cp, Unknown::Ignore, ctx)? else {
        return Ok(Cp::default());
    };
    let [
        protocol_version,
        calling_psel,
        called_psel,
        contexts,
        default_context,
        requirements,
        user_data,
    ] = read_fields(&mut fields, &CP_PARAMETERS, Unknown::Ignore, ctx)?;
    if let Some(list) = &contexts {
        check_items(&fields, list, ctx, |items, item, _| {
            context_def(items, item).map(drop)
        })?;
    }
    Ok(Cp {
        protocol_version: protocol_version.map(bit_string).transpose()?,
        calling_psel: calling_psel.map(|field| field.content),
        called_psel: called_psel.map(|field| field.content),
        default_context: default_context
            .map(|group| default_names(&fields, &group, ctx))
            .transpose()?,
        requirements: requirements.map(bit_string).transpose()?,
        user_data: user_data.map(|field| whole_element(input, &field)),
        context_list: contexts.map(|list| list.content),
    })
}

/// Decodes a CPA, which is the user data of a session ACCEPT.
///
/// The decoder skips these fields, which X.226 and its first amendment define: the user session
/// requirements (tag number 9), the protocol options (11), and the nominated context (13).
///
/// # Errors
///
/// See the [module documentation](self#errors-of-the-decoders). In addition:
///
/// - [`DecodeErrorKind::InvalidValue`] if the mode is not the normal mode.
/// - [`DecodeErrorKind::SizeLimit`] if the CPA has more results than
///   [`Limits::max_presentation_contexts`].
pub fn decode_cpa<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Cpa<'a>, DecodeError> {
    let budget = Budget::new(ctx.limits);
    let mut pdu = Reader::new(input, &budget);
    let cpa = read_outer(&mut pdu, &[SET])?;
    check_end(&pdu)?;

    let Some(mut fields) = enter_normal_mode(&pdu, &cpa, Unknown::Tolerate, ctx)? else {
        return Ok(Cpa::default());
    };
    let [
        protocol_version,
        responding_psel,
        results,
        requirements,
        user_data,
    ] = read_fields(&mut fields, &CPA_PARAMETERS, Unknown::Tolerate, ctx)?;
    if let Some(list) = &results {
        check_items(&fields, list, ctx, |items, item, ctx| {
            context_result(items, item, ctx).map(drop)
        })?;
    }
    Ok(Cpa {
        protocol_version: protocol_version.map(bit_string).transpose()?,
        responding_psel: responding_psel.map(|field| field.content),
        requirements: requirements.map(bit_string).transpose()?,
        user_data: user_data.map(|field| whole_element(input, &field)),
        result_list: results.map(|list| list.content),
    })
}

/// Decodes a CPR, which is the user data of a session REFUSE.
///
/// The decoder skips these fields, which X.226 defines: the protocol version (tag number 0), the
/// context result list (5), and the default context result (7). A [`Cpr`] therefore does not show
/// which contexts the peer rejects.
///
/// # Errors
///
/// See the [module documentation](self#errors-of-the-decoders).
pub fn decode_cpr<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Cpr<'a>, DecodeError> {
    let budget = Budget::new(ctx.limits);
    let mut pdu = Reader::new(input, &budget);
    let cpr = read_outer(&mut pdu, &[SEQUENCE])?;
    check_end(&pdu)?;

    let mut fields = pdu.enter(&cpr)?;
    let [responding_psel, provider_reason, user_data] =
        read_fields(&mut fields, &CPR_FIELDS, Unknown::Tolerate, ctx)?;
    Ok(Cpr {
        responding_psel: responding_psel.map(|field| field.content),
        provider_reason: provider_reason.map(integer).transpose()?,
        user_data: user_data.map(|field| whole_element(input, &field)),
    })
}

/// Decodes a user abort or a provider abort, which is the user data of a session ABORT.
///
/// In a user abort, the decoder skips the context identifier list (tag number 0), which X.226
/// defines. It reads each defined field of a provider abort.
///
/// # Errors
///
/// See the [module documentation](self#errors-of-the-decoders).
pub fn decode_abort<'a>(
    input: &'a [u8],
    ctx: &mut DecodeCtx<'_>,
) -> Result<Abort<'a>, DecodeError> {
    let budget = Budget::new(ctx.limits);
    let mut pdu = Reader::new(input, &budget);
    let abort = read_outer(&mut pdu, &[USER_ABORT, SEQUENCE])?;
    check_end(&pdu)?;

    let mut fields = pdu.enter(&abort)?;
    if abort.tag == USER_ABORT {
        let [user_data] = read_fields(&mut fields, &USER_ABORT_FIELDS, Unknown::Tolerate, ctx)?;
        return Ok(Abort::User {
            user_data: user_data.map(|field| whole_element(input, &field)),
        });
    }
    let [reason, event] = read_fields(&mut fields, &PROVIDER_ABORT_FIELDS, Unknown::Tolerate, ctx)?;
    Ok(Abort::Provider {
        reason: reason.map(integer).transpose()?,
        event: event.map(integer).transpose()?,
    })
}

/// Decodes user data with the full encoding, and calls `each` for each PDV in it, in order.
///
/// `user_data` is a whole element with the tag `61`. It is the user information of a session data
/// TSDU, or the `user_data` field of a decoded PPDU.
///
/// The function examines all of the input before it calls `each` for the first time, so an error
/// means that it gave no PDV. It reports no deviations.
///
/// X.226 8.4.1 also permits a data TSDU with only the value, with no element around it, if the
/// connection has one presentation context. This function does not support that form.
///
/// # Errors
///
/// See the [module documentation](self#errors-of-the-decoders). In addition,
/// [`DecodeErrorKind::InvalidValue`] if there is no PDV, or if a single ASN.1 value is not exactly
/// one element.
pub fn decode_user_data<'a>(
    user_data: &'a [u8],
    ctx: &mut DecodeCtx<'_>,
    each: &mut dyn FnMut(Pdv<'a>),
) -> Result<(), DecodeError> {
    let budget = Budget::new(ctx.limits);
    let mut pdu = Reader::new(user_data, &budget);
    let list = read_outer(&mut pdu, &[USER_DATA])?;
    check_end(&pdu)?;

    let mut pdvs = pdu.enter(&list)?;
    if pdvs.is_empty() {
        return Err(error(DecodeErrorKind::InvalidValue, list.offset));
    }
    while !pdvs.is_empty() {
        let item = pdvs.read()?;
        pdv(&pdvs, &item)?;
    }
    decoded_items(Some(list.content), |items, item, _| pdv(items, item)).for_each(each);
    Ok(())
}

const fn error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Presentation,
        offset,
    }
}

/// Reads the outer element of a PPDU, which must have one of these tags.
fn read_outer<'a>(pdu: &mut Reader<'a, '_>, tags: &[Tag]) -> Result<Tlv<'a>, DecodeError> {
    let outer = pdu.read()?;
    if !tags.contains(&outer.tag) {
        return Err(error(DecodeErrorKind::InvalidTag, outer.offset));
    }
    Ok(outer)
}

fn check_end(pdu: &Reader<'_, '_>) -> Result<(), DecodeError> {
    if !pdu.is_empty() {
        return Err(error(DecodeErrorKind::InvalidLength, pdu.offset()));
    }
    Ok(())
}

/// Reads the members of a CP or a CPA, and checks the mode. Returns a reader for the normal-mode
/// parameters, or `None` if the PPDU has none.
fn enter_normal_mode<'a, 'b>(
    pdu: &Reader<'a, 'b>,
    outer: &Tlv<'a>,
    unknown: Unknown,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Option<Reader<'a, 'b>>, DecodeError> {
    let mut members = pdu.enter(outer)?;
    let [selector, parameters] = read_fields(&mut members, &MEMBERS, unknown, ctx)?;
    let selector = selector.ok_or(error(DecodeErrorKind::InvalidValue, outer.offset))?;
    let mut selector_members = members.enter(&selector)?;
    let [mode] = read_fields(&mut selector_members, &MODE_SELECTOR_MEMBERS, unknown, ctx)?;
    let mode = mode.ok_or(error(DecodeErrorKind::InvalidValue, selector.offset))?;
    if integer(mode)? != NORMAL_MODE {
        return Err(error(DecodeErrorKind::InvalidValue, mode.offset));
    }
    parameters.map(|group| members.enter(&group)).transpose()
}

/// Reads all fields of a group. Returns the ones of `layout.read`, in the same order.
fn read_fields<'a, const N: usize>(
    fields: &mut Reader<'a, '_>,
    layout: &Layout<N>,
    unknown: Unknown,
    ctx: &mut DecodeCtx<'_>,
) -> Result<[Option<Tlv<'a>>; N], DecodeError> {
    let mut values = [None; N];
    let mut latest = None;
    while !fields.is_empty() {
        let field = fields.read()?;
        let (tag, offset) = (field.tag, field.offset);
        if SIMPLE_USER_DATA.contains(&tag) && layout.read.contains(&USER_DATA) {
            return Err(error(DecodeErrorKind::InvalidValue, offset));
        }
        let mut slots = layout.read.iter().zip(&mut values);
        let slot = slots.find(|(read, _)| (read.class, read.number) == (tag.class, tag.number));
        if slot.as_ref().is_some_and(|(read, _)| **read != tag) {
            return Err(error(DecodeErrorKind::InvalidTag, offset));
        }
        let is_skipped = tag.class == Class::Context && layout.skip.contains(&tag.number);
        if slot.is_none() && !is_skipped {
            if matches!(unknown, Unknown::Tolerate) {
                let deviation = Deviation::UnknownField {
                    layer: Layer::Presentation,
                    tag: tag.number,
                };
                ctx.tolerate(deviation, Layer::Presentation, offset)?;
            }
            continue;
        }
        let position = Some(position(tag));
        if layout.is_sequence && position <= latest {
            let deviation = Deviation::FieldOrder {
                layer: Layer::Presentation,
            };
            ctx.tolerate(deviation, Layer::Presentation, offset)?;
        }
        latest = latest.max(position);
        if let Some((_, value)) = slot
            && value.replace(field).is_some()
        {
            return Err(error(DecodeErrorKind::InvalidValue, offset));
        }
    }
    Ok(values)
}

/// Returns the position of a field in the definition of a sequence. A larger value is a later
/// position. The user data has the only application tag, and it is last.
const fn position(tag: Tag) -> (bool, u32) {
    (matches!(tag.class, Class::Application), tag.number)
}

/// Examines each item of a list of contexts or results.
fn check_items<'a>(
    fields: &Reader<'a, '_>,
    list: &Tlv<'a>,
    ctx: &mut DecodeCtx<'_>,
    check: fn(&Reader<'a, '_>, &Tlv<'a>, &mut DecodeCtx<'_>) -> Result<(), DecodeError>,
) -> Result<(), DecodeError> {
    let mut items = fields.enter(list)?;
    let mut items_left = ctx.limits.max_presentation_contexts;
    while !items.is_empty() {
        items_left = items_left
            .checked_sub(1)
            .ok_or(error(DecodeErrorKind::SizeLimit, list.offset))?;
        let item = items.read()?;
        check(&items, &item, ctx)?;
    }
    Ok(())
}

/// Decodes the items of a list that a decoder already examined.
///
/// Each item has its own budget, with the largest limits. An item that passed the limits of the
/// first decoder therefore passes again.
fn decoded_items<'a, T>(
    list: Option<&'a [u8]>,
    decode: fn(&Reader<'a, '_>, &Tlv<'a>, &mut DecodeCtx<'_>) -> Result<T, DecodeError>,
) -> impl Iterator<Item = T> + use<'a, T> {
    let mut rest = list.unwrap_or_default();
    iter::from_fn(move || {
        let limits = Limits::default()
            .with_max_ber_depth(u8::MAX)
            .with_max_ber_elements(u32::MAX);
        let budget = Budget::new(&limits);
        let mut items = Reader::new(rest, &budget);
        let item = items.read().ok()?;
        rest = rest.get(items.offset()..)?;
        let mut sink = Discard;
        let mut ctx = DecodeCtx::new(Mode::Tolerant, &limits, &mut sink);
        decode(&items, &item, &mut ctx).ok()
    })
}

/// Decodes an item of the context definition list (X.226 8.2).
fn context_def<'a>(items: &Reader<'a, '_>, item: &Tlv<'a>) -> Result<ContextDef<'a>, DecodeError> {
    let mut fields = enter_sequence(items, item)?;
    let id = integer(read_required(&mut fields, item, INTEGER)?)?;
    let abstract_syntax = oid(read_required(&mut fields, item, OBJECT_IDENTIFIER)?)?;
    let list = read_required(&mut fields, item, SEQUENCE)?;
    check_no_field(&fields)?;

    let mut names = fields.enter(&list)?;
    loop {
        oid(read_required(&mut names, &list, OBJECT_IDENTIFIER)?)?;
        if names.is_empty() {
            return Ok(ContextDef {
                id,
                abstract_syntax,
                transfer_syntaxes: list.content,
            });
        }
    }
}

/// Decodes the default context of a CP (X.226 8.2).
fn default_names<'a>(
    fields: &Reader<'a, '_>,
    group: &Tlv<'a>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<DefaultContext<'a>, DecodeError> {
    let mut names = fields.enter(group)?;
    let [abstract_syntax, transfer_syntax] =
        read_fields(&mut names, &DEFAULT_CONTEXT_FIELDS, Unknown::Ignore, ctx)?;
    let missing = error(DecodeErrorKind::InvalidValue, group.offset);
    Ok(DefaultContext {
        abstract_syntax: oid(abstract_syntax.ok_or(missing)?)?,
        transfer_syntax: oid(transfer_syntax.ok_or(missing)?)?,
    })
}

/// Decodes an item of the context result list (X.226 8.2).
fn context_result<'a>(
    items: &Reader<'a, '_>,
    item: &Tlv<'a>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ContextResult<'a>, DecodeError> {
    let mut fields = enter_sequence(items, item)?;
    let [result, transfer_syntax, provider_reason] =
        read_fields(&mut fields, &CONTEXT_RESULT_FIELDS, Unknown::Tolerate, ctx)?;
    let result = result.ok_or(error(DecodeErrorKind::InvalidValue, item.offset))?;
    Ok(ContextResult {
        result: integer(result)?,
        transfer_syntax: transfer_syntax.map(oid).transpose()?,
        provider_reason: provider_reason.map(integer).transpose()?,
    })
}

/// Decodes an item of user data with the full encoding (X.226 8.4.2).
fn pdv<'a>(items: &Reader<'a, '_>, item: &Tlv<'a>) -> Result<Pdv<'a>, DecodeError> {
    let mut fields = enter_sequence(items, item)?;
    let has_transfer_syntax = fields.peek_tag()? == Some(OBJECT_IDENTIFIER);
    let transfer_syntax = has_transfer_syntax
        .then(|| oid(fields.read()?))
        .transpose()?;
    let context_id = integer(read_required(&mut fields, item, INTEGER)?)?;
    if fields.is_empty() {
        return Err(error(DecodeErrorKind::InvalidValue, item.offset));
    }
    let value = fields.read()?;
    let value = match value.tag {
        SINGLE_ASN1 => PdvValue::SingleAsn1(single_element(&fields, &value)?),
        OCTET_ALIGNED => PdvValue::OctetAligned(value.content),
        ARBITRARY => PdvValue::Arbitrary(bit_string(value)?),
        _ => return Err(error(DecodeErrorKind::InvalidTag, value.offset)),
    };
    check_no_field(&fields)?;
    Ok(Pdv {
        transfer_syntax,
        context_id,
        value,
    })
}

/// Returns the content of `parent`, which must be exactly one element.
fn single_element<'a>(fields: &Reader<'a, '_>, parent: &Tlv<'a>) -> Result<&'a [u8], DecodeError> {
    let mut content = fields.enter(parent)?;
    if !content.is_empty() {
        content.read()?;
        if content.is_empty() {
            return Ok(parent.content);
        }
    }
    Err(error(DecodeErrorKind::InvalidValue, parent.offset))
}

/// Makes a reader for the fields of an item, which must have the tag `SEQUENCE`.
fn enter_sequence<'a, 'b>(
    items: &Reader<'a, 'b>,
    item: &Tlv<'a>,
) -> Result<Reader<'a, 'b>, DecodeError> {
    if item.tag != SEQUENCE {
        return Err(error(DecodeErrorKind::InvalidTag, item.offset));
    }
    items.enter(item)
}

/// Reads the next field of `parent`. The field must exist and have this tag.
fn read_required<'a>(
    fields: &mut Reader<'a, '_>,
    parent: &Tlv<'a>,
    tag: Tag,
) -> Result<Tlv<'a>, DecodeError> {
    if fields.is_empty() {
        return Err(error(DecodeErrorKind::InvalidValue, parent.offset));
    }
    let field = fields.read()?;
    if field.tag != tag {
        return Err(error(DecodeErrorKind::InvalidTag, field.offset));
    }
    Ok(field)
}

/// Returns an error if the reader has one more field.
fn check_no_field(fields: &Reader<'_, '_>) -> Result<(), DecodeError> {
    if !fields.is_empty() {
        return Err(error(DecodeErrorKind::InvalidTag, fields.offset()));
    }
    Ok(())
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

/// Returns the octets of an element of the input, from its tag to its end.
fn whole_element<'a>(input: &'a [u8], element: &Tlv<'a>) -> &'a [u8] {
    let end_of_contents_len = if element.indefinite { 2 } else { 0 };
    let end = element
        .content_offset
        .saturating_add(element.content.len())
        .saturating_add(end_of_contents_len);
    input.get(element.offset..end).unwrap_or_default()
}

/// The parameters of [`wrap_cp`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CpParams<'p> {
    /// Is `true` if the CP has the protocol version field, with version 1.
    pub protocol_version: bool,
    /// The presentation selector of the caller. If it is empty, the CP does not have the field.
    pub calling_psel: &'p [u8],
    /// The presentation selector of the called side. If it is empty, the CP does not have the
    /// field.
    pub called_psel: &'p [u8],
    /// The identifier and the abstract syntax of each context. The transfer syntax is always BER
    /// (2.1.1). If the list is empty, the CP does not have the field.
    pub contexts: &'p [(i64, &'p [u64])],
    /// The content of the bit string with the functional units. The first octet is the count of
    /// unused bits.
    pub requirements: Option<&'p [u8]>,
}

/// The parameters of [`wrap_cpa`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CpaParams<'p> {
    /// Is `true` if the CPA has the protocol version field, with version 1.
    pub protocol_version: bool,
    /// The presentation selector of the side that responds. If it is empty, the CPA does not have
    /// the field.
    pub responding_psel: &'p [u8],
    /// The result for each context, in the order of the contexts in the CP. If the list is empty,
    /// the CPA does not have the field.
    pub results: &'p [i64],
    /// The content of the bit string with the functional units. The first octet is the count of
    /// unused bits.
    pub requirements: Option<&'p [u8]>,
}

/// Wraps the octets that the writer holds in user data with one PDV.
///
/// All octets of the writer become the value of the PDV. They must be exactly one element. This
/// function does not check it, and [`decode_user_data`] rejects each other content.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
/// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
pub fn wrap_user_data(w: &mut Writer<'_>, context_id: i64) -> Result<(), EncodeError> {
    w.all_or_none(|w| {
        w.wrap(SINGLE_ASN1, Mark::START)?;
        w.integer(INTEGER, context_id)?;
        w.wrap(SEQUENCE, Mark::START)?;
        w.wrap(USER_DATA, Mark::START)
    })
}

/// Wraps the octets that the writer holds in a CP.
///
/// The octets are the user data: a whole element with the tag `61`, for example the result of
/// [`wrap_user_data`]. If the writer is empty, the CP has no user data.
///
/// The function does not examine the values, the user data, or the number of contexts.
/// [`decode_cp`] can reject the result, for example if there are too many contexts.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
/// - [`EncodeError::InvalidValue`] or [`EncodeError::ValueTooLarge`] if an abstract syntax is not a
///   valid object identifier. See [`Writer::oid`].
/// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
pub fn wrap_cp(w: &mut Writer<'_>, params: &CpParams<'_>) -> Result<(), EncodeError> {
    w.all_or_none(|w| {
        encode_octets(w, REQUIREMENTS, params.requirements)?;
        if !params.contexts.is_empty() {
            let list = w.mark();
            for &(id, abstract_syntax) in params.contexts.iter().rev() {
                let item = w.mark();
                w.oid(OBJECT_IDENTIFIER, &BER)?;
                w.wrap(SEQUENCE, item)?;
                w.oid(OBJECT_IDENTIFIER, abstract_syntax)?;
                w.integer(INTEGER, id)?;
                w.wrap(SEQUENCE, item)?;
            }
            w.wrap(CONTEXT_DEFINITIONS, list)?;
        }
        encode_selector(w, CALLED_SELECTOR, params.called_psel)?;
        encode_selector(w, CALLING_SELECTOR, params.calling_psel)?;
        encode_version(w, params.protocol_version)?;
        wrap_normal_mode(w, Mark::START)
    })
}

/// Wraps the octets that the writer holds in a CPA.
///
/// The octets are the user data: a whole element with the tag `61`, for example the result of
/// [`wrap_user_data`]. If the writer is empty, the CPA has no user data.
///
/// Each result of 0 (acceptance) gets the BER transfer syntax (2.1.1). Each result of 2 (rejection
/// by the provider) gets the provider reason 0 (not specified), because X.226 requires a reason.
/// Each other result has no second field.
///
/// The function does not examine the values, the user data, or the number of results.
/// [`decode_cpa`] can reject the result, for example if there are too many results.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
/// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
pub fn wrap_cpa(w: &mut Writer<'_>, params: &CpaParams<'_>) -> Result<(), EncodeError> {
    w.all_or_none(|w| {
        encode_octets(w, REQUIREMENTS, params.requirements)?;
        if !params.results.is_empty() {
            let list = w.mark();
            for &result in params.results.iter().rev() {
                let item = w.mark();
                match result {
                    ACCEPTANCE => w.oid(RESULT_TRANSFER_SYNTAX, &BER)?,
                    PROVIDER_REJECTION => w.integer(RESULT_REASON, REASON_NOT_SPECIFIED)?,
                    _ => {}
                }
                w.integer(RESULT, result)?;
                w.wrap(SEQUENCE, item)?;
            }
            w.wrap(CONTEXT_RESULTS, list)?;
        }
        encode_selector(w, RESPONDING_SELECTOR, params.responding_psel)?;
        encode_version(w, params.protocol_version)?;
        wrap_normal_mode(w, Mark::START)
    })
}

impl Cp<'_> {
    /// Writes the CP in front of the octets that the writer holds.
    ///
    /// Use an empty writer. The function writes the fields of this struct in the order of the
    /// definition, with definite lengths. It omits a field that is `None`. It writes the context
    /// list and the user data with the octets that the decoder read.
    ///
    /// The function does not examine the values or the user data.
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
            w.prepend(self.user_data.unwrap_or_default())?;
            encode_bit_string(w, REQUIREMENTS, self.requirements)?;
            if let Some(names) = self.default_context {
                let group = w.mark();
                w.octets(DEFAULT_TRANSFER_SYNTAX, names.transfer_syntax.as_bytes())?;
                w.octets(DEFAULT_ABSTRACT_SYNTAX, names.abstract_syntax.as_bytes())?;
                w.wrap(DEFAULT_CONTEXT, group)?;
            }
            encode_octets(w, CONTEXT_DEFINITIONS, self.context_list)?;
            encode_octets(w, CALLED_SELECTOR, self.called_psel)?;
            encode_octets(w, CALLING_SELECTOR, self.calling_psel)?;
            encode_bit_string(w, PROTOCOL_VERSION, self.protocol_version)?;
            wrap_normal_mode(w, start)
        })
    }
}

impl Cpa<'_> {
    /// Writes the CPA in front of the octets that the writer holds.
    ///
    /// Use an empty writer. The function writes the fields of this struct in the order of the
    /// definition, with definite lengths. It omits a field that is `None`. It writes the result
    /// list and the user data with the octets that the decoder read.
    ///
    /// The function does not examine the values or the user data.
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
            w.prepend(self.user_data.unwrap_or_default())?;
            encode_bit_string(w, REQUIREMENTS, self.requirements)?;
            encode_octets(w, CONTEXT_RESULTS, self.result_list)?;
            encode_octets(w, RESPONDING_SELECTOR, self.responding_psel)?;
            encode_bit_string(w, PROTOCOL_VERSION, self.protocol_version)?;
            wrap_normal_mode(w, start)
        })
    }
}

impl Cpr<'_> {
    /// Writes the CPR in front of the octets that the writer holds.
    ///
    /// Use an empty writer. The function omits a field that is `None`, and it does not examine the
    /// values or the user data.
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
            w.prepend(self.user_data.unwrap_or_default())?;
            encode_integer(w, REJECT_REASON, self.provider_reason)?;
            encode_octets(w, RESPONDING_SELECTOR, self.responding_psel)?;
            w.wrap(SEQUENCE, start)
        })
    }
}

impl Abort<'_> {
    /// Writes the abort in front of the octets that the writer holds.
    ///
    /// Use an empty writer. The function omits a field that is `None`, and it does not examine the
    /// values or the user data.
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
            match *self {
                Self::User { user_data } => {
                    w.prepend(user_data.unwrap_or_default())?;
                    w.wrap(USER_ABORT, start)
                }
                Self::Provider { reason, event } => {
                    encode_integer(w, ABORT_EVENT, event)?;
                    encode_integer(w, ABORT_REASON, reason)?;
                    w.wrap(SEQUENCE, start)
                }
            }
        })
    }
}

// After an error, the functions below can leave a part of their octets in the writer.

/// Wraps the octets after `start`, which are the normal-mode parameters, in a CP or a CPA.
fn wrap_normal_mode(w: &mut Writer<'_>, start: Mark) -> Result<(), EncodeError> {
    w.wrap(PARAMETERS, start)?;
    let selector = w.mark();
    w.integer(MODE, NORMAL_MODE)?;
    w.wrap(MODE_SELECTOR, selector)?;
    w.wrap(SET, start)
}

fn encode_version(w: &mut Writer<'_>, is_present: bool) -> Result<(), EncodeError> {
    encode_octets(w, PROTOCOL_VERSION, is_present.then_some(&VERSION_1))
}

fn encode_selector(w: &mut Writer<'_>, tag: Tag, selector: &[u8]) -> Result<(), EncodeError> {
    encode_octets(w, tag, (!selector.is_empty()).then_some(selector))
}

pub(crate) fn encode_octets(
    w: &mut Writer<'_>,
    tag: Tag,
    value: Option<&[u8]>,
) -> Result<(), EncodeError> {
    value.map_or(Ok(()), |octets| w.octets(tag, octets))
}

pub(crate) fn encode_integer(
    w: &mut Writer<'_>,
    tag: Tag,
    value: Option<i64>,
) -> Result<(), EncodeError> {
    value.map_or(Ok(()), |integer| w.integer(tag, integer))
}

pub(crate) fn encode_bit_string(
    w: &mut Writer<'_>,
    tag: Tag,
    value: Option<BitString<'_>>,
) -> Result<(), EncodeError> {
    let Some(bits) = value else {
        return Ok(());
    };
    let start = w.mark();
    w.prepend(bits.bytes)?;
    w.prepend(&[bits.unused_bits])?;
    w.wrap(tag, start)
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::dialect::DeviationSink;
    use crate::testdata::{ACCEPT, CONNECT, DATA, DATA_MMS};

    static LIMITS: LazyLock<Limits> = LazyLock::new(Limits::default);

    /// The mode selector for the normal mode.
    const SELECTOR: &[u8] = &[0xA0, 0x03, 0x80, 0x01, 0x01];

    /// A context definition with the identifier 1, the abstract syntax 1.0, and the transfer syntax
    /// 2.1.
    const DEFINITION: &[u8] = &[
        0x30, 0x0B, 0x02, 0x01, 0x01, 0x06, 0x01, 0x28, 0x30, 0x03, 0x06, 0x01, 0x51,
    ];

    /// A default context with the abstract syntax 1.0 and the transfer syntax 2.1.1.
    const NAMED_CONTEXT: &[u8] = &[0xA6, 0x07, 0x80, 0x01, 0x28, 0x81, 0x02, 0x51, 0x01];

    /// A context result: the result 0 with no other field.
    const ACCEPTED: &[u8] = &[0x30, 0x03, 0x80, 0x01, 0x00];

    fn strict_ctx() -> DecodeCtx<'static> {
        DecodeCtx::new(Mode::Strict, &LIMITS, Box::leak(Box::new(Discard)))
    }

    /// The result of one of the five decoders, or the items of one list.
    #[derive(Debug, Clone, PartialEq)]
    enum Ppdu<'a> {
        Cp(Cp<'a>),
        Cpa(Cpa<'a>),
        Cpr(Cpr<'a>),
        Abort(Abort<'a>),
        UserData(Vec<Pdv<'a>>),
        Contexts(Vec<ContextDef<'a>>),
        Results(Vec<ContextResult<'a>>),
    }

    type Outcome<'a> = Result<Ppdu<'a>, DecodeError>;
    type Decoder = for<'a> fn(&'a [u8], &mut DecodeCtx<'_>) -> Outcome<'a>;

    const CP: Decoder = |input, ctx| decode_cp(input, ctx).map(Ppdu::Cp);
    const CPA: Decoder = |input, ctx| decode_cpa(input, ctx).map(Ppdu::Cpa);
    const CPR: Decoder = |input, ctx| decode_cpr(input, ctx).map(Ppdu::Cpr);
    const ABORT: Decoder = |input, ctx| decode_abort(input, ctx).map(Ppdu::Abort);
    const USER_DATA_OF_DATA: Decoder = |input, ctx| {
        let mut pdvs = Vec::new();
        let result = decode_user_data(input, ctx, &mut |pdv| pdvs.push(pdv));
        assert!(result.is_ok() || pdvs.is_empty(), "{input:02X?}");
        result.map(|()| Ppdu::UserData(pdvs))
    };
    const CP_CONTEXTS: Decoder =
        |input, ctx| Ok(Ppdu::Contexts(decode_cp(input, ctx)?.contexts().collect()));
    const CPA_RESULTS: Decoder =
        |input, ctx| Ok(Ppdu::Results(decode_cpa(input, ctx)?.results().collect()));
    const DECODERS: [Decoder; 5] = [CP, CPA, CPR, ABORT, USER_DATA_OF_DATA];

    /// Keeps each deviation with its offset.
    #[derive(Default)]
    struct Seen(Vec<(Deviation, usize)>);

    impl DeviationSink for Seen {
        fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize) {
            assert_eq!(layer, Layer::Presentation);
            self.0.push((deviation, offset));
        }
    }

    fn decode_with<'a>(
        mode: Mode,
        limits: &Limits,
        decoder: Decoder,
        input: &'a [u8],
    ) -> (Outcome<'a>, Vec<(Deviation, usize)>) {
        let mut seen = Seen::default();
        let result = decoder(input, &mut DecodeCtx::new(mode, limits, &mut seen));
        (result, seen.0)
    }

    fn strict(decoder: Decoder, input: &[u8]) -> (Outcome<'_>, Vec<(Deviation, usize)>) {
        decode_with(Mode::Strict, &LIMITS, decoder, input)
    }

    fn tolerant(decoder: Decoder, input: &[u8]) -> (Outcome<'_>, Vec<(Deviation, usize)>) {
        decode_with(Mode::Tolerant, &LIMITS, decoder, input)
    }

    fn wrong(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(error(kind, offset))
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
    fn assert_both(decoder: Decoder, input: &[u8], expected: &Outcome<'_>) {
        for run in [strict, tolerant] {
            let (result, deviations) = run(decoder, input);
            assert_eq!(&result, expected, "{input:02X?}");
            assert_eq!(deviations, [], "{input:02X?}");
        }
    }

    /// Asserts that the strict mode rejects the first deviation, and that the tolerant mode reports
    /// all of them and gives this result.
    #[track_caller]
    fn assert_deviations(
        decoder: Decoder,
        input: &[u8],
        deviations: &[(Deviation, usize)],
        expected: &Outcome<'_>,
    ) {
        let (first, offset) = deviations[0];
        let rejected = wrong(DecodeErrorKind::Rejected(first), offset);
        assert_eq!(strict(decoder, input), (rejected, vec![]), "{input:02X?}");
        let (result, reported) = tolerant(decoder, input);
        assert_eq!(&result, expected, "{input:02X?}");
        assert_eq!(reported, deviations, "{input:02X?}");
    }

    const ORDER: Deviation = Deviation::FieldOrder {
        layer: Layer::Presentation,
    };

    const fn unknown(tag: u32) -> Deviation {
        Deviation::UnknownField {
            layer: Layer::Presentation,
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

    /// Returns a CP or a CPA with these normal-mode parameters. The first one is at offset 9 if all
    /// lengths are short.
    fn normal_mode(parameters: &[u8]) -> Vec<u8> {
        element(0x31, &[SELECTOR, &element(0xA2, parameters)].concat())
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

    /// Returns the value of `NAMED_CONTEXT`.
    fn default_context() -> DefaultContext<'static> {
        let abstract_syntax = Oid::from_content(&[0x28]).unwrap();
        let transfer_syntax = Oid::from_content(&[0x51, 0x01]).unwrap();
        DefaultContext::new(abstract_syntax, transfer_syntax)
    }

    fn many_contexts(count: usize) -> Vec<u8> {
        normal_mode(&element(0xA4, &DEFINITION.repeat(count)))
    }

    fn many_results(count: usize) -> Vec<u8> {
        normal_mode(&element(0xA5, &ACCEPTED.repeat(count)))
    }

    fn cp_of_the_capture() -> &'static [u8] {
        &CONNECT[24..]
    }

    fn cpa_of_the_capture() -> &'static [u8] {
        &ACCEPT[16..]
    }

    #[test]
    fn decodes_the_cp_of_the_capture() {
        let cp = decode_cp(cp_of_the_capture(), &mut strict_ctx()).unwrap();
        assert_eq!(cp.protocol_version.map(|v| v.bit(0)), Some(true));
        assert_eq!(
            (cp.calling_psel, cp.called_psel),
            (Some(&[0, 0, 0, 1][..]), Some(&[0, 0, 0, 2][..]))
        );
        let contexts: Vec<(i64, String)> = cp
            .contexts()
            .map(|c| (c.id, c.abstract_syntax.to_string()))
            .collect();
        assert_eq!(
            contexts,
            vec![
                (1, "2.2.1.0.1".to_string()),
                (3, "1.0.9506.2.1".to_string())
            ]
        );
        assert!(cp.requirements.is_some());
        assert_eq!(cp.user_data.map(|u| (u[0], u.len())), Some((0x61, 98)));
    }

    #[test]
    fn decodes_the_cpa_of_the_capture() {
        let cpa = decode_cpa(cpa_of_the_capture(), &mut strict_ctx()).unwrap();
        assert_eq!(cpa.responding_psel, Some(&[0, 0, 0, 2][..]));
        let results: Vec<(i64, Option<String>)> = cpa
            .results()
            .map(|r| (r.result, r.transfer_syntax.map(|o| o.to_string())))
            .collect();
        assert_eq!(
            results,
            vec![
                (0, Some("2.1.1".to_string())),
                (0, Some("2.1.1".to_string()))
            ]
        );
        assert!(cpa.requirements.is_none());
    }

    #[test]
    fn decodes_the_pdv_of_a_data_ppdu() {
        let mut seen = Vec::new();
        decode_user_data(&DATA[4..], &mut strict_ctx(), &mut |pdv| {
            seen.push((pdv.context_id, pdv.value));
        })
        .unwrap();
        assert_eq!(seen, vec![(3, PdvValue::SingleAsn1(DATA_MMS))]);
    }

    #[test]
    fn applies_limits_and_modes() {
        assert_eq!(
            decode_cp(&many_contexts(65), &mut strict_ctx())
                .unwrap_err()
                .kind,
            DecodeErrorKind::SizeLimit
        );
        assert!(decode_cp(&many_contexts(64), &mut strict_ctx()).is_ok());
        let not_normal = [0x31, 0x05, 0xA0, 0x03, 0x80, 0x01, 0x00];
        assert_eq!(
            decode_cp(&not_normal, &mut strict_ctx()).unwrap_err().kind,
            DecodeErrorKind::InvalidValue
        );
        // The parameters have the field [31].
        let unknown_field = [
            0x31, 0x0A, 0xA0, 0x03, 0x80, 0x01, 0x01, 0xA2, 0x03, 0x9F, 0x1F, 0x00,
        ];
        assert_both(CP, &unknown_field, &Ok(Ppdu::Cp(Cp::default())));
        assert_deviations(
            CPA,
            &unknown_field,
            &[(unknown(31), 9)],
            &Ok(Ppdu::Cpa(Cpa::default())),
        );
    }

    #[test]
    fn encoding_gives_the_bytes_of_the_capture() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        w.prepend(DATA_MMS).unwrap();
        wrap_user_data(&mut w, 3).unwrap();
        assert_eq!(w.as_bytes(), &DATA[4..]);

        let mut buf = [0u8; 256];
        let mut w = Writer::new(&mut buf);
        w.prepend(&cp_of_the_capture()[68..]).unwrap(); // the user data of the CP, 98 octets
        let params = CpParams {
            protocol_version: true,
            calling_psel: &[0, 0, 0, 1],
            called_psel: &[0, 0, 0, 2],
            contexts: &[(1, &[2, 2, 1, 0, 1]), (3, &[1, 0, 9506, 2, 1])],
            requirements: Some(&[0x06, 0x00]),
        };
        wrap_cp(&mut w, &params).unwrap();
        assert_eq!(w.as_bytes(), cp_of_the_capture());

        let mut w = Writer::new(&mut buf);
        w.prepend(&cpa_of_the_capture()[40..]).unwrap(); // the user data of the CPA, 95 octets
        let params = CpaParams {
            protocol_version: true,
            responding_psel: &[0, 0, 0, 2],
            results: &[0, 0],
            requirements: None,
        };
        wrap_cpa(&mut w, &params).unwrap();
        assert_eq!(w.as_bytes(), cpa_of_the_capture());
    }

    #[test]
    fn a_decoded_cp_and_cpa_encode_to_the_same_bytes() {
        let mut buf = [0u8; 256];
        let mut w = Writer::new(&mut buf);
        decode_cp(cp_of_the_capture(), &mut strict_ctx())
            .unwrap()
            .encode(&mut w)
            .unwrap();
        assert_eq!(w.as_bytes(), cp_of_the_capture());
        let mut w = Writer::new(&mut buf);
        decode_cpa(cpa_of_the_capture(), &mut strict_ctx())
            .unwrap()
            .encode(&mut w)
            .unwrap();
        assert_eq!(w.as_bytes(), cpa_of_the_capture());
    }

    #[test]
    fn reject_and_abort_decode_again() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        Cpr {
            responding_psel: None,
            provider_reason: Some(1),
            user_data: None,
        }
        .encode(&mut w)
        .unwrap();
        assert_eq!(
            decode_cpr(w.as_bytes(), &mut strict_ctx())
                .unwrap()
                .provider_reason,
            Some(1)
        );
        let mut w = Writer::new(&mut buf);
        Abort::Provider {
            reason: Some(2),
            event: None,
        }
        .encode(&mut w)
        .unwrap();
        assert_eq!(
            decode_abort(w.as_bytes(), &mut strict_ctx()).unwrap(),
            Abort::Provider {
                reason: Some(2),
                event: None
            }
        );
    }

    #[test]
    fn the_outer_element_has_the_tag_of_the_ppdu() {
        let tags: [&[u8]; 5] = [&[0x31], &[0x31], &[0x30], &[0xA0, 0x30], &[0x61]];
        for (decoder, tags) in DECODERS.into_iter().zip(tags) {
            for &tag in tags {
                let content = match tag {
                    0x31 => SELECTOR,
                    0x61 => &[0x30, 0x07, 0x02, 0x01, 0x01, 0xA0, 0x02, 0x05, 0x00],
                    _ => &[],
                };
                assert!(strict(decoder, &element(tag, content)).0.is_ok());
            }
            for tag in tags_of_one_octet() {
                if !tags.contains(&tag) {
                    let expected = wrong(DecodeErrorKind::InvalidTag, 0);
                    assert_both(decoder, &element(tag, &[]), &expected);
                    // The tag comes before the octets after the element.
                    assert_both(decoder, &[tag, 0x00, 0xFF], &expected);
                }
            }
            assert_both(decoder, &[], &ber_error(DecodeErrorKind::Truncated, 0));
        }
    }

    #[test]
    fn octets_after_the_ppdu_are_an_error() {
        let ppdus: [(Decoder, &[u8]); 5] = [
            (CPA, cpa_of_the_capture()),
            (CPR, &[0x30, 0x00]),
            (ABORT, &[0xA0, 0x00]),
            (ABORT, &[0x30, 0x00]),
            (USER_DATA_OF_DATA, &DATA[4..]),
        ];
        for (decoder, ppdu) in ppdus {
            assert!(strict(decoder, ppdu).0.is_ok());
            let expected = wrong(DecodeErrorKind::InvalidLength, ppdu.len());
            // The first octet of the last three rows is not a valid tag.
            for rest in [
                &[0x30, 0x00][..],
                ppdu,
                &DATA[4..],
                &[0x00],
                &[0x00, 0x00],
                &[0xFF],
            ] {
                assert_both(decoder, &[ppdu, rest].concat(), &expected);
            }
        }
    }

    #[test]
    fn more_user_data_can_follow_a_cp() {
        let cp = cp_of_the_capture();
        let expected = strict(CP, cp).0;
        assert!(expected.is_ok());
        for rest in [
            &DATA[4..],
            &[0x61, 0x00, 0x61, 0x01, 0xFF],
            &[0x60, 0x02, 0xAA, 0xBB, 0x61, 0x80, 0x00, 0x00],
            &[0x40, 0x02, 0xAA, 0xBB],
        ] {
            assert_both(CP, &[cp, rest].concat(), &expected);
        }

        let start = cp.len();
        let expected = wrong(DecodeErrorKind::InvalidLength, start);
        // 41 is the primitive form of the full encoding.
        for rest in [
            &[0x30, 0x00][..],
            cp,
            &[0x41, 0x00],
            &[0x00],
            &[0x00, 0x00],
            &[0xFF],
        ] {
            assert_both(CP, &[cp, rest].concat(), &expected);
        }
        let expected = wrong(DecodeErrorKind::InvalidLength, start + 2);
        assert_both(CP, &[cp, &[0x61, 0x00, 0x30, 0x00]].concat(), &expected);
        let expected = ber_error(DecodeErrorKind::Truncated, start);
        assert_both(CP, &[cp, &[0x61, 0x02, 0xAA]].concat(), &expected);
    }

    /// A group of fields with context tags in a PPDU.
    #[derive(Clone, Copy)]
    struct Group {
        decoder: Decoder,
        /// The elements around the group, from the outer one. Each one has a tag, and octets in
        /// front of the next element or in front of the fields.
        path: &'static [(u8, &'static [u8])],
        /// The fields that the decoder reads, in the order of the definition, with a content.
        read: &'static [(u8, &'static [u8])],
        /// The numbers of the tags that the decoder skips with no deviation.
        skip: &'static [u8],
        rules: &'static [GroupRule],
    }

    #[derive(Clone, Copy, PartialEq)]
    enum GroupRule {
        /// The decoder ignores each field that it does not read.
        IgnoresOthers,
        /// The order of the fields has no meaning.
        IsSet,
        HasUserData,
    }

    use GroupRule::{HasUserData, IgnoresOthers, IsSet};

    const GROUPS: [Group; 11] = [
        // The outer sets, after the mode selector.
        Group {
            decoder: CP,
            path: &[(0x31, SELECTOR)],
            read: &[(0xA2, &[0x81, 0x01, 0xAA])],
            skip: &[],
            rules: &[IgnoresOthers, IsSet],
        },
        Group {
            decoder: CPA,
            path: &[(0x31, SELECTOR)],
            read: &[(0xA2, &[0x83, 0x01, 0xAA])],
            skip: &[],
            rules: &[IsSet],
        },
        // The mode selectors, after the mode.
        Group {
            decoder: CP,
            path: &[(0x31, &[]), (0xA0, &[0x80, 0x01, 0x01])],
            read: &[],
            skip: &[],
            rules: &[IgnoresOthers, IsSet],
        },
        Group {
            decoder: CPA,
            path: &[(0x31, &[]), (0xA0, &[0x80, 0x01, 0x01])],
            read: &[],
            skip: &[],
            rules: &[IsSet],
        },
        // The normal-mode parameters.
        Group {
            decoder: CP,
            path: &[(0x31, SELECTOR), (0xA2, &[])],
            read: &[
                (0x80, &[0x07, 0x80]),
                (0x81, &[0xAA]),
                (0x82, &[0xBB, 0xCC]),
                (0xA4, DEFINITION),
                (0xA6, &[0x80, 0x01, 0x28, 0x81, 0x01, 0x51]),
                (0x88, &[0x06, 0x00]),
                (0x61, &[0xDD]),
            ],
            skip: &[],
            rules: &[IgnoresOthers, HasUserData],
        },
        Group {
            decoder: CPA,
            path: &[(0x31, SELECTOR), (0xA2, &[])],
            read: &[
                (0x80, &[0x07, 0x80]),
                (0x83, &[0xAA]),
                (0xA5, ACCEPTED),
                (0x88, &[0x06, 0x00]),
                (0x61, &[0xDD]),
            ],
            skip: &[9, 11, 13],
            rules: &[HasUserData],
        },
        // The default context of a CP, after both of its fields.
        Group {
            decoder: CP,
            path: &[
                (0x31, SELECTOR),
                (0xA2, &[]),
                (0xA6, &[0x80, 0x01, 0x28, 0x81, 0x01, 0x51]),
            ],
            read: &[],
            skip: &[],
            rules: &[IgnoresOthers],
        },
        // A context result, after the result.
        Group {
            decoder: CPA_RESULTS,
            path: &[
                (0x31, SELECTOR),
                (0xA2, &[]),
                (0xA5, &[]),
                (0x30, &[0x80, 0x01, 0x00]),
            ],
            read: &[(0x81, &[0x51, 0x01]), (0x82, &[0x02])],
            skip: &[],
            rules: &[],
        },
        // The fields of a CPR, a user abort, and a provider abort.
        Group {
            decoder: CPR,
            path: &[(0x30, &[])],
            read: &[(0x83, &[0xAA]), (0x8A, &[0x02]), (0x61, &[0xDD])],
            skip: &[0, 5, 7],
            rules: &[HasUserData],
        },
        Group {
            decoder: ABORT,
            path: &[(0xA0, &[])],
            read: &[(0x61, &[0xDD])],
            skip: &[0],
            rules: &[HasUserData],
        },
        Group {
            decoder: ABORT,
            path: &[(0x30, &[])],
            read: &[(0x80, &[0x02]), (0x81, &[0x05])],
            skip: &[],
            rules: &[],
        },
    ];

    impl Group {
        /// Returns a PPDU with these octets in the group, and the offset of the first one. Each
        /// length must fit in one octet.
        fn ppdu(&self, fields: &[u8]) -> (Vec<u8>, usize) {
            let ppdu = self
                .path
                .iter()
                .rev()
                .fold(fields.to_vec(), |content, (tag, before)| {
                    element(*tag, &[before, &content[..]].concat())
                });
            let headers = self
                .path
                .iter()
                .map(|(tag, before)| [&[*tag, 0x00], *before].concat());
            (ppdu, headers.flatten().count())
        }

        fn has(&self, rule: GroupRule) -> bool {
            self.rules.contains(&rule)
        }

        /// The fields that are already in the group.
        fn required(&self) -> Vec<Vec<u8>> {
            let octets = self.path.last().unwrap().1;
            let budget = Budget::new(&LIMITS);
            let mut reader = Reader::new(octets, &budget);
            let mut fields = Vec::new();
            while let Ok(field) = reader.read() {
                fields.push(octets[field.offset..reader.offset()].to_vec());
            }
            fields
        }
    }

    #[test]
    fn each_group_accepts_only_the_fields_of_its_list() {
        for group in GROUPS {
            let (empty, start) = group.ppdu(&[]);
            let empty = strict(group.decoder, &empty).0;
            assert!(empty.is_ok());
            let is_required = |tag| group.required().iter().any(|field| field[0] == tag);
            for tag in tags_of_one_octet().filter(|&tag| !is_required(tag)) {
                let read = group.read.iter().find(|(read, _)| *read == tag);
                // The decoder does not look into a field that it does not read.
                let content = read.map_or(&[0xFF][..], |(_, content)| content);
                let (input, _) = group.ppdu(&element(tag, content));
                let other_form = tag ^ 0x20;
                let is_context = tag & 0xC0 == 0x80;
                let number = tag & 0x1F;
                if read.is_some() {
                    let (result, _) = strict(group.decoder, &input);
                    assert!(result.is_ok() && result != empty, "{input:02X?}");
                    assert_both(group.decoder, &input, &result);
                } else if is_required(other_form)
                    || group.read.iter().any(|(read, _)| *read == other_form)
                {
                    let expected = wrong(DecodeErrorKind::InvalidTag, start);
                    assert_both(group.decoder, &input, &expected);
                } else if group.has(HasUserData) && [0x40, 0x60].contains(&tag) {
                    let expected = wrong(DecodeErrorKind::InvalidValue, start);
                    assert_both(group.decoder, &input, &expected);
                } else if group.has(IgnoresOthers) || (is_context && group.skip.contains(&number)) {
                    assert_both(group.decoder, &input, &empty);
                } else {
                    let deviation = (unknown(number.into()), start);
                    assert_deviations(group.decoder, &input, &[deviation], &empty);
                }
            }
        }
    }

    /// Returns the fields that have a position in the order of the definition of the group.
    fn ordered_fields(group: &Group) -> Vec<Vec<u8>> {
        let mut fields: Vec<_> = group
            .skip
            .iter()
            .map(|skip| (skip | 0x80, &[][..]))
            .collect();
        fields.extend(group.read);
        // The user data is last.
        fields.sort_by_key(|(tag, _)| (*tag == 0x61, tag & 0x1F));
        fields
            .iter()
            .map(|(tag, content)| element(*tag, content))
            .collect()
    }

    #[test]
    fn a_field_after_a_field_of_a_later_position_is_a_deviation() {
        for group in GROUPS.into_iter().filter(|group| !group.has(IsSet)) {
            let fields = ordered_fields(&group);
            for (index, second) in fields.iter().enumerate() {
                for first in &fields[..index] {
                    let (in_order, start) = group.ppdu(&[&first[..], second].concat());
                    let expected = strict(group.decoder, &in_order).0;
                    assert!(expected.is_ok());
                    assert_both(group.decoder, &in_order, &expected);
                    let (input, _) = group.ppdu(&[&second[..], first].concat());
                    let deviation = (ORDER, start + second.len());
                    assert_deviations(group.decoder, &input, &[deviation], &expected);
                }
            }
        }
    }

    #[test]
    fn the_order_rule_compares_with_the_latest_position() {
        // Each field that comes after 88 is a deviation, not only the first one.
        let version = [0x80, 0x02, 0x07, 0x80];
        let requirements = [0x88, 0x02, 0x06, 0x00];
        let selector = [0x83, 0x01, 0xAA];
        let in_order = normal_mode(&[&version[..], &selector, &requirements].concat());
        let expected = strict(CPA, &in_order).0;
        assert!(expected.is_ok());
        let input = normal_mode(&[&requirements[..], &version, &selector].concat());
        assert_deviations(CPA, &input, &[(ORDER, 13), (ORDER, 17)], &expected);
        // An unknown field has no position.
        let input = [&[0x8F, 0x00][..], &version, &selector, &requirements].concat();
        assert_deviations(CPA, &normal_mode(&input), &[(unknown(15), 9)], &expected);
        // A field can have two deviations before the decoder finds an error.
        let input = normal_mode(&[&requirements[..], &[0x8F, 0x00], &version, &version].concat());
        assert_deviations(
            CPA,
            &input,
            &[(unknown(15), 13), (ORDER, 15), (ORDER, 19)],
            &wrong(DecodeErrorKind::InvalidValue, 19),
        );
    }

    #[test]
    fn a_field_that_occurs_two_times_is_an_error() {
        for group in GROUPS {
            // Each row has the octets in the group, and the length of the first field.
            let mut rows: Vec<_> = group
                .read
                .iter()
                .map(|(tag, content)| element(*tag, content))
                .map(|field| (field.repeat(2), field.len()))
                .collect();
            // The group already has these fields.
            rows.extend(group.required().into_iter().map(|field| (field, 0)));
            for (fields, first_len) in rows {
                let (input, start) = group.ppdu(&fields);
                let offset = start + first_len;
                let expected = wrong(DecodeErrorKind::InvalidValue, offset);
                if group.has(IsSet) {
                    assert_both(group.decoder, &input, &expected);
                } else {
                    assert_deviations(group.decoder, &input, &[(ORDER, offset)], &expected);
                }
            }
        }
        // The decoder skips 89, so only the order is wrong.
        let input = normal_mode(&[0x89, 0x00, 0x89, 0x00]);
        assert_deviations(CPA, &input, &[(ORDER, 11)], &Ok(Ppdu::Cpa(Cpa::default())));
    }

    #[test]
    fn a_cpa_applies_the_rules_for_its_fields_in_both_modes() {
        // Two fields in the wrong order: 88, then 83.
        let wrong_order = normal_mode(&[0x88, 0x02, 0x06, 0x00, 0x83, 0x01, 0xAA]);
        let cpa = Cpa {
            responding_psel: Some(&[0xAA]),
            requirements: Some(BitString {
                unused_bits: 6,
                bytes: &[0x00],
            }),
            ..Cpa::default()
        };
        assert_deviations(CPA, &wrong_order, &[(ORDER, 13)], &Ok(Ppdu::Cpa(cpa)));
        // 83 two times.
        let repeated = normal_mode(&[0x83, 0x01, 0xAA, 0x83, 0x01, 0xAA]);
        let expected = wrong(DecodeErrorKind::InvalidValue, 12);
        assert_deviations(CPA, &repeated, &[(ORDER, 12)], &expected);
        // The unknown field 87, between two fields that the decoder reads.
        let unknown_field = [
            0x83, 0x01, 0xAA, 0x87, 0x03, 0x83, 0x01, 0xBB, 0x88, 0x02, 0x06, 0x00,
        ];
        let input = normal_mode(&unknown_field);
        assert_deviations(CPA, &input, &[(unknown(7), 12)], &Ok(Ppdu::Cpa(cpa)));
        // The first amendment and X.226 define 9, 11, and 13.
        let defined = [
            0x83, 0x01, 0xAA, 0x88, 0x02, 0x06, 0x00, 0x89, 0x02, 0x05, 0x40, 0xAB, 0x04, 0x03,
            0x02, 0x05, 0x00, 0xAD, 0x03, 0x02, 0x01, 0x03,
        ];
        assert_both(CPA, &normal_mode(&defined), &Ok(Ppdu::Cpa(cpa)));
    }

    #[test]
    fn a_cp_can_have_fields_that_the_decoder_does_not_read() {
        // Each unknown field holds octets that look like a field that the decoder reads.
        let unknown_field = [0x9F, 0x21, 0x03, 0x81, 0x01, 0xEE];
        let mode = element(
            0xA0,
            &[&unknown_field[..], &SELECTOR[2..], &unknown_field].concat(),
        );
        let parameters = [
            // X.226 and its first amendment define 9, 11, 12, and 14. These fields and the unknown
            // ones take no part in the order rule.
            &unknown_field[..],
            &[0xAE, 0x02, 0x30, 0x00],
            &[0x89, 0x02, 0x05, 0x40],
            &[0x81, 0x01, 0xAA],
            &[0xAC, 0x03, 0x02, 0x01, 0x03],
            &[0xAB, 0x04, 0x03, 0x02, 0x05, 0x00],
            &[0x82, 0x01, 0xBB],
            &unknown_field,
        ]
        .concat();
        let input = [
            &unknown_field[..],
            &mode,
            &unknown_field,
            &element(0xA2, &parameters),
            &unknown_field,
        ]
        .concat();
        let cp = Cp {
            calling_psel: Some(&[0xAA]),
            called_psel: Some(&[0xBB]),
            ..Cp::default()
        };
        assert_both(CP, &element(0x31, &input), &Ok(Ppdu::Cp(cp)));
    }

    #[test]
    fn a_cp_can_name_a_default_context() {
        let cp = Cp {
            default_context: Some(default_context()),
            ..Cp::default()
        };
        let expected = Ok(Ppdu::Cp(cp));
        let input = normal_mode(NAMED_CONTEXT);
        assert_both(CP, &input, &expected);
        assert_both(CP, &indefinite(&input), &expected);
        // The transfer syntax comes first.
        let wrong_order = [0xA6, 0x07, 0x81, 0x02, 0x51, 0x01, 0x80, 0x01, 0x28];
        assert_deviations(CP, &normal_mode(&wrong_order), &[(ORDER, 15)], &expected);
        // It is an unknown field in a CPA.
        let expected = Ok(Ppdu::Cpa(Cpa::default()));
        assert_deviations(CPA, &input, &[(unknown(6), 9)], &expected);
    }

    #[test]
    fn a_default_context_must_have_two_names() {
        let invalid_value = DecodeErrorKind::InvalidValue;
        // Each row has the parameters. The first octet is at offset 9.
        let cases: [(&[u8], DecodeErrorKind, usize); 7] = [
            // A name is missing.
            (&[0xA6, 0x00], invalid_value, 9),
            (&[0xA6, 0x03, 0x80, 0x01, 0x28], invalid_value, 9),
            (&[0xA6, 0x04, 0x81, 0x02, 0x51, 0x01], invalid_value, 9),
            // The primitive form.
            (&[0x86, 0x00], DecodeErrorKind::InvalidTag, 9),
            (
                &[0x86, 0x07, 0x80, 0x01, 0x28, 0x81, 0x02, 0x51, 0x01],
                DecodeErrorKind::InvalidTag,
                9,
            ),
            // A name that is not valid.
            (
                &[0xA6, 0x05, 0x80, 0x00, 0x81, 0x01, 0x51],
                invalid_value,
                11,
            ),
            (
                &[0xA6, 0x06, 0x80, 0x01, 0x28, 0x81, 0x01, 0x80],
                invalid_value,
                14,
            ),
        ];
        for (parameters, kind, offset) in cases {
            assert_both(CP, &normal_mode(parameters), &wrong(kind, offset));
        }
    }

    #[test]
    fn the_members_of_the_outer_set_can_have_each_order() {
        for (decoder, ppdu) in [(CP, cp_of_the_capture()), (CPA, cpa_of_the_capture())] {
            let expected = strict(decoder, ppdu).0;
            assert!(expected.is_ok());
            // The header has three octets.
            let (mode, parameters) = ppdu[3..].split_at_checked(SELECTOR.len()).unwrap();
            assert_eq!(mode, SELECTOR);
            let input = element(0x31, &[parameters, mode].concat());
            assert_both(decoder, &input, &expected);
        }
    }

    #[test]
    fn the_mode_selector_is_required_and_has_the_normal_mode() {
        let cases: [(&[u8], usize); 8] = [
            // No mode selector.
            (&[0x31, 0x00], 0),
            (&[0x31, 0x02, 0xA2, 0x00], 0),
            // A mode selector with no mode.
            (&[0x31, 0x02, 0xA0, 0x00], 2),
            (&[0x31, 0x04, 0xA2, 0x00, 0xA0, 0x00], 4),
            // Modes that are not the normal mode.
            (&[0x31, 0x05, 0xA0, 0x03, 0x80, 0x01, 0x00], 4),
            (&[0x31, 0x05, 0xA0, 0x03, 0x80, 0x01, 0x02], 4),
            (&[0x31, 0x05, 0xA0, 0x03, 0x80, 0x01, 0xFF], 4),
            // Not an integer.
            (&[0x31, 0x04, 0xA0, 0x02, 0x80, 0x00], 4),
        ];
        for (input, offset) in cases {
            for decoder in [CP, CPA] {
                let expected = wrong(DecodeErrorKind::InvalidValue, offset);
                assert_both(decoder, input, &expected);
            }
        }
        // The form of the mode is not minimal.
        let input = [0x31, 0x06, 0xA0, 0x04, 0x80, 0x02, 0x00, 0x01];
        assert_both(CP, &input, &Ok(Ppdu::Cp(Cp::default())));
    }

    #[test]
    fn a_ppdu_with_only_the_mode_selector_has_no_fields() {
        for input in [element(0x31, SELECTOR), normal_mode(&[])] {
            assert_both(CP, &input, &Ok(Ppdu::Cp(Cp::default())));
            assert_both(CP_CONTEXTS, &input, &Ok(Ppdu::Contexts(vec![])));
            assert_both(CPA, &input, &Ok(Ppdu::Cpa(Cpa::default())));
            assert_both(CPA_RESULTS, &input, &Ok(Ppdu::Results(vec![])));
        }
    }

    #[test]
    fn a_value_that_is_not_valid_is_an_error_at_its_element() {
        // Each row has the parameters. The wrong field is at offset 9.
        for parameters in [
            &[0x80, 0x00][..],
            &[0x80, 0x02, 0x08, 0x00],
            &[0x88, 0x01, 0x01],
        ] {
            for decoder in [CP, CPA] {
                let expected = wrong(DecodeErrorKind::InvalidValue, 9);
                assert_both(decoder, &normal_mode(parameters), &expected);
            }
        }
        let nine_octets = element(0x8A, &[0; 9]);
        for (decoder, input) in [
            (CPR, element(0x30, &[0x8A, 0x00])),
            (CPR, element(0x30, &nine_octets)),
            (ABORT, element(0x30, &[0x80, 0x00])),
            (ABORT, element(0x30, &[0x81, 0x00])),
        ] {
            let expected = wrong(DecodeErrorKind::InvalidValue, 2);
            assert_both(decoder, &input, &expected);
        }
    }

    #[test]
    fn a_context_definition_has_one_form() {
        let invalid_tag = DecodeErrorKind::InvalidTag;
        let invalid_value = DecodeErrorKind::InvalidValue;
        // Each row has the content of A4. Its first octet is at offset 11.
        let cases: [(&[u8], DecodeErrorKind, usize); 17] = [
            // Not a definition.
            (&[0x31, 0x00], invalid_tag, 11),
            (&[0x02, 0x01, 0x01], invalid_tag, 11),
            // A field is missing.
            (&[0x30, 0x00], invalid_value, 11),
            (&[0x30, 0x03, 2, 1, 1], invalid_value, 11),
            (&[0x30, 0x06, 2, 1, 1, 6, 1, 0x28], invalid_value, 11),
            (
                &[0x30, 0x08, 2, 1, 1, 6, 1, 0x28, 0x30, 0],
                invalid_value,
                19,
            ),
            // A field has a wrong tag, or is at a wrong position.
            (&[0x30, 0x03, 6, 1, 0x28], invalid_tag, 13),
            (&[0x30, 0x03, 0x80, 1, 1], invalid_tag, 13),
            (&[0x30, 0x05, 0x22, 3, 2, 1, 1], invalid_tag, 13),
            (&[0x30, 0x06, 2, 1, 1, 2, 1, 1], invalid_tag, 16),
            (
                &[0x30, 0x09, 2, 1, 1, 6, 1, 0x28, 6, 1, 0x51],
                invalid_tag,
                19,
            ),
            (
                &[0x30, 0x0B, 2, 1, 1, 6, 1, 0x28, 0x30, 3, 2, 1, 1],
                invalid_tag,
                21,
            ),
            // One more element.
            (
                &[0x30, 0x0D, 2, 1, 1, 6, 1, 0x28, 0x30, 3, 6, 1, 0x51, 5, 0],
                invalid_tag,
                24,
            ),
            (
                &[0x30, 0x0D, 2, 1, 1, 6, 1, 0x28, 0x30, 5, 6, 1, 0x51, 5, 0],
                invalid_tag,
                24,
            ),
            // A value that is not valid.
            (&[0x30, 0x02, 2, 0], invalid_value, 13),
            (&[0x30, 0x05, 2, 1, 1, 6, 0], invalid_value, 16),
            (
                &[
                    0x30, 0x0E, 2, 1, 1, 6, 1, 0x28, 0x30, 6, 6, 1, 0x51, 6, 1, 0x80,
                ],
                invalid_value,
                24,
            ),
        ];
        for (content, kind, offset) in cases {
            let expected = wrong(kind, offset);
            assert_both(CP, &normal_mode(&element(0xA4, content)), &expected);
            // The same definition after a valid one.
            let content = [DEFINITION, content].concat();
            let expected = wrong(kind, offset + DEFINITION.len());
            assert_both(CP, &normal_mode(&element(0xA4, &content)), &expected);
        }

        let names = [0x06, 0x01, 0x51, 0x06, 0x02, 0x51, 0x01];
        let input = [&[0x30, 0x0F, 2, 1, 1, 6, 1, 0x28, 0x30, 7], &names[..]].concat();
        let expected = ContextDef {
            id: 1,
            abstract_syntax: Oid::from_content(&[0x28]).unwrap(),
            transfer_syntaxes: &names,
        };
        let input = normal_mode(&element(0xA4, &input));
        assert_both(CP_CONTEXTS, &input, &Ok(Ppdu::Contexts(vec![expected])));
    }

    #[test]
    fn a_context_result_has_one_form() {
        // Each row has the content of A5. Its first octet is at offset 11.
        let invalid_value = DecodeErrorKind::InvalidValue;
        let cases: [(&[u8], DecodeErrorKind, usize); 8] = [
            (&[0x31, 0x00], DecodeErrorKind::InvalidTag, 11),
            (&[0x80, 0x01, 0x00], DecodeErrorKind::InvalidTag, 11),
            // No result.
            (&[0x30, 0x00], invalid_value, 11),
            (&[0x30, 0x04, 0x81, 0x02, 0x51, 0x01], invalid_value, 11),
            // A value that is not valid.
            (&[0x30, 0x02, 0x80, 0x00], invalid_value, 13),
            (&[0x30, 0x05, 0x80, 1, 0, 0x81, 0x00], invalid_value, 16),
            (&[0x30, 0x06, 0x80, 1, 0, 0x81, 1, 0x80], invalid_value, 16),
            (&[0x30, 0x05, 0x80, 1, 2, 0x82, 0x00], invalid_value, 16),
        ];
        for (content, kind, offset) in cases {
            let expected = wrong(kind, offset);
            assert_both(CPA, &normal_mode(&element(0xA5, content)), &expected);
            let content = [ACCEPTED, content].concat();
            let expected = wrong(kind, offset + ACCEPTED.len());
            assert_both(CPA, &normal_mode(&element(0xA5, &content)), &expected);
        }

        let transfer_syntax = Oid::from_content(&[0x51, 0x01]).ok();
        let result = |result, transfer_syntax, provider_reason| ContextResult {
            result,
            transfer_syntax,
            provider_reason,
        };
        let input = [
            &[0x30, 0x07, 0x80, 1, 0, 0x81, 2, 0x51, 0x01][..],
            &[0x30, 0x03, 0x80, 1, 1],
            &[0x30, 0x06, 0x80, 1, 2, 0x82, 1, 3],
        ]
        .concat();
        let expected = vec![
            result(0, transfer_syntax, None),
            result(1, None, None),
            result(2, None, Some(3)),
        ];
        let input = normal_mode(&element(0xA5, &input));
        assert_both(CPA_RESULTS, &input, &Ok(Ppdu::Results(expected)));

        // The tolerant mode gives the same result as for the fields in order. 84 is unknown.
        let input = [0x30, 0x0A, 0x82, 1, 3, 0x84, 0, 0x80, 1, 2, 0x84, 0];
        let input = normal_mode(&element(0xA5, &[ACCEPTED, &input].concat()));
        assert_deviations(
            CPA_RESULTS,
            &input,
            &[(unknown(4), 21), (ORDER, 23), (unknown(4), 26)],
            &Ok(Ppdu::Results(vec![
                result(0, None, None),
                result(2, None, Some(3)),
            ])),
        );
    }

    #[test]
    fn each_length_can_be_in_the_indefinite_form() {
        let capture = decode_cp(cp_of_the_capture(), &mut strict_ctx()).unwrap();
        let input = indefinite(cp_of_the_capture());
        assert_eq!(input[..2], [0x31, 0x80]);
        let user_data = indefinite(capture.user_data.unwrap());
        let cp = decode_cp(&input, &mut strict_ctx()).unwrap();
        // The octets of the list are different, but each other field is equal.
        let expected = Cp {
            user_data: Some(&user_data),
            context_list: cp.context_list,
            ..capture
        };
        assert_eq!(cp, expected);
        let lists = [cp, capture].map(|cp| {
            let ids_and_names = cp.contexts().map(|context| {
                let names = indefinite(context.transfer_syntaxes);
                (context.id, context.abstract_syntax, names)
            });
            ids_and_names.collect::<Vec<_>>()
        });
        assert_eq!(lists[0], lists[1]);
        assert_eq!(lists[0].len(), 2);

        let input = indefinite(cpa_of_the_capture());
        assert_both(
            CPA_RESULTS,
            &input,
            &strict(CPA_RESULTS, cpa_of_the_capture()).0,
        );
        // User data that is not last has its end-of-contents octets.
        let input = [0x30, 0x80, 0x61, 0x80, 0x00, 0x00, 0x8A, 1, 2, 0x00, 0x00];
        let cpr = Cpr {
            provider_reason: Some(2),
            user_data: Some(&[0x61, 0x80, 0x00, 0x00]),
            ..Cpr::default()
        };
        assert_deviations(CPR, &input, &[(ORDER, 6)], &Ok(Ppdu::Cpr(cpr)));
        let input = indefinite(&DATA[4..]);
        let pdv = Pdv::new(3, PdvValue::SingleAsn1(&input[9..19]));
        assert_eq!(input[9..11], [0xA0, 0x80]);
        assert_both(USER_DATA_OF_DATA, &input, &Ok(Ppdu::UserData(vec![pdv])));
    }

    #[test]
    fn a_list_has_a_limit_on_its_items() {
        for (decoder, items, many) in [
            (CP, CP_CONTEXTS, many_contexts as fn(usize) -> Vec<u8>),
            (CPA, CPA_RESULTS, many_results),
        ] {
            let ppdu = many(64);
            assert!(strict(decoder, &ppdu).0.is_ok());
            match strict(items, &ppdu).0.unwrap() {
                Ppdu::Contexts(contexts) => assert_eq!(contexts.len(), 64),
                Ppdu::Results(results) => assert_eq!(results.len(), 64),
                other => panic!("{other:?}"),
            }
            // The lengths of the outer elements have three octets.
            let expected = wrong(DecodeErrorKind::SizeLimit, 13);
            assert_both(decoder, &many(65), &expected);

            let limits = LIMITS.with_max_presentation_contexts(2);
            for mode in [Mode::Strict, Mode::Tolerant] {
                let ppdu = many(2);
                assert!(decode_with(mode, &limits, decoder, &ppdu).0.is_ok());
                let ppdu = many(3);
                let (result, _) = decode_with(mode, &limits, decoder, &ppdu);
                assert_eq!(result, wrong(DecodeErrorKind::SizeLimit, 9));
            }
        }
    }

    #[test]
    fn one_budget_applies_to_a_ppdu() {
        let default_context = normal_mode(NAMED_CONTEXT);
        // Each row has the depth and the number of the elements that the decoder reads.
        for (decoder, input, depth, elements) in [
            (CP_CONTEXTS, cp_of_the_capture(), 6, 20),
            (CP, &default_context[..], 4, 7),
            (CPA_RESULTS, cpa_of_the_capture(), 5, 14),
            (CPR, &[0x30, 0x03, 0x8A, 0x01, 0x02], 2, 2),
            (ABORT, &[0x30, 0x03, 0x80, 0x01, 0x02], 2, 2),
            (ABORT, &[0xA0, 0x02, 0x61, 0x00], 2, 2),
            (USER_DATA_OF_DATA, &DATA[4..], 4, 5),
        ] {
            let indefinite = indefinite(input);
            for input in [input, &indefinite] {
                let expected = strict(decoder, input).0;
                assert!(expected.is_ok());
                let decode_within = |max_depth, max_elements| {
                    let limits = LIMITS
                        .with_max_ber_depth(max_depth)
                        .with_max_ber_elements(max_elements);
                    decode_with(Mode::Strict, &limits, decoder, input).0
                };
                // The scan for the end of the outer element goes into the user data.
                if input[1] != 0x80 {
                    assert_eq!(decode_within(depth, elements), expected);
                    let error = decode_within(depth - 1, elements).unwrap_err();
                    assert_eq!(
                        (error.kind, error.layer),
                        (DecodeErrorKind::DepthExceeded, Layer::Ber)
                    );
                }
                assert_eq!(decode_within(32, elements), expected);
                let error = decode_within(32, elements - 1).unwrap_err();
                assert_eq!(
                    (error.kind, error.layer),
                    (DecodeErrorKind::ElementLimit, Layer::Ber)
                );
            }
        }
    }

    #[test]
    fn an_item_that_passes_a_limit_above_the_default_is_not_lost() {
        let limits = LIMITS
            .with_max_ber_elements(100_000)
            .with_max_ber_depth(100);
        // Each definition has 40,000 transfer syntaxes.
        let names = [0x06, 0x01, 0x51].repeat(40_000);
        let mut definition = vec![0x30, 0x80, 0x02, 0x01, 0x01, 0x06, 0x01, 0x28, 0x30, 0x80];
        definition.extend(&names);
        definition.extend([0x00; 4]);
        let mut input = vec![0x31, 0x80];
        input.extend(SELECTOR);
        input.extend([0xA2, 0x80, 0xA4, 0x80]);
        input.extend(definition.repeat(2));
        input.extend([0x00; 6]);
        let expected = ContextDef {
            id: 1,
            abstract_syntax: Oid::from_content(&[0x28]).unwrap(),
            transfer_syntaxes: &names,
        };
        let (result, _) = decode_with(Mode::Strict, &limits, CP_CONTEXTS, &input);
        assert_eq!(result, Ok(Ppdu::Contexts(vec![expected; 2])));

        // The value of the PDV has 50 levels.
        let mut value = [0x30, 0x80].repeat(50);
        value.extend([0x00; 100]);
        let item = [&[0x02, 0x01, 0x03][..], &element(0xA0, &value)].concat();
        let input = element(0x61, &element(0x30, &item));
        let expected = Pdv::new(3, PdvValue::SingleAsn1(&value));
        let (result, _) = decode_with(Mode::Strict, &limits, USER_DATA_OF_DATA, &input);
        assert_eq!(result, Ok(Ppdu::UserData(vec![expected])));
    }

    #[test]
    fn a_reject_and_an_abort_have_the_fields_of_x226() {
        // Each field that X.226 defines for a CPR, in order.
        let input = [
            0x30, 0x1B, 0x80, 0x02, 0x07, 0x80, 0x83, 0x02, 0xAA, 0xBB, 0xA5, 0x05, 0x30, 0x03,
            0x80, 0x01, 0x02, 0x87, 0x01, 0x01, 0x8A, 0x01, 0x03, 0x61, 0x04, 0x30, 0x02, 0x05,
            0x00,
        ];
        let cpr = Cpr {
            responding_psel: Some(&[0xAA, 0xBB]),
            provider_reason: Some(3),
            user_data: Some(&input[23..]),
        };
        assert_both(CPR, &input, &Ok(Ppdu::Cpr(cpr)));

        // A user abort with a context identifier list.
        let input = [
            0xA0, 0x0F, 0xA0, 0x09, 0x30, 0x07, 0x02, 0x01, 0x03, 0x06, 0x02, 0x51, 0x01, 0x61,
            0x02, 0x05, 0x00,
        ];
        let user = |user_data| Ok(Ppdu::Abort(Abort::User { user_data }));
        assert_both(ABORT, &input, &user(Some(&input[13..])));
        assert_both(ABORT, &[0xA0, 0x00], &user(None));

        let provider = |reason, event| Ok(Ppdu::Abort(Abort::Provider { reason, event }));
        let input = [0x30, 0x06, 0x80, 0x01, 0x02, 0x81, 0x01, 0x20];
        assert_both(ABORT, &input, &provider(Some(2), Some(32)));
        assert_both(ABORT, &[0x30, 0x03, 0x81, 1, 5], &provider(None, Some(5)));
        assert_both(ABORT, &[0x30, 0x00], &provider(None, None));
        // User data is an unknown field in a provider abort.
        let input = [0x30, 0x02, 0x61, 0x00];
        assert_deviations(ABORT, &input, &[(unknown(1), 2)], &provider(None, None));
    }

    #[test]
    fn user_data_can_have_each_form_of_a_value() {
        let input = [
            0x61, 0x25, // user data
            0x30, 0x07, 0x02, 0x01, 0x01, 0xA0, 0x02, 0x05, 0x00, // a single ASN.1 value
            0x30, 0x09, 0x06, 0x02, 0x51, 0x01, 0x02, 0x01, 0x03, 0x81, 0x00, // octet-aligned
            0x30, 0x07, 0x02, 0x01, 0xFF, 0x81, 0x02, 0x00, 0xFF, // octet-aligned
            0x30, 0x06, 0x02, 0x01, 0x05, 0x82, 0x01, 0x00, // arbitrary
        ];
        let bits = BitString {
            unused_bits: 0,
            bytes: &[],
        };
        let expected = vec![
            Pdv::new(1, PdvValue::SingleAsn1(&[0x05, 0x00])),
            Pdv {
                transfer_syntax: Some(Oid::from_content(&[0x51, 0x01]).unwrap()),
                ..Pdv::new(3, PdvValue::OctetAligned(&[]))
            },
            Pdv::new(-1, PdvValue::OctetAligned(&[0x00, 0xFF])),
            Pdv::new(5, PdvValue::Arbitrary(bits)),
        ];
        assert_both(USER_DATA_OF_DATA, &input, &Ok(Ppdu::UserData(expected)));

        let bits = BitString {
            unused_bits: 4,
            bytes: &[0xA0],
        };
        let input = [0x61, 9, 0x30, 7, 2, 1, 5, 0x82, 2, 4, 0xA0];
        let expected = vec![Pdv::new(5, PdvValue::Arbitrary(bits))];
        assert_both(USER_DATA_OF_DATA, &input, &Ok(Ppdu::UserData(expected)));
    }

    #[test]
    fn user_data_that_is_not_valid_as_a_whole_gives_no_pdv() {
        let invalid_tag = DecodeErrorKind::InvalidTag;
        let invalid_value = DecodeErrorKind::InvalidValue;
        // Each row has the content of 61, which is at offset 2.
        let cases: [(&[u8], DecodeErrorKind, usize); 21] = [
            // Not an item.
            (&[0x31, 0x00], invalid_tag, 2),
            (&[0x05, 0x00], invalid_tag, 2),
            // A field is missing.
            (&[0x30, 0], invalid_value, 2),
            (&[0x30, 3, 6, 1, 0x51], invalid_value, 2),
            (&[0x30, 3, 2, 1, 1], invalid_value, 2),
            (&[0x30, 6, 6, 1, 0x51, 2, 1, 1], invalid_value, 2),
            // A field has a wrong tag, or is at a wrong position.
            (&[0x30, 4, 0xA0, 2, 5, 0], invalid_tag, 4),
            (&[0x30, 5, 2, 1, 1, 0x80, 0], invalid_tag, 7),
            (&[0x30, 5, 2, 1, 1, 0xA1, 0], invalid_tag, 7),
            (&[0x30, 5, 2, 1, 1, 0xA2, 0], invalid_tag, 7),
            (&[0x30, 5, 2, 1, 1, 0x83, 0], invalid_tag, 7),
            (&[0x30, 6, 2, 1, 1, 6, 1, 0x51], invalid_tag, 7),
            // An element after the value.
            (&[0x30, 9, 2, 1, 1, 0xA0, 2, 5, 0, 5, 0], invalid_tag, 11),
            (&[0x30, 7, 2, 1, 1, 0x81, 0, 0x81, 0], invalid_tag, 9),
            // A value that is not valid.
            (&[0x30, 4, 2, 0, 0x81, 0], invalid_value, 4),
            (&[0x30, 7, 6, 0, 2, 1, 1, 0x81, 0], invalid_value, 4),
            (&[0x30, 5, 2, 1, 1, 0x82, 0], invalid_value, 7),
            (&[0x30, 6, 2, 1, 1, 0x82, 1, 1], invalid_value, 7),
            // A0 does not hold exactly one element.
            (&[0x30, 5, 2, 1, 1, 0xA0, 0], invalid_value, 7),
            (&[0x30, 9, 2, 1, 1, 0xA0, 4, 5, 0, 5, 0], invalid_value, 7),
            (&[0x30, 8, 2, 1, 1, 0xA0, 3, 5, 0, 0], invalid_value, 7),
        ];
        let item = [0x30, 0x07, 0x02, 0x01, 0x01, 0xA0, 0x02, 0x05, 0x00];
        for (content, kind, offset) in cases {
            let expected = wrong(kind, offset);
            assert_both(USER_DATA_OF_DATA, &element(0x61, content), &expected);
            // `USER_DATA_OF_DATA` asserts that the valid item does not go to `each`.
            let content = [&item, content].concat();
            let expected = wrong(kind, offset + item.len());
            assert_both(USER_DATA_OF_DATA, &element(0x61, &content), &expected);
        }
        let expected = wrong(invalid_value, 0);
        assert_both(USER_DATA_OF_DATA, &[0x61, 0x00], &expected);
        assert_both(USER_DATA_OF_DATA, &[0x61, 0x80, 0x00, 0x00], &expected);
        // The element in A0 does not end.
        let input = [0x61, 0x09, 0x30, 0x07, 2, 1, 1, 0xA0, 2, 0x05, 0x01];
        let expected = ber_error(DecodeErrorKind::Truncated, 9);
        assert_both(USER_DATA_OF_DATA, &input, &expected);
    }

    type Encode<'a> = &'a dyn Fn(&mut Writer<'_>) -> Result<(), EncodeError>;

    /// Returns the octets that a call writes in front of these octets.
    fn encoded(before: &[u8], encode: Encode<'_>) -> Result<Vec<u8>, EncodeError> {
        let mut buf = vec![0xEE; 100_000];
        let mut w = Writer::new(&mut buf);
        w.prepend(before).unwrap();
        encode(&mut w)?;
        Ok(w.as_bytes().to_vec())
    }

    fn encode(ppdu: &Ppdu<'_>, w: &mut Writer<'_>) {
        match ppdu {
            Ppdu::Cp(cp) => cp.encode(w),
            Ppdu::Cpa(cpa) => cpa.encode(w),
            Ppdu::Cpr(cpr) => cpr.encode(w),
            Ppdu::Abort(abort) => abort.encode(w),
            other => panic!("no encoder: {other:?}"),
        }
        .unwrap();
    }

    /// Asserts that the value encodes to these octets, and that they decode to the value.
    #[track_caller]
    fn assert_canonical(decoder: Decoder, ppdu: Ppdu<'_>, octets: &[u8]) {
        let mut buf = vec![0; octets.len()];
        let mut w = Writer::new(&mut buf);
        encode(&ppdu, &mut w);
        assert_eq!(w.as_bytes(), octets, "{ppdu:?}");
        assert_both(decoder, octets, &Ok(ppdu));
    }

    const BITS: Option<BitString<'_>> = Some(BitString {
        unused_bits: 6,
        bytes: &[0x40],
    });

    #[test]
    fn a_cp_and_a_cpa_have_one_canonical_form() {
        let cp = Cp {
            protocol_version: BITS,
            calling_psel: Some(&[0xAA]),
            called_psel: Some(&[]),
            default_context: Some(default_context()),
            requirements: BITS,
            user_data: Some(&[0x61, 0x00]),
            context_list: Some(DEFINITION),
        };
        let fields = [
            &[0x80, 0x02, 0x06, 0x40][..],
            &[0x81, 0x01, 0xAA],
            &[0x82, 0x00],
            &element(0xA4, DEFINITION),
            NAMED_CONTEXT,
            &[0x88, 0x02, 0x06, 0x40],
            &[0x61, 0x00],
        ];
        assert_canonical(CP, Ppdu::Cp(cp), &normal_mode(&fields.concat()));
        let cpa = Cpa {
            protocol_version: BITS,
            responding_psel: Some(&[0xAA]),
            requirements: BITS,
            user_data: Some(&[0x61, 0x00]),
            result_list: Some(ACCEPTED),
        };
        let results = element(0xA5, ACCEPTED);
        let fields = [
            fields[0],
            &[0x83, 0x01, 0xAA],
            &results,
            fields[5],
            fields[6],
        ];
        assert_canonical(CPA, Ppdu::Cpa(cpa), &normal_mode(&fields.concat()));

        assert_canonical(CP, Ppdu::Cp(Cp::default()), &normal_mode(&[]));
        assert_canonical(CPA, Ppdu::Cpa(Cpa::default()), &normal_mode(&[]));
        // An empty list is not the same as no list.
        let cp = Cp {
            context_list: Some(&[]),
            ..Cp::default()
        };
        assert_canonical(CP, Ppdu::Cp(cp), &normal_mode(&[0xA4, 0x00]));
        let cpa = Cpa {
            result_list: Some(&[]),
            ..Cpa::default()
        };
        assert_canonical(CPA, Ppdu::Cpa(cpa), &normal_mode(&[0xA5, 0x00]));
    }

    #[test]
    fn a_reject_and_an_abort_have_one_canonical_form() {
        let cpr = Cpr {
            responding_psel: Some(&[0xAA]),
            provider_reason: Some(300),
            user_data: Some(&[0x61, 0x00]),
        };
        let octets = [
            0x30, 0x09, 0x83, 0x01, 0xAA, 0x8A, 0x02, 0x01, 0x2C, 0x61, 0x00,
        ];
        assert_canonical(CPR, Ppdu::Cpr(cpr), &octets);
        assert_canonical(CPR, Ppdu::Cpr(Cpr::default()), &[0x30, 0x00]);

        let provider = |reason, event| Ppdu::Abort(Abort::Provider { reason, event });
        let octets = [0x30, 0x06, 0x80, 0x01, 0x02, 0x81, 0x01, 0x05];
        assert_canonical(ABORT, provider(Some(2), Some(5)), &octets);
        assert_canonical(ABORT, provider(None, Some(5)), &[0x30, 3, 0x81, 1, 5]);
        assert_canonical(ABORT, provider(None, None), &[0x30, 0x00]);
        let user = |user_data| Ppdu::Abort(Abort::User { user_data });
        assert_canonical(ABORT, user(Some(&[0x61, 0])), &[0xA0, 2, 0x61, 0]);
        assert_canonical(ABORT, user(None), &[0xA0, 0x00]);
    }

    #[test]
    fn encode_keeps_the_octets_of_a_list_and_of_the_user_data() {
        // The outer lengths and the lengths of the lists are in the indefinite form.
        let input = indefinite(cp_of_the_capture());
        let cp = decode_cp(&input, &mut strict_ctx()).unwrap();
        let octets = encoded(&[], &|w| cp.encode(w)).unwrap();
        assert_eq!(octets[..2], [0x31, 0x81]);
        assert_eq!(decode_cp(&octets, &mut strict_ctx()), Ok(cp));
        let user_data = indefinite(&cp_of_the_capture()[68..]);
        assert!(octets.ends_with(&user_data));
        // The tolerant mode accepts this result, and `encode` writes it again.
        let list = [0x30, 0x06, 0x82, 0x01, 0x01, 0x80, 0x01, 0x02];
        let input = normal_mode(&element(0xA5, &list));
        let Ok(Ppdu::Cpa(cpa)) = tolerant(CPA, &input).0 else {
            panic!("not a CPA")
        };
        assert_eq!(encoded(&[], &|w| cpa.encode(w)), Ok(input));
    }

    #[test]
    fn wrap_cp_and_wrap_cpa_omit_what_the_parameters_do_not_have() {
        let user_data = [0x61, 0x00];
        for before in [&user_data[..], &[]] {
            let octets = encoded(before, &|w| wrap_cp(w, &CpParams::default()));
            assert_eq!(octets, Ok(normal_mode(before)));
            let octets = encoded(before, &|w| wrap_cpa(w, &CpaParams::default()));
            assert_eq!(octets, Ok(normal_mode(before)));
        }
        // Each selector alone.
        let calling = CpParams {
            calling_psel: &[0xAA],
            ..CpParams::default()
        };
        let octets = encoded(&[], &|w| wrap_cp(w, &calling));
        assert_eq!(octets, Ok(normal_mode(&[0x81, 0x01, 0xAA])));
        let called = CpParams {
            called_psel: &[0xAA],
            ..CpParams::default()
        };
        let octets = encoded(&[], &|w| wrap_cp(w, &called));
        assert_eq!(octets, Ok(normal_mode(&[0x82, 0x01, 0xAA])));
        let responding = CpaParams {
            responding_psel: &[0xAA],
            ..CpaParams::default()
        };
        let octets = encoded(&[], &|w| wrap_cpa(w, &responding));
        assert_eq!(octets, Ok(normal_mode(&[0x83, 0x01, 0xAA])));
    }

    #[test]
    fn wrap_cpa_writes_the_fields_that_each_result_requires() {
        let params = CpaParams {
            results: &[0, 1, 2],
            requirements: Some(&[0x06, 0x40]),
            ..CpaParams::default()
        };
        let list = [
            &[0x30, 0x07, 0x80, 1, 0, 0x81, 2, 0x51, 0x01][..],
            &[0x30, 0x03, 0x80, 1, 1],
            &[0x30, 0x06, 0x80, 1, 2, 0x82, 1, 0],
        ]
        .concat();
        let fields = [element(0xA5, &list), vec![0x88, 0x02, 0x06, 0x40]].concat();
        let octets = encoded(&[], &|w| wrap_cpa(w, &params));
        assert_eq!(octets, Ok(normal_mode(&fields)));
    }

    #[test]
    fn an_encoder_writes_all_octets_or_none() {
        let before = &DATA[4..];
        let cp = Cp {
            default_context: Some(default_context()),
            ..decode_cp(cp_of_the_capture(), &mut strict_ctx()).unwrap()
        };
        let cpa = decode_cpa(cpa_of_the_capture(), &mut strict_ctx()).unwrap();
        let cpr = Cpr {
            responding_psel: Some(&[0xAA]),
            provider_reason: Some(1),
            user_data: Some(&[0x61, 0x00]),
        };
        let user = Abort::User {
            user_data: Some(&[0x61, 0x00]),
        };
        let provider = Abort::Provider {
            reason: Some(1),
            event: Some(2),
        };
        let connect = CpParams {
            protocol_version: true,
            calling_psel: &[1],
            called_psel: &[2],
            contexts: &[(1, &[2, 2, 1, 0, 1]), (3, &[1, 0, 9506, 2, 1])],
            requirements: Some(&[0x06, 0x00]),
        };
        let accept = CpaParams {
            protocol_version: true,
            responding_psel: &[2],
            results: &[0, 2],
            requirements: Some(&[0x06, 0x00]),
        };
        // The second item of each row is `true` if the call wraps the octets of the writer.
        let calls: [(Encode<'_>, bool); 8] = [
            (&|w| cp.encode(w), false),
            (&|w| cpa.encode(w), false),
            (&|w| cpr.encode(w), false),
            (&|w| user.encode(w), false),
            (&|w| provider.encode(w), false),
            (&|w| wrap_user_data(w, 3), true),
            (&|w| wrap_cp(w, &connect), true),
            (&|w| wrap_cpa(w, &accept), true),
        ];
        for (index, (call, wraps)) in calls.into_iter().enumerate() {
            let expected = encoded(before, call).unwrap();
            if !wraps {
                let alone = encoded(&[], call).unwrap();
                assert_eq!(expected, [&alone[..], before].concat());
            }
            for free in 0..=expected.len() - before.len() {
                let mut buf = vec![0; before.len() + free];
                let mut w = Writer::new(&mut buf);
                w.prepend(before).unwrap();
                let result = call(&mut w);
                if before.len() + free < expected.len() {
                    assert_eq!(result, Err(EncodeError::BufferFull), "{index}, {free}");
                    assert_eq!((w.as_bytes(), w.len()), (before, before.len()));
                } else {
                    assert_eq!((result, w.as_bytes()), (Ok(()), &expected[..]));
                }
            }
        }
    }

    #[test]
    fn wrap_cp_rejects_a_name_that_is_not_an_object_identifier() {
        for (arcs, error) in [
            (&[1][..], EncodeError::InvalidValue),
            (&[2, u64::MAX], EncodeError::ValueTooLarge),
        ] {
            let params = CpParams {
                contexts: &[(1, arcs), (3, &[1, 0])],
                ..CpParams::default()
            };
            let mut buf = [0; 64];
            let mut w = Writer::new(&mut buf);
            w.prepend(&[0x61, 0x00]).unwrap();
            assert_eq!(wrap_cp(&mut w, &params), Err(error));
            assert_eq!((w.as_bytes(), w.len()), (&[0x61, 0x00][..], 2));
        }
    }

    #[test]
    fn the_functions_that_make_a_value_set_the_required_fields() {
        let name = Oid::from_content(&[0x51, 0x01]).unwrap();
        let context = ContextDef {
            id: 3,
            abstract_syntax: name,
            transfer_syntaxes: &[0x06, 0x01, 0x51],
        };
        assert_eq!(ContextDef::new(3, name, &[0x06, 0x01, 0x51]), context);
        let other_name = Oid::from_content(&[0x28]).unwrap();
        let context = DefaultContext {
            abstract_syntax: name,
            transfer_syntax: other_name,
        };
        assert_eq!(DefaultContext::new(name, other_name), context);
        let result = ContextResult {
            result: 2,
            transfer_syntax: None,
            provider_reason: None,
        };
        assert_eq!(ContextResult::new(2), result);
        let pdv = Pdv {
            transfer_syntax: None,
            context_id: 3,
            value: PdvValue::OctetAligned(&[0xAA]),
        };
        assert_eq!(Pdv::new(3, PdvValue::OctetAligned(&[0xAA])), pdv);
    }

    /// Gives the input to each decoder in both modes, and examines the rules that apply to each
    /// input.
    fn check(input: &[u8]) {
        for decoder in DECODERS {
            let (in_strict, in_tolerant) = (strict(decoder, input), tolerant(decoder, input));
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
                    Ok(ppdu) => check_accepted(decoder, input, ppdu),
                    Err(error) => {
                        assert!([Layer::Ber, Layer::Presentation].contains(&error.layer));
                        assert!(error.offset < input.len().max(1));
                    }
                }
            }
        }
    }

    /// Asserts that a list gives all of its items, and that the encoder writes the same value.
    fn check_accepted(decoder: Decoder, input: &[u8], ppdu: Ppdu<'_>) {
        match &ppdu {
            Ppdu::Cp(cp) => assert_eq!(cp.contexts().count(), list_len(input, 4)),
            Ppdu::Cpa(cpa) => assert_eq!(cpa.results().count(), list_len(input, 5)),
            Ppdu::UserData(pdvs) => {
                assert_ne!(pdvs, &[]);
                return;
            }
            _ => {}
        }
        // The normal-mode parameters can be absent in the input.
        let mut buf = [input, &[0xA2, 0x00]].concat();
        let mut w = Writer::new(&mut buf);
        encode(&ppdu, &mut w);
        assert_eq!(tolerant(decoder, w.as_bytes()).0, Ok(ppdu));
    }

    /// Counts the items of the list with this tag number in a valid CP or CPA.
    fn list_len(input: &[u8], number: u32) -> usize {
        let budget = Budget::new(&LIMITS);
        let mut reader = Reader::new(input, &budget);
        for tag in [Tag::universal(17), Tag::context(2), Tag::context(number)] {
            let nested = loop {
                if reader.is_empty() {
                    return 0;
                }
                let tlv = reader.read().unwrap();
                if tlv.tag == tag.constructed() {
                    break reader.enter(&tlv).unwrap();
                }
            };
            reader = nested;
        }
        iter::from_fn(|| reader.read().ok()).count()
    }

    #[test]
    fn no_change_to_a_capture_vector_makes_the_decoder_panic() {
        for vector in [cp_of_the_capture(), cpa_of_the_capture(), &DATA[4..]] {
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

    /// Octets that look like a PPDU, and that a decoder often accepts.
    fn arb_ppdu() -> impl Strategy<Value = Vec<u8>> {
        let item = [
            &[0x30, 0x07, 2, 1, 1, 0xA0, 2, 5, 0][..],
            &[0x30, 0x08, 6, 1, 0x28, 2, 1, 1, 0x81, 0],
            &[0x30, 0x06, 2, 1, 1, 0x82, 1, 0],
        ]
        .map(<[u8]>::to_vec);
        let result = [
            ACCEPTED,
            &[0x30, 0x06, 0x80, 1, 0, 0x81, 1, 0x51],
            &[0x30, 0x06, 0x82, 1, 1, 0x80, 1, 2],
            &[0x30, 0x05, 0x80, 1, 0, 0x84, 0],
        ]
        .map(<[u8]>::to_vec);
        let list = |tag: u8, items: Vec<Vec<u8>>| {
            let items = vec(select(items), 0..=3);
            items.prop_map(move |items| element(tag, &items.concat()))
        };
        let user_data = || list(0x61, item.to_vec());
        let any_field = (arb_tag(), vec(any::<u8>(), 0..=3)).prop_map(|(tag, content)| {
            // The content of a constructed element must be valid for `indefinite`.
            let is_primitive = tag & 0x20 == 0;
            let content = if is_primitive {
                content
            } else {
                vec![0x05, 0x00]
            };
            element(tag, &content)
        });
        let simple = [
            &[0x80, 0x02, 0x07, 0x80][..],
            &[0x81, 0x01, 0xAA],
            &[0x82, 0x01, 0xBB],
            &[0x83, 0x01, 0xCC],
            &[0x88, 0x02, 0x06, 0x00],
            &[0x89, 0x02, 0x05, 0x40],
            &[0x8A, 0x01, 0x02],
            NAMED_CONTEXT,
            &[0xA6, 0x06, 0x81, 0x01, 0x51, 0x80, 0x01, 0x28],
        ]
        .map(<[u8]>::to_vec);
        let field = prop_oneof![
            8 => select(simple.to_vec()),
            2 => list(0xA4, vec![DEFINITION.to_vec()]),
            2 => list(0xA5, result.to_vec()),
            2 => user_data(),
            1 => any_field,
        ];
        let fields = (vec(field, 0..=4), any::<bool>()).prop_map(|(mut fields, sorted)| {
            if sorted {
                fields.sort_by_key(|field| (field[0] & 0x40, field[0] & 0x1F));
                fields.dedup_by_key(|field| field[0]);
            }
            fields.concat()
        });
        let ppdu = prop_oneof![
            4 => fields.clone().prop_map(|fields| normal_mode(&fields)),
            1 => (select(vec![0x30, 0x31, 0xA0]), fields)
                .prop_map(|(tag, fields)| element(tag, &fields)),
            1 => user_data(),
        ];
        (ppdu, any::<bool>()).prop_map(|(ppdu, in_indefinite_form)| {
            if in_indefinite_form {
                indefinite(&ppdu)
            } else {
                ppdu
            }
        })
    }

    /// A tag with one octet. The number 0 is reserved in the universal class.
    fn arb_tag() -> impl Strategy<Value = u8> {
        select(tags_of_one_octet().collect::<Vec<_>>())
    }

    /// The arcs of a valid object identifier.
    fn arb_arcs() -> impl Strategy<Value = Vec<u64>> {
        let first_two = prop_oneof![(0_u64..2, 0_u64..40), (Just(2), 0..=u64::MAX - 80)];
        (first_two, vec(any::<u64>(), 0..4))
            .prop_map(|((root, second), rest)| [vec![root, second], rest].concat())
    }

    /// Returns the content of the object identifier with these arcs.
    fn oid_content(arcs: &[u64]) -> Vec<u8> {
        let octets = encoded(&[], &|w| w.oid(OBJECT_IDENTIFIER, arcs)).unwrap();
        // The tag and the length have two octets.
        octets[2..].to_vec()
    }

    /// The content of a valid bit string.
    fn arb_bits() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            Just(vec![0]),
            (0..8_u8, vec(any::<u8>(), 1..4))
                .prop_map(|(unused, bytes)| [vec![unused], bytes].concat()),
        ]
    }

    fn arb_user_data() -> impl Strategy<Value = Option<Vec<u8>>> {
        option::of(vec(any::<u8>(), 0..300).prop_map(|content| element(0x61, &content)))
    }

    /// The value of a selector field. The encoder omits an empty selector.
    fn selector(octets: &[u8]) -> Option<&[u8]> {
        (!octets.is_empty()).then_some(octets)
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_ppdu()],
        ) {
            check(&input);
        }

        #[test]
        fn wrap_cp_and_decode_cp_give_the_same_fields(
            protocol_version in any::<bool>(),
            calling_psel in vec(any::<u8>(), 0..20),
            called_psel in vec(any::<u8>(), 0..20),
            contexts in vec((any::<i64>(), arb_arcs()), 0..=64),
            requirements in option::of(arb_bits()),
            user_data in arb_user_data(),
            default_context in option::of((arb_arcs(), arb_arcs())),
        ) {
            let list: Vec<(i64, &[u64])> =
                contexts.iter().map(|(id, arcs)| (*id, &arcs[..])).collect();
            let params = CpParams {
                protocol_version,
                calling_psel: &calling_psel,
                called_psel: &called_psel,
                contexts: &list,
                requirements: requirements.as_deref(),
            };
            let before = user_data.as_deref().unwrap_or_default();
            let octets = encoded(before, &|w| wrap_cp(w, &params)).unwrap();
            let cp = decode_cp(&octets, &mut strict_ctx()).unwrap();
            prop_assert_eq!(cp.protocol_version.is_some(), protocol_version);
            prop_assert_eq!(cp.protocol_version.is_some_and(|v| v.bit(0)), protocol_version);
            prop_assert_eq!(cp.calling_psel, selector(&calling_psel));
            prop_assert_eq!(cp.called_psel, selector(&called_psel));
            let bits = requirements.as_deref().map(|bits| BitString::from_content(bits).unwrap());
            prop_assert_eq!(cp.requirements, bits);
            prop_assert_eq!(cp.user_data, user_data.as_deref());
            for _ in 0..2 {
                let decoded: Vec<(i64, Vec<u64>)> = cp
                    .contexts()
                    .map(|c| (c.id, c.abstract_syntax.arcs().collect()))
                    .collect();
                prop_assert_eq!(&decoded, &contexts);
            }
            let ber = [0x06, 0x02, 0x51, 0x01];
            prop_assert!(cp.contexts().all(|c| c.transfer_syntaxes == ber));

            // `CpParams` has no default context, but a CP can have one.
            prop_assert_eq!(cp.default_context, None);
            let names = default_context
                .map(|(first, second)| [oid_content(&first), oid_content(&second)]);
            let default_context = names.as_ref().map(|names| {
                let [first, second] = names.each_ref().map(|name| Oid::from_content(name).unwrap());
                DefaultContext::new(first, second)
            });
            let cp = Cp { default_context, ..cp };
            let octets = encoded(&[], &|w| cp.encode(w)).unwrap();
            prop_assert_eq!(decode_cp(&octets, &mut strict_ctx()), Ok(cp));
        }

        #[test]
        fn wrap_cpa_and_decode_cpa_give_the_same_fields(
            protocol_version in any::<bool>(),
            responding_psel in vec(any::<u8>(), 0..20),
            results in vec(prop_oneof![4 => 0_i64..3, 1 => any::<i64>()], 0..=64),
            requirements in option::of(arb_bits()),
            user_data in arb_user_data(),
        ) {
            let params = CpaParams {
                protocol_version,
                responding_psel: &responding_psel,
                results: &results,
                requirements: requirements.as_deref(),
            };
            let before = user_data.as_deref().unwrap_or_default();
            let octets = encoded(before, &|w| wrap_cpa(w, &params)).unwrap();
            let cpa = decode_cpa(&octets, &mut strict_ctx()).unwrap();
            prop_assert_eq!(cpa.protocol_version.is_some_and(|v| v.bit(0)), protocol_version);
            prop_assert_eq!(cpa.responding_psel, selector(&responding_psel));
            let bits = requirements.as_deref().map(|bits| BitString::from_content(bits).unwrap());
            prop_assert_eq!(cpa.requirements, bits);
            prop_assert_eq!(cpa.user_data, user_data.as_deref());
            let ber = Oid::from_content(&[0x51, 0x01]).ok();
            let expected: Vec<_> = results
                .iter()
                .map(|&result| ContextResult {
                    transfer_syntax: ber.filter(|_| result == 0),
                    provider_reason: (result == 2).then_some(0),
                    ..ContextResult::new(result)
                })
                .collect();
            for _ in 0..2 {
                prop_assert_eq!(cpa.results().collect::<Vec<_>>(), &expected[..]);
            }
        }

        #[test]
        fn wrap_user_data_and_decode_user_data_give_the_same_element(
            context_id in any::<i64>(),
            tag in arb_tag(),
            content in vec(any::<u8>(), 0..300),
        ) {
            let value = element(tag, &content);
            let octets = encoded(&value, &|w| wrap_user_data(w, context_id)).unwrap();
            let expected = Pdv::new(context_id, PdvValue::SingleAsn1(&value));
            let decoded = strict(USER_DATA_OF_DATA, &octets).0;
            prop_assert_eq!(decoded, Ok(Ppdu::UserData(vec![expected])));
        }

        #[test]
        fn a_reject_and_an_abort_decode_to_the_same_value(
            responding_psel in option::of(vec(any::<u8>(), 0..20)),
            integers in any::<[Option<i64>; 2]>(),
            user_data in arb_user_data(),
        ) {
            let [reason, event] = integers;
            let user_data = user_data.as_deref();
            let cpr = Cpr {
                responding_psel: responding_psel.as_deref(),
                provider_reason: reason,
                user_data,
            };
            for (decoder, ppdu) in [
                (CPR, Ppdu::Cpr(cpr)),
                (ABORT, Ppdu::Abort(Abort::User { user_data })),
                (ABORT, Ppdu::Abort(Abort::Provider { reason, event })),
            ] {
                let mut buf = vec![0; 1_000];
                let mut w = Writer::new(&mut buf);
                encode(&ppdu, &mut w);
                prop_assert_eq!(strict(decoder, w.as_bytes()), (Ok(ppdu), vec![]));
            }
        }
    }
}
