// SPDX-License-Identifier: GPL-3.0-or-later

//! MMS (ISO 9506): the PDUs, and the names, the data values, the types, and the errors in them.
//!
//! [`decode`] decodes a PDU, and [`Pdu::encode`] writes one. The codec decodes these services:
//!
//! - Read, Write, and the information report.
//! - `GetNameList`, Identify, and `GetVariableAccessAttributes`.
//! - The three services that define, describe, and delete a named list of variables.
//! - The event notification.
//!
//! Each other service is a [`RawElement`], for example Status. No public function decodes a name, a
//! variable access, or a service error on its own.
//!
//! | Module | Contents |
//! |---|---|
//! | [`service`] | The services of the confirmed requests and responses, and of unconfirmed PDUs |
//! | [`read_write`] | The services that read, write, and report the values of variables |
//! | [`object_services`] | The services for names, attributes, lists of variables, and events |
//! | [`name`] | An identifier, and the name of an object in one of three scopes |
//! | [`data`] | A data value, for example the value of a point |
//! | [`types`] | A type specification, which describes the type of a variable |
//! | [`variable`] | The variables that a service is about, and the result for each one |
//! | [`error`] | A service error, and a reject |
//! | [`initiate`] | The content of an initiate PDU, and the names of the services |
//!
//! This example decodes the first confirmed request of a public capture, and writes it again:
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::mms::service::Request;
//! use tase2::mms::{self, Pdu};
//!
//! let octets = [0xA0, 0x06, 0x02, 0x02, 0x11, 0x4F, 0x82, 0x00];
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! let pdu = mms::decode(&octets, &mut ctx)?;
//! let Pdu::ConfirmedRequest(request) = pdu else {
//!     return Err("the PDU is not a confirmed request".into());
//! };
//! assert_eq!((request.invoke_id, request.service), (4431, Request::Identify));
//!
//! let mut buf = [0; 16];
//! let mut writer = Writer::new(&mut buf);
//! pdu.encode(&mut writer)?;
//! assert_eq!(writer.as_bytes(), octets);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! A caller writes the members of a structure in reverse order, and then the structure around them:
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::mms::data::{self, Data, FloatingPoint};
//!
//! let members = [
//!     Data::FloatingPoint(FloatingPoint::Single(10.5_f32.to_bits())),
//!     Data::VisibleString(b"kV"),
//! ];
//! let mut buf = [0; 32];
//! let mut writer = Writer::new(&mut buf);
//! let start = writer.mark();
//! for member in members.iter().rev() {
//!     member.encode(&mut writer)?;
//! }
//! data::wrap_structure(&mut writer, start)?;
//!
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! let Data::Structure(decoded) = Data::decode(writer.as_bytes(), &mut ctx)? else {
//!     return Err("the value is not a structure".into());
//! };
//! assert_eq!(decoded.len(), 2);
//! assert!(decoded.iter().eq(members));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Rules of the decoders
//!
//! - An element has one accepted form. The exceptions are a [`RawElement`], a field that the
//!   decoder skips, and an element inside a part that the decoder does not decode. An element that
//!   holds other elements, for example a structure or a domain-specific name, is constructed. Each
//!   other element is primitive. X.690 also permits a string in the constructed form, but a
//!   borrowed value cannot hold it. The decoders do not support that form.
//! - Both modes accept an indefinite length, and a definite length with at most four octets after
//!   the first one. They also accept a boolean with any octet that is not zero, and an integer that
//!   is not in its shortest form.
//! - A decoder examines each item of a list one time. A view, for example
//!   [`DataList`](data::DataList), then gives the items again, and it cannot fail. In the same way,
//!   [`TypeRef`](types::TypeRef) gives a type that is inside another type. The iterator of a view
//!   decodes each item again. It only counts the items of a list inside an item, and it does not
//!   decode a type inside an item. If the lengths are indefinite, the time to visit all the items
//!   grows with the nesting depth, as the time of the decoder does.
//! - A standard identifier has 1 to 32 octets. Each one is a letter, a digit, `$`, or `_`, and the
//!   first one is not a digit. An identifier with more octets is the deviation
//!   [`Deviation::MmsIdentifierTooLong`]. One with another octet, or with a digit at the start, is
//!   the deviation [`Deviation::MmsIdentifierCharacter`].
//! - The fields of a confirmed request, a confirmed response, an unconfirmed PDU, and a reject have
//!   fixed positions. The same applies to a write request, an information report, and a request
//!   that defines a list of variables. It also applies to a domain-specific name, a floating-point
//!   type, and an entry of a list of variables. After the last required field, each element that is
//!   not the next field is the deviation [`Deviation::UnknownField`], and the tolerant mode skips
//!   it. Each element after an unknown one is also unknown, for example an alternate access. A
//!   second reason in a reject is the one exception: it is always an error.
//! - In a confirmed error, a cancel error, a service error, an initiate PDU, and its detail, each
//!   field has its own tag. The same applies to a read request, a read response, the type of an
//!   array, the type of a structure, and a component. It also applies to each other sequence of the
//!   module [`object_services`]. A field with another tag is also the deviation
//!   [`Deviation::UnknownField`]. A field that comes after a later one, or after an equal one, is
//!   the deviation [`Deviation::FieldOrder`].
//! - An invoke ID and a modifier position have a value from 0 to 4,294,967,295. The sources
//!   disagree on the largest invoke ID.
//! - At the place of a service, each element with a context tag is the service. If it has the
//!   number of a service that the codec decodes, it must also have the form of that service.
//! - Each other service is a [`RawElement`], and the detail of a service too. If such an element is
//!   constructed, its content must be a series of complete BER elements at each level.
//! - The decoder does not compare the count of variables with the count of values or results. A
//!   server can send fewer values in a report than its data set has members. Only one source shows
//!   this for a report with the name of the data set.
//! - The detail of an initiate PDU can have three later fields, with the tag numbers 3, 4, and 5.
//!   The attributes of a variable can have two, with the numbers 3 and 4. The attributes of a list
//!   of variables can have one, with the number 2. Only one source has these fields. If they come
//!   last and in this order, the decoder skips them and reports nothing.
//! - The decoder reads the content of a field that it skips only to find the end of an indefinite
//!   length. Malformed content of a field with a definite length is therefore not an error.
//! - A name list response with no field `moreFollows` means that more names follow.
//! - The sources have two layouts for the condition name of an event notification. The decoder
//!   accepts both, and [`EventCondition`](object_services::EventCondition) records the layout.
//! - The class of a service error has a context tag. A universal tag with a number from 1 to 12 is
//!   the deviation [`Deviation::MmsErrorClassNotContext`].
//! - The decoders do not decode the modifiers of a request, an alternate access, a variable
//!   description, or a scattered access. The same applies to the action result of an event and to
//!   the service-specific information of an error. The decoders give the octets of such a part,
//!   which must be a series of complete BER elements at each level.
//! - The nesting of types has no limit of its own, and [`Limits::max_ber_depth`] bounds it. By
//!   default, a type in a PDU can have seven nested structures around a type with a primitive
//!   encoding, for example a boolean. Around a floating-point type, an array of booleans, or the
//!   name of a type, the maximum is six. These numbers apply to the input of [`decode`]. If a PDU
//!   on a connection has indefinite lengths, the levels of the lower layers can also count. The
//!   maximum can then be as low as four.
//! - The decoders do not judge the other values. Examples are the characters of a string, the time
//!   of day in a binary time, the size in a type, and the version of MMS.
//!
//! The tolerant mode can report a deviation and then return an error.
//!
//! # Errors of the decoders
//!
//! An error of the BER reader has [`Layer::Ber`], and each other error has [`Layer::Mms`]. The
//! offset is the position of the element that is wrong, from the start of the input.
//!
//! - [`DecodeErrorKind::UnknownPdu`] if the input does not start with the tag of a PDU.
//! - [`DecodeErrorKind::InvalidTag`] if an element has a tag or a form that is not permitted at its
//!   position.
//! - [`DecodeErrorKind::InvalidLength`] in these cases:
//!   - Octets follow the PDU or the value.
//!   - A floating-point value or a time has a wrong number of octets.
//!   - An element that must be empty, for example a conclude request, has content.
//! - [`DecodeErrorKind::InvalidValue`] in these cases:
//!   - A value is not valid, for example an unsigned integer that is negative.
//!   - An identifier has no octet.
//!   - A required field is missing. The offset is the position of the element that must hold it.
//!   - A field that the decoder reads and that has its own tag occurs more than one time. The
//!     strict mode rejects the deviation [`Deviation::FieldOrder`] instead.
//!   - An element with an explicit tag does not hold exactly one element.
//!   - A reject has a second reason.
//! - [`DecodeErrorKind::DepthExceeded`] if data is nested deeper than
//!   [`Limits::max_mms_data_depth`].
//! - [`DecodeErrorKind::SizeLimit`] if the content of a value is longer than
//!   [`Limits::max_mms_value_len`]. The limit does not apply to a structure or an array.
//! - [`DecodeErrorKind::Rejected`] in the strict mode for each deviation.
//! - Each error of [`Reader::read`].
//!
//! # Evidence
//!
//! The tolerant mode accepts five deviations. The first three have a fact behind them, with a
//! status and the sources in the [evidence register][evidence]:
//!
//! - [`Deviation::MmsIdentifierTooLong`]: a peer can send an identifier with more than 32 octets.
//!   Status: Unverified.
//! - [`Deviation::MmsIdentifierCharacter`]: an identifier has only letters, digits, `$`, and `_`,
//!   and it does not start with a digit. Status: Conflicting, because some sources have the name
//!   `TASE.2_Version`, which has a dot.
//! - [`Deviation::MmsErrorClassNotContext`]: the class of a service error has a context tag.
//!   Status: Conflicting, because the server code of libiec61850 writes a universal tag for one
//!   class.
//! - [`Deviation::UnknownField`]: no source shows a peer that sends a field that the definition of
//!   the sequence does not have.
//! - [`Deviation::FieldOrder`]: no source shows a peer that sends the fields of a type, an error,
//!   an initiate PDU, or a service in a different order.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

pub mod data;
pub mod error;
pub mod initiate;
pub mod name;
pub mod object_services;
pub mod read_write;
pub mod service;
#[cfg(test)]
mod testutil;
pub mod types;
pub mod variable;

use core::iter;

use self::error::{
    REJECT, Reject, ServiceError, decode_reject, decode_service_error, encode_reject,
    encode_service_error,
};
use self::initiate::{Initiate, decode_initiate, encode_initiate};
use self::service::{
    Request, Response, UnconfirmedService, decode_request, decode_response,
    decode_unconfirmed_service,
};
use crate::ber::fields::{Layout, Unknown, read_fields};
use crate::ber::{
    Budget, Class, Reader, Tag, Tlv, Writer, decode_bool, decode_integer, decode_unsigned,
};
use crate::dialect::{DecodeCtx, Deviation, Discard, Mode};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};
use crate::limits::Limits;

// The tags of the PDUs. The tag of a reject is in the module `error`.
const CONFIRMED_REQUEST: Tag = Tag::context(0).constructed();
const CONFIRMED_RESPONSE: Tag = Tag::context(1).constructed();
const CONFIRMED_ERROR: Tag = Tag::context(2).constructed();
const UNCONFIRMED: Tag = Tag::context(3).constructed();
const CANCEL_REQUEST: Tag = Tag::context(5);
const CANCEL_RESPONSE: Tag = Tag::context(6);
const CANCEL_ERROR: Tag = Tag::context(7).constructed();
const INITIATE_REQUEST: Tag = Tag::context(8).constructed();
const INITIATE_RESPONSE: Tag = Tag::context(9).constructed();
const INITIATE_ERROR: Tag = Tag::context(10).constructed();
const CONCLUDE_REQUEST: Tag = Tag::context(11);
const CONCLUDE_RESPONSE: Tag = Tag::context(12);
const CONCLUDE_ERROR: Tag = Tag::context(13).constructed();

/// The first field of a confirmed request and of a confirmed response.
const INVOKE_ID: Tag = Tag::universal(2);

/// The number of the context tag of the detail, which is the last field of a PDU with a service.
/// The detail can have the primitive form or the constructed form.
const DETAIL_NUMBER: u32 = 79;

// The fields of a confirmed error.
const ERROR_INVOKE_ID: Tag = Tag::context(0);
const MODIFIER_POSITION: Tag = Tag::context(1);
const SERVICE_ERROR: Tag = Tag::context(2).constructed();

// The fields of a cancel error.
const ORIGINAL_INVOKE_ID: Tag = Tag::context(0);
const CANCEL_SERVICE_ERROR: Tag = Tag::context(1).constructed();

const CONFIRMED_ERROR_FIELDS: Layout<3> =
    layout([ERROR_INVOKE_ID, MODIFIER_POSITION, SERVICE_ERROR]);
const CANCEL_ERROR_FIELDS: Layout<2> = layout([ORIGINAL_INVOKE_ID, CANCEL_SERVICE_ERROR]);

/// The tag of a sequence with no context tag.
const SEQUENCE: Tag = Tag::universal(16).constructed();

/// Limits that each item passes if it passed the limits of a decoder.
const LARGEST_LIMITS: Limits = Limits::new()
    .with_max_ber_depth(u8::MAX)
    .with_max_ber_elements(u32::MAX)
    .with_max_mms_data_depth(u8::MAX)
    .with_max_mms_value_len(u32::MAX);

/// An MMS PDU.
///
/// The number in each description is the first octet of the PDU, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pdu<'a> {
    /// A request that needs an answer (`A0`).
    ConfirmedRequest(ConfirmedRequest<'a>),
    /// The answer to a confirmed request (`A1`).
    ConfirmedResponse(ConfirmedResponse<'a>),
    /// The answer to a confirmed request that failed (`A2`).
    ConfirmedError(ConfirmedError<'a>),
    /// A message that needs no answer (`A3`).
    Unconfirmed(Unconfirmed<'a>),
    /// A message about a PDU that is not valid (`A4`).
    Reject(Reject),
    /// A request to cancel the confirmed request with this invoke ID (`85`).
    CancelRequest(u32),
    /// The confirmed request with this invoke ID is cancelled (`86`).
    CancelResponse(u32),
    /// The peer did not cancel a confirmed request (`A7`).
    CancelError(CancelError<'a>),
    /// A request to open an MMS association (`A8`).
    InitiateRequest(Initiate<'a>),
    /// The peer accepts the association (`A9`).
    InitiateResponse(Initiate<'a>),
    /// The peer does not accept the association (`AA`).
    InitiateError(ServiceError<'a>),
    /// A request to end the association (`8B`).
    ConcludeRequest,
    /// The peer agrees to end the association (`8C`).
    ConcludeResponse,
    /// The peer does not agree to end the association (`AD`). The sources disagree on this octet,
    /// and the decoder accepts only `AD`.
    ConcludeError(ServiceError<'a>),
}

/// A confirmed request, which a peer answers with a response, an error, or a reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConfirmedRequest<'a> {
    /// The number that the sender gives to the request. The response or the error has the same
    /// number.
    pub invoke_id: u32,
    /// The content of the list of modifiers, which the decoder does not decode. A modifier attaches
    /// the request to an event condition or to a semaphore.
    ///
    /// In the tolerant mode, `None` can also mean that the decoder skipped this field, because it
    /// comes after the service. The decoder then reports [`Deviation::UnknownField`] with the tag
    /// number 16.
    pub modifiers: Option<&'a [u8]>,
    /// The service.
    pub service: Request<'a>,
    /// The detail of the service, which is a field with the context tag 79.
    ///
    /// In the tolerant mode, `None` can also mean that the decoder skipped this field, because an
    /// unknown element comes before it. The decoder then reports [`Deviation::UnknownField`] with
    /// the tag number 79.
    pub detail: Option<RawElement<'a>>,
}

/// The answer to a confirmed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConfirmedResponse<'a> {
    /// The invoke ID of the request.
    pub invoke_id: u32,
    /// The service.
    pub service: Response<'a>,
    /// The same field as [`ConfirmedRequest::detail`].
    pub detail: Option<RawElement<'a>>,
}

/// A message that needs no answer, for example a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Unconfirmed<'a> {
    /// The service.
    pub service: UnconfirmedService<'a>,
    /// The same field as [`ConfirmedRequest::detail`].
    pub detail: Option<RawElement<'a>>,
}

/// The answer to a confirmed request that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ConfirmedError<'a> {
    /// The invoke ID of the request.
    pub invoke_id: u32,
    /// The position of the modifier that caused the error, in the list of the request.
    pub modifier_position: Option<u32>,
    /// The reason.
    pub error: ServiceError<'a>,
}

/// The answer to a cancel request that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CancelError<'a> {
    /// The invoke ID in the cancel request.
    pub original_invoke_id: u32,
    /// The reason.
    pub error: ServiceError<'a>,
}

/// An element that the codec does not decode.
///
/// The decoder examines only the structure of a constructed element. Its content must be a series
/// of complete BER elements, and each constructed one must hold such a series too. The content of a
/// primitive element can have any octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RawElement<'a> {
    /// The tag.
    pub tag: Tag,
    /// The content, without the end-of-contents octets of an indefinite length.
    pub content: &'a [u8],
}

/// Decodes exactly one PDU.
///
/// # Errors
///
/// See the [module documentation](self#errors-of-the-decoders).
pub fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Pdu<'a>, DecodeError> {
    decode_only(input, ctx, decode_pdu)
}

impl Pdu<'_> {
    /// Writes the PDU in front of the octets that the writer holds.
    ///
    /// The function writes a definite length, and an integer in its shortest form. It does not
    /// change the octets of the items of a list, or of a part that the decoder does not decode.
    ///
    /// The function does not examine the names, the bit strings, or the parts that it writes as
    /// octets. A [`RawElement`] can have any tag except the universal tag 0. A decoder can reject
    /// the result, for example if a name has no octet or if a bit string has 8 unused bits.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::InvalidValue`] in these cases:
    ///   - The class of a service error is not from 0 to 12.
    ///   - The category of a reject is not from 1 to 11.
    ///   - A [`RawElement`] has the universal tag 0.
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.all_or_none(|w| match self {
            Self::ConfirmedRequest(request) => request.encode(w),
            Self::ConfirmedResponse(response) => response.encode(w),
            Self::ConfirmedError(error) => error.encode(w),
            Self::Unconfirmed(unconfirmed) => unconfirmed.encode(w),
            Self::Reject(reject) => encode_reject(reject, w),
            Self::CancelRequest(id) => w.unsigned(CANCEL_REQUEST, (*id).into()),
            Self::CancelResponse(id) => w.unsigned(CANCEL_RESPONSE, (*id).into()),
            Self::CancelError(error) => error.encode(w),
            Self::InitiateRequest(initiate) => encode_initiate(initiate, INITIATE_REQUEST, w),
            Self::InitiateResponse(initiate) => encode_initiate(initiate, INITIATE_RESPONSE, w),
            Self::InitiateError(error) => encode_wrapped_error(INITIATE_ERROR, error, w),
            Self::ConcludeRequest => w.null(CONCLUDE_REQUEST),
            Self::ConcludeResponse => w.null(CONCLUDE_RESPONSE),
            Self::ConcludeError(error) => encode_wrapped_error(CONCLUDE_ERROR, error, w),
        })
    }

    /// Returns the name of the type of the PDU, for example `confirmed-request`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::ConfirmedRequest(_) => "confirmed-request",
            Self::ConfirmedResponse(_) => "confirmed-response",
            Self::ConfirmedError(_) => "confirmed-error",
            Self::Unconfirmed(_) => "unconfirmed",
            Self::Reject(_) => "reject",
            Self::CancelRequest(_) => "cancel-request",
            Self::CancelResponse(_) => "cancel-response",
            Self::CancelError(_) => "cancel-error",
            Self::InitiateRequest(_) => "initiate-request",
            Self::InitiateResponse(_) => "initiate-response",
            Self::InitiateError(_) => "initiate-error",
            Self::ConcludeRequest => "conclude-request",
            Self::ConcludeResponse => "conclude-response",
            Self::ConcludeError(_) => "conclude-error",
        }
    }
}

// After an error of one of the private `encode` functions, a part of the PDU can remain.

impl<'a> ConfirmedRequest<'a> {
    /// Makes a request with no modifiers and no detail.
    #[must_use]
    pub const fn new(invoke_id: u32, service: Request<'a>) -> Self {
        Self {
            invoke_id,
            modifiers: None,
            service,
            detail: None,
        }
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        encode_detail(self.detail, w)?;
        self.service.encode(w)?;
        if let Some(modifiers) = self.modifiers {
            w.octets(SEQUENCE, modifiers)?;
        }
        w.unsigned(INVOKE_ID, self.invoke_id.into())?;
        w.wrap(CONFIRMED_REQUEST, start)
    }
}

impl<'a> ConfirmedResponse<'a> {
    /// Makes a response with no detail.
    #[must_use]
    pub const fn new(invoke_id: u32, service: Response<'a>) -> Self {
        Self {
            invoke_id,
            service,
            detail: None,
        }
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        encode_detail(self.detail, w)?;
        self.service.encode(w)?;
        w.unsigned(INVOKE_ID, self.invoke_id.into())?;
        w.wrap(CONFIRMED_RESPONSE, start)
    }
}

impl<'a> Unconfirmed<'a> {
    /// Makes an unconfirmed PDU with no detail.
    #[must_use]
    pub const fn new(service: UnconfirmedService<'a>) -> Self {
        Self {
            service,
            detail: None,
        }
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        encode_detail(self.detail, w)?;
        self.service.encode(w)?;
        w.wrap(UNCONFIRMED, start)
    }
}

impl<'a> ConfirmedError<'a> {
    /// Makes an error with no modifier position.
    #[must_use]
    pub const fn new(invoke_id: u32, error: ServiceError<'a>) -> Self {
        Self {
            invoke_id,
            modifier_position: None,
            error,
        }
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        encode_wrapped_error(SERVICE_ERROR, &self.error, w)?;
        if let Some(position) = self.modifier_position {
            w.unsigned(MODIFIER_POSITION, position.into())?;
        }
        w.unsigned(ERROR_INVOKE_ID, self.invoke_id.into())?;
        w.wrap(CONFIRMED_ERROR, start)
    }
}

impl<'a> CancelError<'a> {
    /// Makes an error from its fields.
    #[must_use]
    pub const fn new(original_invoke_id: u32, error: ServiceError<'a>) -> Self {
        Self {
            original_invoke_id,
            error,
        }
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        encode_wrapped_error(CANCEL_SERVICE_ERROR, &self.error, w)?;
        w.unsigned(ORIGINAL_INVOKE_ID, self.original_invoke_id.into())?;
        w.wrap(CANCEL_ERROR, start)
    }
}

impl<'a> RawElement<'a> {
    /// Makes an element from its tag and its content.
    #[must_use]
    pub const fn new(tag: Tag, content: &'a [u8]) -> Self {
        Self { tag, content }
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.octets(self.tag, self.content)
    }
}

/// Writes the detail field of a PDU with a service, or nothing if there is none.
fn encode_detail(detail: Option<RawElement<'_>>, w: &mut Writer<'_>) -> Result<(), EncodeError> {
    detail.map_or(Ok(()), |detail| detail.encode(w))
}

/// Writes an element that holds the fields of a service error.
fn encode_wrapped_error(
    tag: Tag,
    error: &ServiceError<'_>,
    w: &mut Writer<'_>,
) -> Result<(), EncodeError> {
    let start = w.mark();
    encode_service_error(error, w)?;
    w.wrap(tag, start)
}

/// Returns the element `tlv`, which the decoder does not decode. If it is constructed, its content
/// must be complete, as for [`undecoded`]. `parent` is the reader that returned `tlv`.
fn decode_raw<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>) -> Result<RawElement<'a>, DecodeError> {
    if tlv.tag.constructed {
        undecoded(tlv, parent)?;
    }
    Ok(RawElement::new(tlv.tag, tlv.content))
}

fn decode_pdu<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Pdu<'a>, DecodeError> {
    match tlv.tag {
        CONFIRMED_REQUEST => decode_confirmed_request(tlv, parent, ctx).map(Pdu::ConfirmedRequest),
        CONFIRMED_RESPONSE => {
            decode_confirmed_response(tlv, parent, ctx).map(Pdu::ConfirmedResponse)
        }
        CONFIRMED_ERROR => decode_confirmed_error(tlv, parent, ctx).map(Pdu::ConfirmedError),
        UNCONFIRMED => decode_unconfirmed(tlv, parent, ctx).map(Pdu::Unconfirmed),
        REJECT => decode_reject(tlv, parent, ctx).map(Pdu::Reject),
        CANCEL_REQUEST => u32_field(tlv).map(Pdu::CancelRequest),
        CANCEL_RESPONSE => u32_field(tlv).map(Pdu::CancelResponse),
        CANCEL_ERROR => decode_cancel_error(tlv, parent, ctx).map(Pdu::CancelError),
        INITIATE_REQUEST => decode_initiate(tlv, parent, ctx).map(Pdu::InitiateRequest),
        INITIATE_RESPONSE => decode_initiate(tlv, parent, ctx).map(Pdu::InitiateResponse),
        INITIATE_ERROR => decode_service_error(tlv, parent, ctx).map(Pdu::InitiateError),
        CONCLUDE_REQUEST => null_field(tlv).map(|()| Pdu::ConcludeRequest),
        CONCLUDE_RESPONSE => null_field(tlv).map(|()| Pdu::ConcludeResponse),
        CONCLUDE_ERROR => decode_service_error(tlv, parent, ctx).map(Pdu::ConcludeError),
        _ => Err(mms_error(DecodeErrorKind::UnknownPdu, tlv.offset)),
    }
}

fn decode_confirmed_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ConfirmedRequest<'a>, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    let invoke_id = u32_field(&read_required(&mut fields, tlv, INVOKE_ID)?)?;
    let modifiers = if fields.peek_tag()? == Some(SEQUENCE) {
        let modifiers = fields.read()?;
        Some(undecoded(&modifiers, &fields)?)
    } else {
        None
    };
    Ok(ConfirmedRequest {
        invoke_id,
        modifiers,
        service: decode_request(&read_next(&mut fields, tlv)?, &fields, ctx)?,
        detail: read_detail(&mut fields, ctx)?,
    })
}

fn decode_confirmed_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ConfirmedResponse<'a>, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    Ok(ConfirmedResponse {
        invoke_id: u32_field(&read_required(&mut fields, tlv, INVOKE_ID)?)?,
        service: decode_response(&read_next(&mut fields, tlv)?, &fields, ctx)?,
        detail: read_detail(&mut fields, ctx)?,
    })
}

fn decode_unconfirmed<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Unconfirmed<'a>, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    Ok(Unconfirmed {
        service: decode_unconfirmed_service(&read_next(&mut fields, tlv)?, &fields, ctx)?,
        detail: read_detail(&mut fields, ctx)?,
    })
}

/// Reads the elements after a service. If the first one is the detail, the function returns it.
/// Each other element is an unknown field.
fn read_detail<'a>(
    fields: &mut Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Option<RawElement<'a>>, DecodeError> {
    let is_detail = |tag: Tag| (tag.class, tag.number) == (Class::Context, DETAIL_NUMBER);
    let detail = if fields.peek_tag()?.is_some_and(is_detail) {
        let detail = fields.read()?;
        Some(decode_raw(&detail, fields)?)
    } else {
        None
    };
    skip_unknown_fields(fields, ctx)?;
    Ok(detail)
}

fn decode_confirmed_error<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ConfirmedError<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [invoke_id, position, error] = read_fields(&mut fields, &CONFIRMED_ERROR_FIELDS, ctx)?;
    let (invoke_id, error) = invoke_id.zip(error).ok_or(missing)?;
    Ok(ConfirmedError {
        invoke_id: u32_field(&invoke_id)?,
        modifier_position: position.as_ref().map(u32_field).transpose()?,
        error: decode_service_error(&error, &fields, ctx)?,
    })
}

fn decode_cancel_error<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<CancelError<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [invoke_id, error] = read_fields(&mut fields, &CANCEL_ERROR_FIELDS, ctx)?;
    let (invoke_id, error) = invoke_id.zip(error).ok_or(missing)?;
    Ok(CancelError {
        original_invoke_id: u32_field(&invoke_id)?,
        error: decode_service_error(&error, &fields, ctx)?,
    })
}

/// A function that decodes an element. It also gets the reader that returned the element.
type DecodeItem<'a, T> =
    fn(&Tlv<'a>, &Reader<'a, '_>, &mut DecodeCtx<'_>) -> Result<T, DecodeError>;

const fn mms_error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Mms,
        offset,
    }
}

/// The layout of a sequence whose fields the decoder reads in this order. It skips no field that
/// the definition has.
const fn layout<const N: usize>(read: [Tag; N]) -> Layout<N> {
    Layout {
        layer: Layer::Mms,
        read,
        skip: &[],
        ordered: true,
        unknown: Unknown::Tolerate,
    }
}

/// Decodes the only element of the input, with a budget of its own. Octets after the element are an
/// error.
fn decode_only<'a, T>(
    input: &'a [u8],
    ctx: &mut DecodeCtx<'_>,
    decode: DecodeItem<'a, T>,
) -> Result<T, DecodeError> {
    let budget = Budget::new(ctx.limits);
    let mut reader = Reader::new(input, &budget);
    let tlv = reader.read()?;
    let value = decode(&tlv, &reader, ctx)?;
    if !reader.is_empty() {
        return Err(mms_error(DecodeErrorKind::InvalidLength, reader.offset()));
    }
    Ok(value)
}

/// Decodes a field with a signed integer. The caller examines the tag.
fn integer_field(tlv: &Tlv<'_>) -> Result<i64, DecodeError> {
    decode_integer(tlv.content).map_err(|kind| mms_error(kind, tlv.offset))
}

/// Decodes a field with an integer that cannot be negative. The caller examines the tag.
fn unsigned_field(tlv: &Tlv<'_>) -> Result<u64, DecodeError> {
    decode_unsigned(tlv.content).map_err(|kind| mms_error(kind, tlv.offset))
}

/// Decodes a field with an unsigned integer that has at most 32 bits, for example an invoke ID. The
/// caller examines the tag.
fn u32_field(tlv: &Tlv<'_>) -> Result<u32, DecodeError> {
    u32::try_from(unsigned_field(tlv)?)
        .map_err(|_| mms_error(DecodeErrorKind::InvalidValue, tlv.offset))
}

/// Decodes a field with a boolean. The caller examines the tag.
fn bool_field(tlv: &Tlv<'_>) -> Result<bool, DecodeError> {
    decode_bool(tlv.content).map_err(|kind| mms_error(kind, tlv.offset))
}

/// Decodes a field with a boolean, which is `false` if the field is absent. The caller examines the
/// tag.
fn flag_field(field: Option<Tlv<'_>>) -> Result<bool, DecodeError> {
    field.map_or(Ok(false), |field| bool_field(&field))
}

/// Decodes a field that has no content. The caller examines the tag.
fn null_field(tlv: &Tlv<'_>) -> Result<(), DecodeError> {
    decode_null(tlv.content).map_err(|kind| mms_error(kind, tlv.offset))
}

/// Decodes the content of a null element, which has no octet.
const fn decode_null(content: &[u8]) -> Result<(), DecodeErrorKind> {
    if content.is_empty() {
        Ok(())
    } else {
        Err(DecodeErrorKind::InvalidLength)
    }
}

/// Returns the element inside `tlv`, which has an explicit tag, and the reader of that element.
/// There must be exactly one. `parent` is the reader that returned `tlv`.
fn only_element<'a, 'b>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, 'b>,
) -> Result<(Tlv<'a>, Reader<'a, 'b>), DecodeError> {
    let mut content = parent.enter(tlv)?;
    let element = read_next(&mut content, tlv)?;
    if !content.is_empty() {
        return Err(mms_error(DecodeErrorKind::InvalidValue, tlv.offset));
    }
    Ok((element, content))
}

/// Returns the content of `tlv`, which the decoder does not decode. The content must be a series of
/// complete elements, and each constructed one must hold such a series too.
///
/// The recursion is not deeper than `parent` permits, because each call reads one level deeper.
fn undecoded<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>) -> Result<&'a [u8], DecodeError> {
    let mut elements = parent.enter(tlv)?;
    while !elements.is_empty() {
        let element = elements.read()?;
        if element.tag.constructed {
            undecoded(&element, &elements)?;
        }
    }
    Ok(tlv.content)
}

/// Reads the next field of a positional sequence. The field must exist. `parent` is the element of
/// the sequence.
fn read_next<'a>(fields: &mut Reader<'a, '_>, parent: &Tlv<'a>) -> Result<Tlv<'a>, DecodeError> {
    if fields.is_empty() {
        return Err(mms_error(DecodeErrorKind::InvalidValue, parent.offset));
    }
    fields.read()
}

/// Does the same as [`read_next`]. The field must also have this tag.
fn read_required<'a>(
    fields: &mut Reader<'a, '_>,
    parent: &Tlv<'a>,
    tag: Tag,
) -> Result<Tlv<'a>, DecodeError> {
    let field = read_next(fields, parent)?;
    if field.tag != tag {
        return Err(mms_error(DecodeErrorKind::InvalidTag, field.offset));
    }
    Ok(field)
}

/// Handles each element that is left in a positional sequence as an unknown field.
fn skip_unknown_fields(
    fields: &mut Reader<'_, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<(), DecodeError> {
    while !fields.is_empty() {
        let field = fields.read()?;
        skip_unknown_field(&field, ctx)?;
    }
    Ok(())
}

/// Handles this element as an unknown field.
fn skip_unknown_field(field: &Tlv<'_>, ctx: &mut DecodeCtx<'_>) -> Result<(), DecodeError> {
    let deviation = Deviation::UnknownField {
        layer: Layer::Mms,
        tag: field.tag.number,
    };
    ctx.tolerate(deviation, Layer::Mms, field.offset)
}

/// Examines and counts the items of a view. If a decoder already examined them, the function only
/// counts them.
fn count_items<'a, T>(
    mut items: Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
    decode: DecodeItem<'a, T>,
) -> Result<usize, DecodeError> {
    let mut len = 0_usize;
    while !items.is_empty() {
        let item = items.read()?;
        if !ctx.examined {
            decode(&item, &items, ctx)?;
        }
        len = len.saturating_add(1);
    }
    Ok(len)
}

/// Decodes the items of a view, which a decoder already examined. `content` holds the items.
///
/// Each item has its own budget, with the largest limits. An item that passed the limits of the
/// first decoder therefore passes again. The function only counts the items of a view inside an
/// item, and it does not decode a type inside an item.
fn decoded_items<'a, T>(
    content: &'a [u8],
    decode: DecodeItem<'a, T>,
) -> impl Iterator<Item = T> + use<'a, T> {
    let mut rest = content;
    iter::from_fn(move || {
        let budget = Budget::new(&LARGEST_LIMITS);
        let mut items = Reader::new(rest, &budget);
        let item = items.read().ok()?;
        rest = rest.get(items.offset()..)?;
        let mut sink = Discard;
        let mut ctx = DecodeCtx::new(Mode::Tolerant, &LARGEST_LIMITS, &mut sink);
        ctx.examined = true;
        decode(&item, &items, &mut ctx).ok()
    })
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::testutil::{
        LIMITS, MODES, arb_access_request, arb_access_response, arb_error, arb_event, arb_initiate,
        arb_object_request, arb_object_response, arb_part, arb_reject, arb_report, arb_static,
        assert_all_or_none, assert_ber_limits, assert_decodes_again, assert_deviations,
        assert_not_longer, ber_error, check_modes, element, for_each_change, run, strict,
        tags_except, unknown_fields, written,
    };
    use super::*;
    use crate::ber::BitString;
    use crate::testdata::{DATA_MMS, INITIATE_REQUEST, INITIATE_RESPONSE, hex};

    type Outcome<'a> = Result<Pdu<'a>, DecodeError>;

    /// The element `83 00`. The codec does not decode the service rename, which has the number 3.
    const RENAME: RawElement<'static> = RawElement {
        tag: Tag::context(3),
        content: &[],
    };

    /// The PDU `A0 05 02 01 07 83 00`.
    const REQUEST: ConfirmedRequest<'static> = ConfirmedRequest {
        invoke_id: 7,
        modifiers: None,
        service: Request::Other(RENAME),
        detail: None,
    };

    /// The PDU `A1 05 02 01 07 83 00`.
    const RESPONSE: ConfirmedResponse<'static> = ConfirmedResponse {
        invoke_id: 7,
        service: Response::Other(RENAME),
        detail: None,
    };

    /// The PDU `A2 0A 80 01 07 A2 05 A0 03 87 01 02`.
    const ERROR: ConfirmedError<'static> = ConfirmedError {
        invoke_id: 7,
        modifier_position: None,
        error: ServiceError::new(7, 2),
    };

    /// The PDU `A7 0A 80 01 07 A1 05 A0 03 8A 01 01`.
    const CANCEL_ERROR: CancelError<'static> = CancelError {
        original_invoke_id: 7,
        error: ServiceError::new(10, 1),
    };

    fn wrong(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(mms_error(kind, offset))
    }

    /// Returns a constructed element with this context tag.
    const fn raw(number: u32, content: &[u8]) -> RawElement<'_> {
        RawElement {
            tag: Tag::context(number).constructed(),
            content,
        }
    }

    /// Returns one PDU of each type, with its octets and its name, in the order of the table of
    /// note 02, section 2.1.
    fn pdus() -> [(&'static [u8], &'static str, Pdu<'static>); 14] {
        let bits = |unused_bits, bytes| BitString { unused_bits, bytes };
        let initiate = Initiate::new(5, 6, 1, bits(5, &[0x40]), bits(3, &[0x08]));
        let response = ConfirmedResponse {
            service: Response::Other(raw(3, &hex!("800141"))),
            ..RESPONSE
        };
        let status = Unconfirmed {
            service: UnconfirmedService::Other(raw(1, &[])),
            detail: None,
        };
        let reject = Reject {
            original_invoke_id: Some(5),
            ..Reject::new(1, 1)
        };
        [
            (
                &hex!("a0050201078300"),
                "confirmed-request",
                Pdu::ConfirmedRequest(REQUEST),
            ),
            (
                &hex!("a108020107a303800141"),
                "confirmed-response",
                Pdu::ConfirmedResponse(response),
            ),
            (
                &hex!("a20a800107a205a003870102"),
                "confirmed-error",
                Pdu::ConfirmedError(ERROR),
            ),
            (&hex!("a302a100"), "unconfirmed", Pdu::Unconfirmed(status)),
            (&hex!("a406800105810101"), "reject", Pdu::Reject(reject)),
            (&hex!("850107"), "cancel-request", Pdu::CancelRequest(7)),
            (&hex!("860107"), "cancel-response", Pdu::CancelResponse(7)),
            (
                &hex!("a70a800107a105a0038a0101"),
                "cancel-error",
                Pdu::CancelError(CANCEL_ERROR),
            ),
            (
                &hex!("a813810105820106a40b8001018102054082020308"),
                "initiate-request",
                Pdu::InitiateRequest(initiate),
            ),
            (
                &hex!("a913810105820106a40b8001018102054082020308"),
                "initiate-response",
                Pdu::InitiateResponse(initiate),
            ),
            (
                &hex!("aa05a003880100"),
                "initiate-error",
                Pdu::InitiateError(ServiceError::new(8, 0)),
            ),
            (&hex!("8b00"), "conclude-request", Pdu::ConcludeRequest),
            (&hex!("8c00"), "conclude-response", Pdu::ConcludeResponse),
            (
                &hex!("ad05a003890101"),
                "conclude-error",
                Pdu::ConcludeError(ServiceError::new(9, 1)),
            ),
        ]
    }

    /// Returns PDUs with optional fields, with the largest numbers, and with a service number that
    /// needs a longer tag.
    fn larger_pdus() -> [(&'static [u8], Pdu<'static>); 8] {
        [
            (
                &hex!("a0120201073005a1038001058300bf4f03800109"),
                Pdu::ConfirmedRequest(ConfirmedRequest {
                    modifiers: Some(&hex!("a103800105")),
                    detail: Some(raw(79, &hex!("800109"))),
                    ..REQUEST
                }),
            ),
            (
                &hex!("a009020500ffffffff8300"),
                Pdu::ConfirmedRequest(ConfirmedRequest {
                    invoke_id: u32::MAX,
                    ..REQUEST
                }),
            ),
            (
                &hex!("a009020107bf4803800105"),
                Pdu::ConfirmedRequest(ConfirmedRequest {
                    service: Request::Other(raw(72, &hex!("800105"))),
                    ..REQUEST
                }),
            ),
            (
                &hex!("a10d020500ffffffff83009f4f01ff"),
                Pdu::ConfirmedResponse(ConfirmedResponse {
                    invoke_id: u32::MAX,
                    detail: Some(RawElement {
                        tag: Tag::context(79),
                        content: &[0xFF],
                    }),
                    ..RESPONSE
                }),
            ),
            (
                &hex!("a308a103800105bf4f00"),
                Pdu::Unconfirmed(Unconfirmed {
                    service: UnconfirmedService::Other(raw(1, &hex!("800105"))),
                    detail: Some(raw(79, &[])),
                }),
            ),
            (
                &hex!("a215800500ffffffff810500ffffffffa205a003870102"),
                Pdu::ConfirmedError(ConfirmedError {
                    invoke_id: u32::MAX,
                    modifier_position: Some(u32::MAX),
                    ..ERROR
                }),
            ),
            (
                &hex!("a20d800107810100a205a003870102"),
                Pdu::ConfirmedError(ConfirmedError {
                    modifier_position: Some(0),
                    ..ERROR
                }),
            ),
            (
                &hex!("a70e800500ffffffffa105a0038a0101"),
                Pdu::CancelError(CancelError {
                    original_invoke_id: u32::MAX,
                    ..CANCEL_ERROR
                }),
            ),
        ]
    }

    #[test]
    fn decodes_the_confirmed_request_of_the_reference_capture() {
        let Pdu::ConfirmedRequest(request) = strict(DATA_MMS).unwrap() else {
            panic!("not a request")
        };
        assert_eq!(
            (request.invoke_id, request.modifiers, request.detail),
            (4431, None, None)
        );
        assert_eq!(request.service, Request::Identify);
        assert_eq!(request.service.number(), 2);
    }

    #[test]
    fn decodes_each_small_pdu() {
        assert_eq!(strict(&hex!("8b00")), Ok(Pdu::ConcludeRequest));
        assert_eq!(strict(&hex!("8c00")), Ok(Pdu::ConcludeResponse));
        assert_eq!(strict(&hex!("850107")), Ok(Pdu::CancelRequest(7)));
        assert_eq!(strict(&hex!("860107")), Ok(Pdu::CancelResponse(7)));
        let Pdu::ConfirmedError(error) = strict(&hex!("a20a800107a205a003870102")).unwrap() else {
            panic!("not a confirmed error")
        };
        assert_eq!(
            (
                error.invoke_id,
                error.modifier_position,
                error.error.class,
                error.error.code
            ),
            (7, None, 7, 2)
        );
        let Pdu::CancelError(error) = strict(&hex!("a70a800107a105a0038a0101")).unwrap() else {
            panic!("not a cancel error")
        };
        assert_eq!(
            (error.original_invoke_id, error.error.class_name()),
            (7, Some("cancel"))
        );
        let Pdu::InitiateError(error) = strict(&hex!("aa05a003880100")).unwrap() else {
            panic!("not an initiate error")
        };
        assert_eq!(
            (error.class_name(), error.code_name()),
            (Some("initiate"), Some("other"))
        );
        let Pdu::ConcludeError(error) = strict(&hex!("ad05a003890101")).unwrap() else {
            panic!("not a conclude error")
        };
        assert_eq!(error.code_name(), Some("further-communication-required"));
    }

    #[test]
    fn decodes_the_initiate_pdus_of_the_reference_capture() {
        let Pdu::InitiateRequest(request) = strict(INITIATE_REQUEST).unwrap() else {
            panic!("not an initiate request")
        };
        assert_eq!(
            (request.local_detail, request.nesting_level, request.version),
            (Some(32_000), Some(4), 1)
        );
        // The two PDUs differ only in their type.
        assert_eq!(
            strict(INITIATE_RESPONSE),
            Ok(Pdu::InitiateResponse(request))
        );
        for octets in [DATA_MMS, INITIATE_REQUEST, INITIATE_RESPONSE] {
            let pdu = strict(octets).unwrap();
            assert_eq!(written(|w| pdu.encode(w)), octets);
        }
    }

    #[test]
    fn decodes_each_type_of_pdu() {
        let pdus = pdus().map(|(octets, _, pdu)| (octets, pdu));
        for (octets, pdu) in pdus.into_iter().chain(larger_pdus()) {
            assert_eq!(strict(octets), Ok(pdu));
            assert_eq!(written(|w| pdu.encode(w)), octets);
        }
    }

    #[test]
    fn names_each_pdu() {
        for (octets, name, pdu) in pdus() {
            assert_eq!(pdu.name(), name);
            assert_eq!(strict(octets).unwrap().name(), name);
        }
    }

    #[test]
    fn a_request_keeps_its_modifiers_and_its_detail() {
        let (modifiers, detail) = (hex!("a103800105"), hex!("800109"));
        let list = element(0x30, &modifiers);
        let field = [&hex!("bf4f03")[..], &detail].concat();
        let with_modifiers = ConfirmedRequest {
            modifiers: Some(&modifiers),
            ..REQUEST
        };
        let with_detail = ConfirmedRequest {
            detail: Some(raw(79, &detail)),
            ..REQUEST
        };
        let with_both = ConfirmedRequest {
            modifiers: Some(&modifiers),
            ..with_detail
        };
        for (list, field, request) in [
            (&list[..], &field[..], with_both),
            (&list, &[], with_modifiers),
            (&[], &field, with_detail),
        ] {
            let content = [&hex!("020107")[..], list, &hex!("8300"), field].concat();
            let octets = element(0xA0, &content);
            let pdu = Pdu::ConfirmedRequest(request);
            assert_eq!(strict(&octets), Ok(pdu));
            assert_eq!(written(|w| pdu.encode(w)), octets);
        }
    }

    #[test]
    fn a_part_that_is_not_decoded_must_be_complete() {
        // The content of the list of modifiers starts at the offset 7.
        let input = |part: &[u8]| {
            let list = element(0x30, part);
            element(0xA0, &[&hex!("020107")[..], &list, &hex!("8300")].concat())
        };
        for part in [
            &[][..],
            &hex!("a000"),
            &hex!("a003800105a100"),
            &hex!("a1808001050000"),
        ] {
            let request = ConfirmedRequest {
                modifiers: Some(part),
                ..REQUEST
            };
            assert_eq!(strict(&input(part)), Ok(Pdu::ConfirmedRequest(request)));
        }
        let truncated = DecodeErrorKind::Truncated;
        for (part, kind, offset) in [
            (&hex!("a00380")[..], truncated, 7),
            (&hex!("a0008001"), truncated, 9),
            (&hex!("a0028001"), truncated, 9),
            (&hex!("a0020000"), DecodeErrorKind::InvalidTag, 9),
        ] {
            let expected = Err(ber_error(kind, offset));
            assert_eq!(strict(&input(part)), expected, "{part:02X?}");
        }
        // The elements of the part count for the limits. The second one is at the level 4.
        let input = input(&hex!("a102a100"));
        for mode in MODES {
            let limits = LIMITS.with_max_ber_elements(6).with_max_ber_depth(4);
            assert!(run(decode, mode, &limits, &input).0.is_ok());
            let limits = LIMITS.with_max_ber_elements(4);
            let expected = Err(ber_error(DecodeErrorKind::ElementLimit, 9));
            assert_eq!(run(decode, mode, &limits, &input).0, expected);
            let limits = LIMITS.with_max_ber_depth(3);
            let expected = Err(ber_error(DecodeErrorKind::DepthExceeded, 9));
            assert_eq!(run(decode, mode, &limits, &input).0, expected);
        }
    }

    #[test]
    fn a_constructed_service_or_detail_must_be_complete() {
        for (input, offset) in [
            // A service, in each of the three PDUs. The last one ends too early one level deeper.
            (&hex!("a007020107a3028005")[..], 7),
            (&hex!("a107020107a3028005"), 7),
            (&hex!("a304a1028005"), 4),
            (&hex!("a306a104a1028005"), 6),
            // A detail, in each of the three PDUs.
            (&hex!("a00a0201078300bf4f028005"), 10),
            (&hex!("a10a0201078300bf4f028005"), 10),
            (&hex!("a307a100bf4f028005"), 7),
        ] {
            let expected = Err(ber_error(DecodeErrorKind::Truncated, offset));
            assert_eq!(strict(input), expected, "{input:02X?}");
        }
        // The elements inside count for the limits of the caller. The last one is the deepest one.
        for (input, elements, last) in [
            (&hex!("a007020107a302a100")[..], 4, 7),
            (&hex!("a107020107a302a100"), 4, 7),
            (&hex!("a304a102a100"), 3, 4),
            (&hex!("a307a100bf4f02a100"), 4, 7),
        ] {
            assert_ber_limits(decode, input, (elements, 3), last);
        }
    }

    #[test]
    fn a_primitive_service_or_detail_can_have_any_content() {
        for content in [
            &[][..],
            &hex!("00"),
            &hex!("8005"),
            &hex!("a1ff"),
            &[0xFF; 200],
        ] {
            let detail = [&[0x9F], &element(0x4F, content)[..]].concat();
            let octets = element(0xA3, &[element(0x81, content), detail].concat());
            let primitive = |number| RawElement {
                tag: Tag::context(number),
                content,
            };
            let pdu = Pdu::Unconfirmed(Unconfirmed {
                service: UnconfirmedService::Other(primitive(1)),
                detail: Some(primitive(79)),
            });
            assert_eq!(strict(&octets), Ok(pdu));
            assert_eq!(written(|w| pdu.encode(w)), octets);
        }
    }

    #[test]
    fn each_element_with_a_context_tag_can_be_a_service() {
        for number in [0, 3, 10, 30, 31, 77, 78, 79, 80, 128, u32::MAX] {
            let primitive = Tag::context(number);
            for (tag, content) in [
                (primitive, &[][..]),
                (primitive, &hex!("8005")),
                (primitive.constructed(), &[]),
                (primitive.constructed(), &hex!("800105")),
            ] {
                let service = RawElement { tag, content };
                let encoded = written(|w| w.octets(tag, content));
                let confirmed = [&hex!("020107")[..], &encoded].concat();

                let octets = element(0xA0, &confirmed);
                let Ok(Pdu::ConfirmedRequest(pdu)) = strict(&octets) else {
                    panic!("not a request: {octets:02X?}")
                };
                assert_eq!(pdu.service, Request::Other(service));
                assert_eq!((pdu.service.number(), pdu.detail), (number, None));
                assert_eq!(written(|w| Pdu::ConfirmedRequest(pdu).encode(w)), octets);

                let octets = element(0xA1, &confirmed);
                let Ok(Pdu::ConfirmedResponse(pdu)) = strict(&octets) else {
                    panic!("not a response: {octets:02X?}")
                };
                assert_eq!(pdu.service, Response::Other(service));
                assert_eq!((pdu.service.number(), pdu.detail), (number, None));
                assert_eq!(written(|w| Pdu::ConfirmedResponse(pdu).encode(w)), octets);

                // The unconfirmed service 0 is the information report.
                if number == 0 {
                    continue;
                }
                let octets = element(0xA3, &encoded);
                let Ok(Pdu::Unconfirmed(pdu)) = strict(&octets) else {
                    panic!("not unconfirmed: {octets:02X?}")
                };
                assert_eq!(pdu.service, UnconfirmedService::Other(service));
                assert_eq!((pdu.service.number(), pdu.detail), (number, None));
                assert_eq!(written(|w| Pdu::Unconfirmed(pdu).encode(w)), octets);
            }
        }
        // The octets `8B 00` are a conclude request only at the top level.
        let Pdu::ConfirmedResponse(pdu) = strict(&hex!("a1050201078b00")).unwrap() else {
            panic!("not a response")
        };
        assert_eq!(pdu.service.number(), 11);
    }

    #[test]
    fn an_unknown_pdu_type_is_an_error() {
        let unknown = DecodeErrorKind::UnknownPdu;
        let known = pdus().map(|(octets, ..)| octets[0]);
        for tag in tags_except(&known) {
            assert_eq!(strict(&[tag, 0x00]), wrong(unknown, 0), "{tag:#04X}");
        }
        // The type comes before the octets after the PDU.
        assert_eq!(strict(&hex!("8d008b00")), wrong(unknown, 0));
        // The numbers 31 and 160, which have the long form.
        assert_eq!(strict(&hex!("bf1f00")), wrong(unknown, 0));
        assert_eq!(strict(&hex!("9f812000")), wrong(unknown, 0));
        // The universal tag 0, and no octet at all.
        let invalid = Err(ber_error(DecodeErrorKind::InvalidTag, 0));
        assert_eq!(strict(&hex!("0000")), invalid);
        let truncated = Err(ber_error(DecodeErrorKind::Truncated, 0));
        assert_eq!(strict(&[]), truncated);
    }

    #[test]
    fn an_invoke_id_outside_32_bits_is_an_error() {
        assert_eq!(strict(&hex!("850100")), Ok(Pdu::CancelRequest(0)));
        assert_eq!(
            strict(&hex!("860500ffffffff")),
            Ok(Pdu::CancelResponse(u32::MAX))
        );
        let (service, error, cancel) =
            (hex!("8300"), hex!("a205a003870102"), hex!("a105a0038a0101"));
        // The tag of the PDU, the octets in front of the integer, its tag, and the octets after it.
        // The last row has the modifier position, which has the same range.
        let rows: [(u8, &[u8], u8, &[u8]); 5] = [
            (0xA0, &[], 0x02, &service),
            (0xA1, &[], 0x02, &service),
            (0xA2, &[], 0x80, &error),
            (0xA7, &[], 0x80, &cancel),
            (0xA2, &hex!("800107"), 0x81, &error),
        ];
        // The last one has nine octets, and seven of them are not necessary.
        let valid = [
            &hex!("00")[..],
            &hex!("7f"),
            &hex!("00ffffffff"),
            &hex!("000000000000000080"),
        ];
        // No octet, a negative number, 33 bits, 64 bits, and too many octets.
        let not_valid = [
            &[][..],
            &hex!("ff"),
            &hex!("80000000"),
            &hex!("0100000000"),
            &hex!("00ffffffffffffffff"),
            &hex!("00000000000000000007"),
        ];
        for (tag, before, integer, after) in rows {
            let pdu = |id: &[u8]| element(tag, &[before, &element(integer, id), after].concat());
            for id in valid {
                assert!(strict(&pdu(id)).is_ok(), "{tag:#04X}, {id:02X?}");
            }
            // The integer starts where a PDU with only the octets in front of it ends.
            let expected = wrong(DecodeErrorKind::InvalidValue, element(tag, before).len());
            for id in not_valid {
                assert_eq!(strict(&pdu(id)), expected, "{tag:#04X}, {id:02X?}");
            }
        }
        for tag in [0x85, 0x86] {
            for id in not_valid {
                let expected = wrong(DecodeErrorKind::InvalidValue, 0);
                assert_eq!(strict(&element(tag, id)), expected, "{tag:#04X}, {id:02X?}");
            }
        }
    }

    #[test]
    fn octets_after_the_pdu_are_an_error() {
        for (octets, ..) in pdus() {
            for rest in [&hex!("8b00")[..], &[0x00], &[0xFF]] {
                let expected = wrong(DecodeErrorKind::InvalidLength, octets.len());
                assert_eq!(strict(&[octets, rest].concat()), expected);
            }
        }
    }

    #[test]
    fn a_conclude_with_content_is_an_error() {
        for input in [&hex!("8b0100")[..], &hex!("8c0100"), &hex!("8b020500")] {
            assert_eq!(strict(input), wrong(DecodeErrorKind::InvalidLength, 0));
        }
    }

    #[test]
    fn a_tag_that_is_not_permitted_is_an_error() {
        let tag = DecodeErrorKind::InvalidTag;
        // The first element is not an invoke ID.
        for first in tags_except(&[0x02]) {
            for pdu in [0xA0, 0xA1] {
                let input = [pdu, 0x04, first, 0x00, 0x83, 0x00];
                assert_eq!(strict(&input), wrong(tag, 2), "{input:02X?}");
            }
        }
        // The element at the place of the service has no context tag.
        let context: Vec<_> = (0x80..=0xBF).collect();
        for service in tags_except(&context) {
            let input = [0xA1, 0x05, 0x02, 0x01, 0x07, service, 0x00];
            assert_eq!(strict(&input), wrong(tag, 5), "{input:02X?}");
            let input = [0xA3, 0x02, service, 0x00];
            assert_eq!(strict(&input), wrong(tag, 2), "{input:02X?}");
            // A request can have one list of modifiers in front of its service.
            let input = [0xA0, 0x07, 0x02, 0x01, 0x07, 0x30, 0x00, service, 0x00];
            assert_eq!(strict(&input), wrong(tag, 7), "{input:02X?}");
            if service != 0x30 {
                let input = [0xA0, 0x05, 0x02, 0x01, 0x07, service, 0x00];
                assert_eq!(strict(&input), wrong(tag, 5), "{input:02X?}");
            }
        }
        // The number 79 in the application class.
        assert_eq!(strict(&hex!("a3035f4f00")), wrong(tag, 2));
        // The fields of a confirmed error and of a cancel error in the other form.
        for (input, offset) in [
            (&hex!("a209a000a205a003870102")[..], 2),
            (&hex!("a20c800107a100a205a003870102"), 5),
            (&hex!("a2058001078200"), 5),
            (&hex!("a709a000a105a0038a0101"), 2),
            (&hex!("a7058001078100"), 5),
        ] {
            assert_eq!(strict(input), wrong(tag, offset), "{input:02X?}");
        }
    }

    #[test]
    fn an_unknown_field_follows_the_two_modes() {
        let request = Pdu::ConfirmedRequest(REQUEST);
        let response = Pdu::ConfirmedResponse(RESPONSE);
        let unconfirmed = Pdu::Unconfirmed(Unconfirmed {
            service: UnconfirmedService::Other(raw(1, &[])),
            detail: None,
        });
        let with_detail = Pdu::ConfirmedRequest(ConfirmedRequest {
            detail: Some(raw(79, &[])),
            ..REQUEST
        });
        for (input, deviations, expected) in [
            (&hex!("a00702010783000500")[..], &[(5, 7)][..], request),
            // A second service, and a list of modifiers.
            (&hex!("a009020107830082003000"), &[(2, 7), (16, 9)], request),
            // A detail after an unknown field, and a second detail.
            (
                &hex!("a00a02010783000500bf4f00"),
                &[(5, 7), (79, 9)],
                request,
            ),
            (
                &hex!("a00b0201078300bf4f009f4f00"),
                &[(79, 10)],
                with_detail,
            ),
            (&hex!("a10702010783000500"), &[(5, 7)], response),
            // The number 79 in the application class.
            (&hex!("a10802010783005f4f00"), &[(79, 7)], response),
            (&hex!("a304a1000500"), &[(5, 4)], unconfirmed),
            (
                &hex!("a20e0500800107a205a0038701028300"),
                &[(5, 2), (3, 14)],
                Pdu::ConfirmedError(ERROR),
            ),
            (
                &hex!("a70c800107a105a0038a01018200"),
                &[(2, 12)],
                Pdu::CancelError(CANCEL_ERROR),
            ),
        ] {
            assert_deviations(decode, input, &unknown_fields(deviations), &Ok(expected));
        }
    }

    #[test]
    fn a_field_in_the_wrong_order_follows_the_two_modes() {
        let order = Deviation::FieldOrder { layer: Layer::Mms };
        let with_position = ConfirmedError {
            modifier_position: Some(1),
            ..ERROR
        };
        let repeated = |offset| wrong(DecodeErrorKind::InvalidValue, offset);
        for (input, offset, expected) in [
            (
                &hex!("a20aa205a003870102800107")[..],
                9,
                Ok(Pdu::ConfirmedError(ERROR)),
            ),
            (
                &hex!("a20d800107a205a003870102810101"),
                12,
                Ok(Pdu::ConfirmedError(with_position)),
            ),
            (
                &hex!("a70aa105a0038a0101800107"),
                9,
                Ok(Pdu::CancelError(CANCEL_ERROR)),
            ),
            // A field that occurs two times.
            (&hex!("a20d800107800107a205a003870102"), 5, repeated(5)),
            (&hex!("a70d800107800107a105a0038a0101"), 5, repeated(5)),
        ] {
            assert_deviations(decode, input, &[(order, offset)], &expected);
        }
    }

    #[test]
    fn a_missing_field_is_an_error() {
        for (input, offset) in [
            // A confirmed request without its invoke ID and its service, and without its service.
            (&hex!("a000")[..], 0),
            (&hex!("a0800000"), 0),
            (&hex!("a003020107"), 0),
            (&hex!("a0050201073000"), 0),
            (&hex!("a100"), 0),
            (&hex!("a103020107"), 0),
            (&hex!("a300"), 0),
            (&hex!("a3800000"), 0),
            // A confirmed error and a cancel error, each one with no field, and with one field.
            (&hex!("a200"), 0),
            (&hex!("a206800107810101"), 0),
            (&hex!("a207a205a003870102"), 0),
            (&hex!("a700"), 0),
            (&hex!("a703800107"), 0),
            (&hex!("a707a105a0038a0101"), 0),
            // A service error with no class.
            (&hex!("a205800107a200"), 5),
            (&hex!("a705800107a100"), 5),
            (&hex!("aa00"), 0),
            (&hex!("ad00"), 0),
        ] {
            let expected = wrong(DecodeErrorKind::InvalidValue, offset);
            assert_eq!(strict(input), expected, "{input:02X?}");
        }
    }

    #[test]
    fn accepts_the_encodings_of_real_peers() {
        // Indefinite lengths, integers that are not in their shortest form, and a long length.
        let input = hex!("a080020200073080a0000000a3808001050000bf4f8000000000");
        let request = ConfirmedRequest {
            invoke_id: 7,
            modifiers: Some(&hex!("a000")),
            service: Request::Other(raw(3, &hex!("800105"))),
            detail: Some(raw(79, &[])),
        };
        assert_eq!(strict(&input), Ok(Pdu::ConfirmedRequest(request)));
        let input = hex!("a28080020007a280a080870102000000000000");
        assert_eq!(strict(&input), Ok(Pdu::ConfirmedError(ERROR)));
        assert_eq!(strict(&hex!("8b8100")), Ok(Pdu::ConcludeRequest));
    }

    #[test]
    fn a_pdu_has_the_ber_limits_of_the_caller() {
        // The code of a confirmed error is the fifth element, and it is at the level 4.
        assert_ber_limits(decode, &hex!("a20a800107a205a003870102"), (5, 4), 9);
    }

    #[test]
    fn a_new_pdu_has_no_optional_field() {
        let element = RawElement::new(Tag::context(3), &[]);
        assert_eq!(element, RENAME);
        let request = ConfirmedRequest::new(7, Request::Other(element));
        assert_eq!(request, REQUEST);
        let response = ConfirmedResponse::new(7, Response::Other(element));
        assert_eq!(response, RESPONSE);
        let service = UnconfirmedService::Other(element);
        let expected = Unconfirmed {
            service,
            detail: None,
        };
        assert_eq!(Unconfirmed::new(service), expected);
        assert_eq!(ConfirmedError::new(7, ERROR.error), ERROR);
        assert_eq!(CancelError::new(7, CANCEL_ERROR.error), CANCEL_ERROR);
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        let pdus = pdus().map(|(_, _, pdu)| pdu).into_iter();
        for pdu in pdus.chain(larger_pdus().map(|(_, pdu)| pdu)) {
            assert_all_or_none(|w| pdu.encode(w));
        }
    }

    #[test]
    fn a_value_that_has_no_encoding_adds_no_octets() {
        // The class 13, the category 12, and the universal tag 0 do not exist.
        let error = ServiceError::new(13, 0);
        let element = RawElement::new(Tag::universal(0), &[]);
        for pdu in [
            Pdu::ConfirmedRequest(ConfirmedRequest {
                service: Request::Other(element),
                detail: Some(raw(79, &[])),
                ..REQUEST
            }),
            Pdu::ConfirmedResponse(ConfirmedResponse {
                detail: Some(element),
                ..RESPONSE
            }),
            Pdu::ConfirmedError(ConfirmedError::new(7, error)),
            Pdu::Unconfirmed(Unconfirmed::new(UnconfirmedService::Other(element))),
            Pdu::Reject(Reject::new(12, 0)),
            Pdu::CancelError(CancelError::new(7, error)),
            Pdu::InitiateError(error),
            Pdu::ConcludeError(error),
        ] {
            let mut buf = [0; 64];
            let mut w = Writer::new(&mut buf);
            w.prepend(&[0xAA]).unwrap();
            assert_eq!(pdu.encode(&mut w), Err(EncodeError::InvalidValue));
            assert_eq!(w.as_bytes(), [0xAA], "{pdu:?}");
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        if let Some(pdu) = check_modes(decode, input) {
            let octets = written(|w| pdu.encode(w));
            assert_not_longer(&pdu, &octets, input);
            let (result, deviations) = run(decode, Mode::Tolerant, &LIMITS, &octets);
            assert_eq!(result, Ok(pdu));
            // A name that is not standard and an unknown field in a list stay in the PDU.
            assert!(deviations.is_empty() || has_names(&pdu), "{octets:02X?}");
        }
    }

    /// Returns `true` if the PDU has a service with the names of objects.
    fn has_names(pdu: &Pdu<'_>) -> bool {
        match pdu {
            Pdu::ConfirmedRequest(pdu) => {
                !matches!(pdu.service, Request::Identify | Request::Other(_))
            }
            Pdu::ConfirmedResponse(pdu) => !matches!(
                pdu.service,
                Response::Identify(_)
                    | Response::Write(_)
                    | Response::DefineNamedVariableList
                    | Response::DeleteNamedVariableList(_)
                    | Response::Other(_)
            ),
            Pdu::Unconfirmed(pdu) => !matches!(pdu.service, UnconfirmedService::Other(_)),
            _ => false,
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        let pdus = pdus().map(|(octets, ..)| octets).into_iter();
        let others = [
            DATA_MMS,
            INITIATE_REQUEST,
            INITIATE_RESPONSE,
            &hex!("a080020200073080a0000000a3808001050000bf4f8000000000"),
            &hex!("a00b0201078300bf4f009f4f00"),
        ];
        let vectors = pdus.chain(larger_pdus().map(|(octets, _)| octets));
        for vector in vectors.chain(others) {
            for_each_change(vector, check);
        }
    }

    /// Octets that look like a PDU.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let known = pdus().map(|(octets, ..)| octets[0]);
        let error = hex!("a205a003870102").to_vec();
        let field = prop_oneof![
            2 => Just(hex!("020107").to_vec()),
            2 => Just(hex!("800107").to_vec()),
            2 => Just(error.clone()),
            1 => Just([&[0xA1], &error[1..]].concat()),
            1 => Just(hex!("bf4f00").to_vec()),
            4 => (
                select(vec![0x02, 0x05, 0x30, 0x80, 0x81, 0x82, 0xA0, 0xA1, 0xA2, 0xA4]),
                vec(any::<u8>(), 0..3),
            )
                .prop_map(|(tag, octets)| element(tag, &octets)),
        ];
        (select(known.to_vec()), vec(field, 0..6))
            .prop_map(|(tag, fields)| element(tag, &fields.concat()))
    }

    /// An element with a context tag, which has one of these numbers.
    fn arb_raw(numbers: impl Strategy<Value = u32>) -> impl Strategy<Value = RawElement<'static>> {
        let content = prop_oneof![
            arb_static(0..=300).prop_map(|octets| (false, octets)),
            arb_part().prop_map(|elements| (true, elements)),
        ];
        (numbers, content).prop_map(|(number, (constructed, content))| {
            let tag = Tag {
                constructed,
                ..Tag::context(number)
            };
            RawElement { tag, content }
        })
    }

    /// The element of a service that the codec does not decode. `decoded` has the numbers of the
    /// services that it decodes.
    fn arb_other(decoded: &'static [u32]) -> impl Strategy<Value = RawElement<'static>> {
        let number = prop_oneof![0..=90_u32, any::<u32>()];
        arb_raw(
            number.prop_filter("the codec decodes the service", |number| {
                !decoded.contains(number)
            }),
        )
    }

    /// The numbers of the confirmed services that the codec decodes.
    const DECODED: &[u32] = &[1, 2, 4, 5, 6, 11, 12, 13];

    fn arb_request() -> impl Strategy<Value = Request<'static>> {
        let other = arb_other(DECODED).prop_map(Request::Other);
        prop_oneof![1 => other, 1 => arb_access_request(), 2 => arb_object_request()]
    }

    fn arb_response() -> impl Strategy<Value = Response<'static>> {
        let other = arb_other(DECODED).prop_map(Response::Other);
        prop_oneof![1 => other, 1 => arb_access_response(), 2 => arb_object_response()]
    }

    fn arb_unconfirmed_service() -> impl Strategy<Value = UnconfirmedService<'static>> {
        let other = arb_other(&[0, 2]).prop_map(UnconfirmedService::Other);
        prop_oneof![other, arb_report(), arb_event()]
    }

    /// A PDU of each type. The three functions above give the services.
    fn arb_pdu() -> impl Strategy<Value = Pdu<'static>> {
        let number = || (any::<u32>(), 0..32_u32).prop_map(|(value, shift)| value >> shift);
        let detail = || option::of(arb_raw(Just(79)));
        let request = (number(), option::of(arb_part()), arb_request(), detail()).prop_map(
            |(invoke_id, modifiers, service, detail)| ConfirmedRequest {
                invoke_id,
                modifiers,
                service,
                detail,
            },
        );
        let response =
            (number(), arb_response(), detail()).prop_map(|(invoke_id, service, detail)| {
                ConfirmedResponse {
                    invoke_id,
                    service,
                    detail,
                }
            });
        let unconfirmed = (arb_unconfirmed_service(), detail())
            .prop_map(|(service, detail)| Unconfirmed { service, detail });
        let error = (number(), option::of(number()), arb_error()).prop_map(
            |(invoke_id, modifier_position, error)| ConfirmedError {
                invoke_id,
                modifier_position,
                error,
            },
        );
        let cancel_error = (number(), arb_error()).prop_map(|(original_invoke_id, error)| {
            Pdu::CancelError(CancelError {
                original_invoke_id,
                error,
            })
        });
        prop_oneof![
            4 => request.prop_map(Pdu::ConfirmedRequest),
            4 => response.prop_map(Pdu::ConfirmedResponse),
            4 => unconfirmed.prop_map(Pdu::Unconfirmed),
            2 => error.prop_map(Pdu::ConfirmedError),
            1 => arb_reject().prop_map(Pdu::Reject),
            1 => number().prop_map(Pdu::CancelRequest),
            1 => number().prop_map(Pdu::CancelResponse),
            1 => cancel_error,
            1 => arb_initiate().prop_map(Pdu::InitiateRequest),
            1 => arb_initiate().prop_map(Pdu::InitiateResponse),
            1 => arb_error().prop_map(Pdu::InitiateError),
            1 => arb_error().prop_map(Pdu::ConcludeError),
            1 => select(vec![Pdu::ConcludeRequest, Pdu::ConcludeResponse]),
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
        fn an_encoded_pdu_decodes_to_the_same_pdu(pdu in arb_pdu()) {
            assert_decodes_again(&pdu);
        }
    }
}
