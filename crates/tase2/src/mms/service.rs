// SPDX-License-Identifier: GPL-3.0-or-later

//! The services, which are the content of the PDUs `confirmed-request`, `confirmed-response`, and
//! `unconfirmed`.
//!
//! The module [`read_write`](super::read_write) has the content of the services that the codec
//! decodes. The codec gives each other service as an element with its tag, and the tag has the
//! number of the service:
//!
//! ```
//! use tase2::ber::Tag;
//! use tase2::mms::RawElement;
//! use tase2::mms::initiate::confirmed_service_name;
//! use tase2::mms::service::Request;
//!
//! let service = Request::Other(RawElement::new(Tag::context(2), &[]));
//! assert_eq!(confirmed_service_name(service.number()), Some("identify"));
//! ```
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::read_write::{
    INFORMATION_REPORT, InformationReport, READ, ReadRequest, ReadResponse, WRITE, WriteRequest,
    WriteResponse, decode_information_report, decode_read_request, decode_read_response,
    decode_write_request, decode_write_response,
};
use super::{RawElement, decode_raw, mms_error};
use crate::ber::{Class, Reader, Tag, Tlv, Writer};
use crate::dialect::DecodeCtx;
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};

/// The service of a confirmed request.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Request<'a> {
    /// Read variables (`A4`).
    Read(ReadRequest<'a>),
    /// Write variables (`A5`).
    Write(WriteRequest<'a>),
    /// A service that the codec does not decode.
    Other(RawElement<'a>),
}

/// The service of a confirmed response.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Response<'a> {
    /// The result of a read (`A4`).
    Read(ReadResponse<'a>),
    /// The result of a write (`A5`).
    Write(WriteResponse<'a>),
    /// A service that the codec does not decode.
    Other(RawElement<'a>),
}

/// The service of an unconfirmed PDU.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnconfirmedService<'a> {
    /// Values that the peer reports (`A0`).
    InformationReport(InformationReport<'a>),
    /// A service that the codec does not decode.
    Other(RawElement<'a>),
}

impl Request<'_> {
    /// Returns the number of the service. The function
    /// [`confirmed_service_name`](super::initiate::confirmed_service_name) gives its name.
    ///
    /// For [`Other`](Self::Other), it is the number of the tag, so it can be a number that MMS does
    /// not define.
    #[must_use]
    pub const fn number(&self) -> u32 {
        match self {
            Self::Read(_) => READ.number,
            Self::Write(_) => WRITE.number,
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Read(request) => request.encode(w),
            Self::Write(request) => request.encode(w),
            Self::Other(element) => element.encode(w),
        }
    }
}

impl Response<'_> {
    /// Returns the number of the service, which is the number in the request. The function
    /// [`confirmed_service_name`](super::initiate::confirmed_service_name) gives its name.
    ///
    /// For [`Other`](Self::Other), it is the number of the tag, so it can be a number that MMS does
    /// not define.
    #[must_use]
    pub const fn number(&self) -> u32 {
        match self {
            Self::Read(_) => READ.number,
            Self::Write(_) => WRITE.number,
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Read(response) => response.encode(w),
            Self::Write(response) => response.encode(w),
            Self::Other(element) => element.encode(w),
        }
    }
}

impl UnconfirmedService<'_> {
    /// Returns the number of the service: 0, 1, or 2. The function
    /// [`unconfirmed_service_name`](super::initiate::unconfirmed_service_name) gives its name.
    ///
    /// For [`Other`](Self::Other), it is the number of the tag, so it can be a number that MMS does
    /// not define.
    #[must_use]
    pub const fn number(&self) -> u32 {
        match self {
            Self::InformationReport(_) => INFORMATION_REPORT.number,
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::InformationReport(report) => report.encode(w),
            Self::Other(element) => element.encode(w),
        }
    }
}

/// Decodes the element at the place of the service in a confirmed request. `parent` is the reader
/// that returned `tlv`.
pub(super) fn decode_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Request<'a>, DecodeError> {
    match tlv.tag {
        READ => decode_read_request(tlv, parent, ctx).map(Request::Read),
        WRITE => decode_write_request(tlv, parent, ctx).map(Request::Write),
        _ => decode_other(tlv, parent, &[READ, WRITE]).map(Request::Other),
    }
}

/// Decodes the element at the place of the service in a confirmed response. `parent` is the reader
/// that returned `tlv`.
pub(super) fn decode_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Response<'a>, DecodeError> {
    match tlv.tag {
        READ => decode_read_response(tlv, parent, ctx).map(Response::Read),
        WRITE => decode_write_response(tlv, parent, ctx).map(Response::Write),
        _ => decode_other(tlv, parent, &[READ, WRITE]).map(Response::Other),
    }
}

/// Decodes the element at the place of the service in an unconfirmed PDU. `parent` is the reader
/// that returned `tlv`.
pub(super) fn decode_unconfirmed_service<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<UnconfirmedService<'a>, DecodeError> {
    match tlv.tag {
        INFORMATION_REPORT => {
            decode_information_report(tlv, parent, ctx).map(UnconfirmedService::InformationReport)
        }
        _ => decode_other(tlv, parent, &[INFORMATION_REPORT]).map(UnconfirmedService::Other),
    }
}

/// Returns the element of a service that the codec does not decode. Each service has a context tag.
///
/// `decoded` has the tags of the services that the codec decodes. If `tlv` has the number of one of
/// them, its form is wrong.
fn decode_other<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    decoded: &[Tag],
) -> Result<RawElement<'a>, DecodeError> {
    let is_decoded = decoded.iter().any(|tag| tag.number == tlv.tag.number);
    if tlv.tag.class != Class::Context || is_decoded {
        return Err(mms_error(DecodeErrorKind::InvalidTag, tlv.offset));
    }
    decode_raw(tlv, parent)
}
