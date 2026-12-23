// SPDX-License-Identifier: GPL-3.0-or-later

//! The services, which are the content of the PDUs `confirmed-request`, `confirmed-response`, and
//! `unconfirmed`.
//!
//! The codec does not decode the content of a service yet. It gives each service as an element with
//! its tag, and the tag has the number of the service:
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

use super::{RawElement, decode_raw, mms_error};
use crate::ber::{Class, Reader, Tlv, Writer};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};

/// The service of a confirmed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Request<'a> {
    /// A service that the codec does not decode.
    Other(RawElement<'a>),
}

/// The service of a confirmed response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Response<'a> {
    /// A service that the codec does not decode.
    Other(RawElement<'a>),
}

/// The service of an unconfirmed PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnconfirmedService<'a> {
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
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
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
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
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
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Other(element) => element.encode(w),
        }
    }
}

/// Decodes the element at the place of the service in a confirmed request. `parent` is the reader
/// that returned `tlv`.
pub(super) fn decode_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
) -> Result<Request<'a>, DecodeError> {
    decode_other(tlv, parent).map(Request::Other)
}

/// Decodes the element at the place of the service in a confirmed response. `parent` is the reader
/// that returned `tlv`.
pub(super) fn decode_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
) -> Result<Response<'a>, DecodeError> {
    decode_other(tlv, parent).map(Response::Other)
}

/// Decodes the element at the place of the service in an unconfirmed PDU. `parent` is the reader
/// that returned `tlv`.
pub(super) fn decode_unconfirmed_service<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
) -> Result<UnconfirmedService<'a>, DecodeError> {
    decode_other(tlv, parent).map(UnconfirmedService::Other)
}

/// Returns the element of a service that the codec does not decode. Each service has a context tag.
fn decode_other<'a>(tlv: &Tlv<'a>, parent: &Reader<'a, '_>) -> Result<RawElement<'a>, DecodeError> {
    if tlv.tag.class != Class::Context {
        return Err(mms_error(DecodeErrorKind::InvalidTag, tlv.offset));
    }
    decode_raw(tlv, parent)
}
