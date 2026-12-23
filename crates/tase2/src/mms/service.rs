// SPDX-License-Identifier: GPL-3.0-or-later

//! The services, which are the content of the PDUs `confirmed-request`, `confirmed-response`, and
//! `unconfirmed`.
//!
//! The modules [`read_write`](super::read_write) and [`object_services`](super::object_services)
//! have the content of the services that the codec decodes. The codec gives each other service as
//! an element with its tag, and the tag has the number of the service:
//!
//! ```
//! use tase2::ber::Tag;
//! use tase2::mms::RawElement;
//! use tase2::mms::initiate::confirmed_service_name;
//! use tase2::mms::service::Request;
//!
//! let service = Request::Other(RawElement::new(Tag::context(0), &[0x00]));
//! assert_eq!(confirmed_service_name(service.number()), Some("status"));
//! ```
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::name::{ObjectName, decode_explicit_name};
use super::object_services::{
    AttributesRequest, AttributesResponse, DEFINE_LIST_REQUEST, DEFINE_LIST_RESPONSE, DELETE_LIST,
    DefineListRequest, DeleteListRequest, DeleteListResponse, EVENT_NOTIFICATION,
    EventNotification, GET_ATTRIBUTES, GET_LIST_ATTRIBUTES, GET_NAME_LIST, GetNameListRequest,
    GetNameListResponse, IDENTIFY_REQUEST, IDENTIFY_RESPONSE, IdentifyResponse,
    ListAttributesResponse, decode_attributes_request, decode_attributes_response,
    decode_define_list_request, decode_delete_list_request, decode_delete_list_response,
    decode_event_notification, decode_identify_response, decode_list_attributes_response,
    decode_name_list_request, decode_name_list_response,
};
use super::read_write::{
    INFORMATION_REPORT, InformationReport, READ, ReadRequest, ReadResponse, WRITE, WriteRequest,
    WriteResponse, decode_information_report, decode_read_request, decode_read_response,
    decode_write_request, decode_write_response,
};
use super::{RawElement, decode_raw, mms_error, null_field};
use crate::ber::{Class, Reader, Tlv, Writer};
use crate::dialect::DecodeCtx;
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};

/// The numbers of the confirmed services that the codec decodes. A request and its response have
/// the same number.
const DECODED_CONFIRMED: &[u32] = &[
    GET_NAME_LIST.number,
    IDENTIFY_REQUEST.number,
    READ.number,
    WRITE.number,
    GET_ATTRIBUTES.number,
    DEFINE_LIST_REQUEST.number,
    GET_LIST_ATTRIBUTES.number,
    DELETE_LIST.number,
];

/// The numbers of the unconfirmed services that the codec decodes.
const DECODED_UNCONFIRMED: &[u32] = &[INFORMATION_REPORT.number, EVENT_NOTIFICATION.number];

/// The service of a confirmed request.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Request<'a> {
    /// Get the names of objects (`A1`).
    GetNameList(GetNameListRequest<'a>),
    /// Get the name of the product of the server (`82`).
    Identify,
    /// Read variables (`A4`).
    Read(ReadRequest<'a>),
    /// Write variables (`A5`).
    Write(WriteRequest<'a>),
    /// Get the attributes of a variable, for example its type (`A6`).
    GetVariableAccessAttributes(AttributesRequest<'a>),
    /// Define a named list of variables (`AB`).
    DefineNamedVariableList(DefineListRequest<'a>),
    /// Get the attributes of the list of variables with this name (`AC`).
    GetNamedVariableListAttributes(ObjectName<'a>),
    /// Delete named lists of variables (`AD`).
    DeleteNamedVariableList(DeleteListRequest<'a>),
    /// A service that the codec does not decode.
    Other(RawElement<'a>),
}

/// The service of a confirmed response.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Response<'a> {
    /// The names of objects (`A1`).
    GetNameList(GetNameListResponse<'a>),
    /// The name of the product of the server (`A2`).
    Identify(IdentifyResponse<'a>),
    /// The result of a read (`A4`).
    Read(ReadResponse<'a>),
    /// The result of a write (`A5`).
    Write(WriteResponse<'a>),
    /// The attributes of a variable (`A6`).
    GetVariableAccessAttributes(AttributesResponse<'a>),
    /// The server defined the list of variables (`8B`).
    DefineNamedVariableList,
    /// The attributes of a list of variables (`AC`).
    GetNamedVariableListAttributes(ListAttributesResponse<'a>),
    /// The result of a delete request (`AD`).
    DeleteNamedVariableList(DeleteListResponse),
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
    /// An event, for example a device action in TASE.2 (`A2`).
    EventNotification(EventNotification<'a>),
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
            Self::GetNameList(_) => GET_NAME_LIST.number,
            Self::Identify => IDENTIFY_REQUEST.number,
            Self::Read(_) => READ.number,
            Self::Write(_) => WRITE.number,
            Self::GetVariableAccessAttributes(_) => GET_ATTRIBUTES.number,
            Self::DefineNamedVariableList(_) => DEFINE_LIST_REQUEST.number,
            Self::GetNamedVariableListAttributes(_) => GET_LIST_ATTRIBUTES.number,
            Self::DeleteNamedVariableList(_) => DELETE_LIST.number,
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::GetNameList(request) => request.encode(w),
            Self::Identify => w.null(IDENTIFY_REQUEST),
            Self::Read(request) => request.encode(w),
            Self::Write(request) => request.encode(w),
            Self::GetVariableAccessAttributes(request) => request.encode(w),
            Self::DefineNamedVariableList(request) => request.encode(w),
            Self::GetNamedVariableListAttributes(name) => {
                name.encode_explicit(GET_LIST_ATTRIBUTES, w)
            }
            Self::DeleteNamedVariableList(request) => request.encode(w),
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
            Self::GetNameList(_) => GET_NAME_LIST.number,
            Self::Identify(_) => IDENTIFY_RESPONSE.number,
            Self::Read(_) => READ.number,
            Self::Write(_) => WRITE.number,
            Self::GetVariableAccessAttributes(_) => GET_ATTRIBUTES.number,
            Self::DefineNamedVariableList => DEFINE_LIST_RESPONSE.number,
            Self::GetNamedVariableListAttributes(_) => GET_LIST_ATTRIBUTES.number,
            Self::DeleteNamedVariableList(_) => DELETE_LIST.number,
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::GetNameList(response) => response.encode(w),
            Self::Identify(response) => response.encode(w),
            Self::Read(response) => response.encode(w),
            Self::Write(response) => response.encode(w),
            Self::GetVariableAccessAttributes(response) => response.encode(w),
            Self::DefineNamedVariableList => w.null(DEFINE_LIST_RESPONSE),
            Self::GetNamedVariableListAttributes(response) => response.encode(w),
            Self::DeleteNamedVariableList(response) => response.encode(w),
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
            Self::EventNotification(_) => EVENT_NOTIFICATION.number,
            Self::Other(element) => element.tag.number,
        }
    }

    /// Writes the service. After an error, a part of it can remain.
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::InformationReport(report) => report.encode(w),
            Self::EventNotification(event) => event.encode(w),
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
        GET_NAME_LIST => decode_name_list_request(tlv, parent, ctx).map(Request::GetNameList),
        IDENTIFY_REQUEST => null_field(tlv).map(|()| Request::Identify),
        READ => decode_read_request(tlv, parent, ctx).map(Request::Read),
        WRITE => decode_write_request(tlv, parent, ctx).map(Request::Write),
        GET_ATTRIBUTES => {
            decode_attributes_request(tlv, parent, ctx).map(Request::GetVariableAccessAttributes)
        }
        DEFINE_LIST_REQUEST => {
            decode_define_list_request(tlv, parent, ctx).map(Request::DefineNamedVariableList)
        }
        GET_LIST_ATTRIBUTES => {
            decode_explicit_name(tlv, parent, ctx).map(Request::GetNamedVariableListAttributes)
        }
        DELETE_LIST => {
            decode_delete_list_request(tlv, parent, ctx).map(Request::DeleteNamedVariableList)
        }
        _ => decode_other(tlv, parent, DECODED_CONFIRMED).map(Request::Other),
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
        GET_NAME_LIST => decode_name_list_response(tlv, parent, ctx).map(Response::GetNameList),
        IDENTIFY_RESPONSE => decode_identify_response(tlv, parent, ctx).map(Response::Identify),
        READ => decode_read_response(tlv, parent, ctx).map(Response::Read),
        WRITE => decode_write_response(tlv, parent, ctx).map(Response::Write),
        GET_ATTRIBUTES => {
            decode_attributes_response(tlv, parent, ctx).map(Response::GetVariableAccessAttributes)
        }
        DEFINE_LIST_RESPONSE => null_field(tlv).map(|()| Response::DefineNamedVariableList),
        GET_LIST_ATTRIBUTES => decode_list_attributes_response(tlv, parent, ctx)
            .map(Response::GetNamedVariableListAttributes),
        DELETE_LIST => {
            decode_delete_list_response(tlv, parent, ctx).map(Response::DeleteNamedVariableList)
        }
        _ => decode_other(tlv, parent, DECODED_CONFIRMED).map(Response::Other),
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
        EVENT_NOTIFICATION => {
            decode_event_notification(tlv, parent, ctx).map(UnconfirmedService::EventNotification)
        }
        _ => decode_other(tlv, parent, DECODED_UNCONFIRMED).map(UnconfirmedService::Other),
    }
}

/// Returns the element of a service that the codec does not decode. Each service has a context tag.
///
/// `decoded` has the numbers of the services that the codec decodes. If `tlv` has one of them, its
/// form is wrong.
fn decode_other<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    decoded: &[u32],
) -> Result<RawElement<'a>, DecodeError> {
    if tlv.tag.class != Class::Context || decoded.contains(&tlv.tag.number) {
        return Err(mms_error(DecodeErrorKind::InvalidTag, tlv.offset));
    }
    decode_raw(tlv, parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ber::Tag;
    use crate::dialect::Mode;
    use crate::mms::data::DataList;
    use crate::mms::name::ObjectName;
    use crate::mms::object_services::{
        EventCondition, EventTime, Identifiers, ObjectClass, ObjectNames, Scope,
    };
    use crate::mms::read_write::WriteResults;
    use crate::mms::testutil::{LIMITS, id, run, written};
    use crate::mms::types::TypeSpecification;
    use crate::mms::variable::{AccessResults, VariableAccess, VariableList};

    const NAME: ObjectName<'static> = ObjectName::VmdSpecific(id(b"A"));
    const ACCESS: VariableAccess<'static> = VariableAccess::ListName(NAME);

    /// Returns a view with no item.
    fn empty<V>(
        from_encoded: fn(&'static [u8], &mut DecodeCtx<'_>) -> Result<V, DecodeError>,
    ) -> V {
        run(from_encoded, Mode::Strict, &LIMITS, &[]).0.unwrap()
    }

    /// Returns a request for each service, with the number and the first octet of note 20,
    /// section 1. The variant `Other` has the service status.
    fn requests() -> [(Request<'static>, u32, u8); 9] {
        let status = RawElement::new(Tag::context(0), &[0x00]);
        let variables = empty(VariableList::from_encoded);
        [
            (Request::Other(status), 0, 0x80),
            (
                Request::GetNameList(GetNameListRequest::new(ObjectClass::Basic(0), Scope::Vmd)),
                1,
                0xA1,
            ),
            (Request::Identify, 2, 0x82),
            (Request::Read(ReadRequest::new(ACCESS)), 4, 0xA4),
            (
                Request::Write(WriteRequest::new(ACCESS, empty(DataList::from_encoded))),
                5,
                0xA5,
            ),
            (
                Request::GetVariableAccessAttributes(AttributesRequest::Name(NAME)),
                6,
                0xA6,
            ),
            (
                Request::DefineNamedVariableList(DefineListRequest::new(NAME, variables)),
                11,
                0xAB,
            ),
            (Request::GetNamedVariableListAttributes(NAME), 12, 0xAC),
            (
                Request::DeleteNamedVariableList(DeleteListRequest::new(empty(
                    ObjectNames::from_encoded,
                ))),
                13,
                0xAD,
            ),
        ]
    }

    /// Returns a response for each service, as [`requests`] does.
    fn responses() -> [(Response<'static>, u32, u8); 9] {
        let status = RawElement::new(Tag::context(0).constructed(), &[]);
        let variables = empty(VariableList::from_encoded);
        [
            (Response::Other(status), 0, 0xA0),
            (
                Response::GetNameList(GetNameListResponse::new(
                    empty(Identifiers::from_encoded),
                    true,
                )),
                1,
                0xA1,
            ),
            (
                Response::Identify(IdentifyResponse::new(b"A", b"B", b"C")),
                2,
                0xA2,
            ),
            (
                Response::Read(ReadResponse::new(empty(AccessResults::from_encoded))),
                4,
                0xA4,
            ),
            (
                Response::Write(WriteResponse::new(empty(WriteResults::from_encoded))),
                5,
                0xA5,
            ),
            (
                Response::GetVariableAccessAttributes(AttributesResponse::new(
                    false,
                    TypeSpecification::Boolean,
                )),
                6,
                0xA6,
            ),
            (Response::DefineNamedVariableList, 11, 0x8B),
            (
                Response::GetNamedVariableListAttributes(ListAttributesResponse::new(
                    false, variables,
                )),
                12,
                0xAC,
            ),
            (
                Response::DeleteNamedVariableList(DeleteListResponse::new(0, 0)),
                13,
                0xAD,
            ),
        ]
    }

    /// Returns each unconfirmed service, with the number and the first octet of note 20,
    /// section 2. The variant `Other` has the service `unsolicitedStatus`.
    fn unconfirmed_services() -> [(UnconfirmedService<'static>, u32, u8); 3] {
        let results = empty(AccessResults::from_encoded);
        let status = RawElement::new(Tag::context(1).constructed(), &[]);
        let event =
            EventNotification::new(NAME, EventCondition::Undefined, 0, EventTime::Undefined);
        [
            (
                UnconfirmedService::InformationReport(InformationReport::new(ACCESS, results)),
                0,
                0xA0,
            ),
            (UnconfirmedService::Other(status), 1, 0xA1),
            (UnconfirmedService::EventNotification(event), 2, 0xA2),
        ]
    }

    #[test]
    fn each_service_has_its_number() {
        for (service, number, first) in requests() {
            assert_eq!(service.number(), number, "{service:?}");
            assert_eq!(written(|w| service.encode(w))[0], first, "{service:?}");
        }
        for (service, number, first) in responses() {
            assert_eq!(service.number(), number, "{service:?}");
            assert_eq!(written(|w| service.encode(w))[0], first, "{service:?}");
        }
        for (service, number, first) in unconfirmed_services() {
            assert_eq!(service.number(), number, "{service:?}");
            assert_eq!(written(|w| service.encode(w))[0], first, "{service:?}");
        }
    }
}
