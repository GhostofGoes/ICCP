// SPDX-License-Identifier: GPL-3.0-or-later

//! The services that carry the values of variables: Read, Write, and the information report.
//!
//! [`Pdu::encode`](super::Pdu::encode) copies the results of a report or a read into the PDU. To
//! send many values without this copy, write each result directly into the buffer of the PDU, in
//! reverse order. Then call [`wrap_information_report`] or [`wrap_read_response`]:
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::mms::data::Data;
//! use tase2::mms::name::{Identifier, ObjectName};
//! use tase2::mms::read_write::wrap_information_report;
//! use tase2::mms::variable::{AccessResult, DataAccessError, VariableAccess};
//!
//! let results = [
//!     AccessResult::Success(Data::Integer(5)),
//!     AccessResult::Failure(DataAccessError::OBJECT_INVALIDATED),
//! ];
//! let mut buf = [0; 32];
//! let mut writer = Writer::new(&mut buf);
//! for result in results.iter().rev() {
//!     result.encode(&mut writer)?;
//! }
//! let list = ObjectName::VmdSpecific(Identifier::from_bytes(b"List"));
//! wrap_information_report(&mut writer, &VariableAccess::ListName(list))?;
//! assert_eq!(
//!     writer.as_bytes(),
//!     b"\xA3\x12\xA0\x10\xA1\x06\x80\x04List\xA0\x06\x85\x01\x05\x80\x01\x00"
//! );
//! # Ok::<(), tase2::error::EncodeError>(())
//! ```
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::data::{DataList, decode_data_list};
use super::variable::{
    AccessResults, DataAccessError, VariableAccess, decode_access_results, decode_variable_access,
};
use super::{
    CONFIRMED_RESPONSE, INVOKE_ID, UNCONFIRMED, count_items, decode_null, decoded_items,
    flag_field, integer_field, layout, mms_error, only_element, read_next, read_required,
    skip_unknown_fields,
};
use crate::ber::fields::{Layout, read_fields};
use crate::ber::{Budget, Mark, Reader, Tag, Tlv, Writer};
use crate::dialect::DecodeCtx;
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};

/// The tag of the service Read, in a request and in a response.
pub(super) const READ: Tag = Tag::context(4).constructed();
/// The tag of the service Write, in a request and in a response.
pub(super) const WRITE: Tag = Tag::context(5).constructed();
/// The tag of the information report in an unconfirmed PDU.
pub(super) const INFORMATION_REPORT: Tag = Tag::context(0).constructed();

// The fields of a read request.
const SPECIFICATION_WITH_RESULT: Tag = Tag::context(0);
const REQUEST_ACCESS: Tag = Tag::context(1).constructed();

// The fields of a read response.
const RESPONSE_ACCESS: Tag = Tag::context(0).constructed();
const READ_RESULTS: Tag = Tag::context(1).constructed();

const READ_REQUEST_FIELDS: Layout<2> = layout([SPECIFICATION_WITH_RESULT, REQUEST_ACCESS]);
const READ_RESPONSE_FIELDS: Layout<2> = layout([RESPONSE_ACCESS, READ_RESULTS]);

/// The second field of a write request and of an information report. The first one is a variable
/// access, which can have the same tag.
const VALUES: Tag = Tag::context(0).constructed();

// The two results of a write.
const FAILURE: Tag = Tag::context(0);
const SUCCESS: Tag = Tag::context(1);

/// A request to read variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ReadRequest<'a> {
    /// Is `true` if the client asks for the variable access in the response. If the PDU does not
    /// have the field, the value is `false`.
    pub specification_with_result: bool,
    /// The variables to read.
    pub access: VariableAccess<'a>,
}

/// The answer to a request to read variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ReadResponse<'a> {
    /// The variable access of the request, if the server repeats it.
    pub access: Option<VariableAccess<'a>>,
    /// The result for each variable. The decoder does not compare their count with the count of
    /// variables.
    pub results: AccessResults<'a>,
}

/// A request to write variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct WriteRequest<'a> {
    /// The variables to write.
    pub access: VariableAccess<'a>,
    /// The new value of each variable. The decoder does not compare their count with the count of
    /// variables.
    pub data: DataList<'a>,
}

/// The answer to a request to write variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct WriteResponse<'a> {
    /// The result for each variable.
    pub results: WriteResults<'a>,
}

/// The values of variables, which a peer sends without a request. In TASE.2, it is a report, or the
/// acknowledgement of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct InformationReport<'a> {
    /// The variables. A report has one of three forms, and the decoder gives each one as it is:
    ///
    /// - The name of a list of variables.
    /// - A list with each variable.
    /// - A list with one variable, which has the name of a data set.
    pub access: VariableAccess<'a>,
    /// The values of the variables. The decoder does not compare their count with the count of
    /// variables: a server can send fewer values than its data set has members.
    pub results: AccessResults<'a>,
}

/// The result of the write to one variable.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a write fails or succeeds, and there is no third result"
)]
pub enum WriteResult {
    /// The code of the error (`80`).
    Failure(DataAccessError),
    /// The variable has the new value (`81`).
    Success,
}

/// The results of a write to a list of variables.
///
/// The list borrows the encoded results, and a decoder examined each one. Two lists are equal only
/// if they have the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WriteResults<'a> {
    content: &'a [u8],
    len: usize,
}

// After an error of one of the private `encode` functions, a part of the service can remain.

impl<'a> ReadRequest<'a> {
    /// Makes a request that does not ask for the variable access in the response.
    #[must_use]
    pub const fn new(access: VariableAccess<'a>) -> Self {
        Self {
            specification_with_result: false,
            access,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        encode_explicit_access(REQUEST_ACCESS, &self.access, w)?;
        if self.specification_with_result {
            w.boolean(SPECIFICATION_WITH_RESULT, true)?;
        }
        w.wrap(READ, start)
    }
}

impl<'a> ReadResponse<'a> {
    /// Makes a response that does not repeat the variable access.
    #[must_use]
    pub const fn new(results: AccessResults<'a>) -> Self {
        Self {
            access: None,
            results,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        w.octets(READ_RESULTS, self.results.as_bytes())?;
        if let Some(access) = &self.access {
            encode_explicit_access(RESPONSE_ACCESS, access, w)?;
        }
        w.wrap(READ, start)
    }
}

impl<'a> WriteRequest<'a> {
    /// Makes a request from its fields.
    #[must_use]
    pub const fn new(access: VariableAccess<'a>, data: DataList<'a>) -> Self {
        Self { access, data }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        w.octets(VALUES, self.data.as_bytes())?;
        self.access.encode(w)?;
        w.wrap(WRITE, start)
    }
}

impl<'a> WriteResponse<'a> {
    /// Makes a response from its results.
    #[must_use]
    pub const fn new(results: WriteResults<'a>) -> Self {
        Self { results }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.octets(WRITE, self.results.content)
    }
}

impl<'a> InformationReport<'a> {
    /// Makes a report from its fields.
    #[must_use]
    pub const fn new(access: VariableAccess<'a>, results: AccessResults<'a>) -> Self {
        Self { access, results }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        w.octets(VALUES, self.results.as_bytes())?;
        self.access.encode(w)?;
        w.wrap(INFORMATION_REPORT, start)
    }
}

impl WriteResult {
    /// Writes the result in front of the octets that the writer holds.
    ///
    /// # Errors
    ///
    /// [`EncodeError::BufferFull`] if the buffer does not have sufficient space. The call then adds
    /// no octets.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Failure(error) => w.integer(FAILURE, error.0),
            Self::Success => w.null(SUCCESS),
        }
    }
}

impl<'a> WriteResults<'a> {
    /// Makes a list from encoded results, one after the other, and examines each one.
    ///
    /// [`WriteResult::encode`] writes a result.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `content`.
    pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        Self::examine(content, Reader::new(content, &budget), ctx)
    }

    /// Examines and counts the results that `items` gives. `content` holds the same results.
    fn examine(
        content: &'a [u8],
        items: Reader<'a, '_>,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, DecodeError> {
        let len = count_items(items, ctx, decode_write_result)?;
        Ok(Self { content, len })
    }

    /// Returns the results, in the order of the PDU.
    pub fn iter(&self) -> impl Iterator<Item = WriteResult> + use<'a> {
        decoded_items(self.content, decode_write_result)
    }

    /// Returns the count of results.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the list has no result.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the encoded results.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.content
    }
}

/// Wraps the access results that the writer holds in an unconfirmed PDU with an information report.
///
/// All octets of the writer become the list of results. Write the last result first, with
/// [`AccessResult::encode`]. The function does not examine the results.
///
/// The octets are those of [`Pdu::encode`](super::Pdu::encode) for a report with no detail.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
/// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
///
/// [`AccessResult::encode`]: super::variable::AccessResult::encode
pub fn wrap_information_report(
    w: &mut Writer<'_>,
    access: &VariableAccess<'_>,
) -> Result<(), EncodeError> {
    w.all_or_none(|w| {
        w.wrap(VALUES, Mark::START)?;
        access.encode(w)?;
        w.wrap(INFORMATION_REPORT, Mark::START)?;
        w.wrap(UNCONFIRMED, Mark::START)
    })
}

/// Wraps the access results that the writer holds in a confirmed response to a read request with
/// this invoke ID. The response does not repeat the variable access.
///
/// All octets of the writer become the list of results. Write the last result first, with
/// [`AccessResult::encode`]. The function does not examine the results.
///
/// The octets are those of [`Pdu::encode`](super::Pdu::encode) for a response with no detail.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
/// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
///
/// [`AccessResult::encode`]: super::variable::AccessResult::encode
pub fn wrap_read_response(w: &mut Writer<'_>, invoke_id: u32) -> Result<(), EncodeError> {
    w.all_or_none(|w| {
        w.wrap(READ_RESULTS, Mark::START)?;
        w.wrap(READ, Mark::START)?;
        w.unsigned(INVOKE_ID, invoke_id.into())?;
        w.wrap(CONFIRMED_RESPONSE, Mark::START)
    })
}

/// Writes a variable access inside an element with this explicit tag.
fn encode_explicit_access(
    tag: Tag,
    access: &VariableAccess<'_>,
    w: &mut Writer<'_>,
) -> Result<(), EncodeError> {
    let start = w.mark();
    access.encode(w)?;
    w.wrap(tag, start)
}

/// Decodes a read request. The caller examines the tag. `parent` is the reader that returned `tlv`.
pub(super) fn decode_read_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ReadRequest<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [with_result, access] = read_fields(&mut fields, &READ_REQUEST_FIELDS, ctx)?;
    let access = access.ok_or(missing)?;
    Ok(ReadRequest {
        specification_with_result: flag_field(with_result)?,
        access: decode_explicit_access(&access, &fields, ctx)?,
    })
}

/// Decodes a read response. The caller examines the tag. `parent` is the reader that returned
/// `tlv`.
pub(super) fn decode_read_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ReadResponse<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [access, results] = read_fields(&mut fields, &READ_RESPONSE_FIELDS, ctx)?;
    let results = results.ok_or(missing)?;
    Ok(ReadResponse {
        access: access
            .map(|access| decode_explicit_access(&access, &fields, ctx))
            .transpose()?,
        results: decode_access_results(&results, &fields, ctx)?,
    })
}

/// Decodes a write request. The caller examines the tag. `parent` is the reader that returned
/// `tlv`.
pub(super) fn decode_write_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<WriteRequest<'a>, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    let access = decode_variable_access(&read_next(&mut fields, tlv)?, &fields, ctx)?;
    let data = decode_data_list(&read_required(&mut fields, tlv, VALUES)?, &fields, ctx)?;
    skip_unknown_fields(&mut fields, ctx)?;
    Ok(WriteRequest { access, data })
}

/// Decodes a write response. The caller examines the tag. `parent` is the reader that returned
/// `tlv`.
pub(super) fn decode_write_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<WriteResponse<'a>, DecodeError> {
    let results = WriteResults::examine(tlv.content, parent.enter(tlv)?, ctx)?;
    Ok(WriteResponse { results })
}

/// Decodes an information report. The caller examines the tag. `parent` is the reader that returned
/// `tlv`.
pub(super) fn decode_information_report<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<InformationReport<'a>, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    let access = decode_variable_access(&read_next(&mut fields, tlv)?, &fields, ctx)?;
    let results = read_required(&mut fields, tlv, VALUES)?;
    let results = decode_access_results(&results, &fields, ctx)?;
    skip_unknown_fields(&mut fields, ctx)?;
    Ok(InformationReport { access, results })
}

/// Decodes the variable access inside `tlv`, which has an explicit tag. `parent` is the reader that
/// returned `tlv`.
fn decode_explicit_access<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<VariableAccess<'a>, DecodeError> {
    let (access, content) = only_element(tlv, parent)?;
    decode_variable_access(&access, &content, ctx)
}

fn decode_write_result(
    tlv: &Tlv<'_>,
    _parent: &Reader<'_, '_>,
    _ctx: &mut DecodeCtx<'_>,
) -> Result<WriteResult, DecodeError> {
    match tlv.tag {
        FAILURE => integer_field(tlv).map(|code| WriteResult::Failure(DataAccessError(code))),
        SUCCESS => decode_null(tlv.content)
            .map(|()| WriteResult::Success)
            .map_err(|kind| mms_error(kind, tlv.offset)),
        _ => Err(mms_error(DecodeErrorKind::InvalidTag, tlv.offset)),
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::ber::BitString;
    use crate::dialect::{Deviation, Mode};
    use crate::error::Layer;
    use crate::mms::data::Data;
    use crate::mms::name::ObjectName;
    use crate::mms::service::{Request, Response, UnconfirmedService};
    use crate::mms::testutil::{
        LIMITS, MODES, arb_access_request, arb_access_response, arb_report, assert_all_or_none,
        assert_ber_limits, assert_both, assert_decodes_again, assert_deviations, ber_error,
        check_modes, domain_specific, element, for_each_change, id, run, tags_except,
        unknown_fields, view, written,
    };
    use crate::mms::variable::{AccessResult, VariableEntry, VariableList, VariableSpecification};
    use crate::mms::{ConfirmedRequest, ConfirmedResponse, Pdu, Unconfirmed, decode};
    use crate::testdata::hex;

    type Outcome<'a> = Result<Pdu<'a>, DecodeError>;

    /// The name `A` of a list of variables.
    const LIST_NAME: VariableAccess<'static> =
        VariableAccess::ListName(ObjectName::VmdSpecific(id(b"A")));

    /// Decodes a PDU that has no deviation, or that gives the same error in both modes.
    fn strict(input: &[u8]) -> Outcome<'_> {
        let result = run(decode, Mode::Strict, &LIMITS, input).0;
        assert_both(decode, input, &result);
        result
    }

    fn wrong(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(mms_error(kind, offset))
    }

    fn request(input: &[u8]) -> Request<'_> {
        let Ok(Pdu::ConfirmedRequest(pdu)) = strict(input) else {
            panic!("not a request: {input:02X?}")
        };
        pdu.service
    }

    fn response(input: &[u8]) -> Response<'_> {
        let Ok(Pdu::ConfirmedResponse(pdu)) = strict(input) else {
            panic!("not a response: {input:02X?}")
        };
        pdu.service
    }

    fn report(input: &[u8]) -> InformationReport<'_> {
        let Ok(Pdu::Unconfirmed(pdu)) = strict(input) else {
            panic!("not unconfirmed: {input:02X?}")
        };
        let UnconfirmedService::InformationReport(report) = pdu.service else {
            panic!("not a report: {input:02X?}")
        };
        report
    }

    /// Returns the octets of a confirmed request (`A0`) or response (`A1`) with the invoke ID 7.
    /// The service starts at the offset 5.
    fn confirmed(tag: u8, service: &[u8]) -> Vec<u8> {
        element(tag, &[&hex!("020107")[..], service].concat())
    }

    fn request_pdu(service: Request<'_>) -> Pdu<'_> {
        Pdu::ConfirmedRequest(ConfirmedRequest::new(7, service))
    }

    fn response_pdu(service: Response<'_>) -> Pdu<'_> {
        Pdu::ConfirmedResponse(ConfirmedResponse::new(7, service))
    }

    fn report_pdu<'a>(access: VariableAccess<'a>, results: AccessResults<'a>) -> Pdu<'a> {
        let report = InformationReport::new(access, results);
        Pdu::Unconfirmed(Unconfirmed::new(UnconfirmedService::InformationReport(
            report,
        )))
    }

    /// A list with one variable, which has this name.
    fn variable(name: ObjectName<'static>) -> VariableAccess<'static> {
        let entry = VariableEntry::new(VariableSpecification::Name(name));
        let list = view(&[entry], VariableEntry::encode, VariableList::from_encoded);
        VariableAccess::Variables(list)
    }

    fn results(items: &[AccessResult<'_>]) -> AccessResults<'static> {
        view(items, AccessResult::encode, AccessResults::from_encoded)
    }

    /// The results `85 01 05`.
    fn one_result() -> AccessResults<'static> {
        results(&[AccessResult::Success(Data::Integer(5))])
    }

    /// The values `85 01 05`.
    fn one_value() -> DataList<'static> {
        view(&[Data::Integer(5)], Data::encode, DataList::from_encoded)
    }

    /// Returns one or more PDUs for each service, with the octets.
    fn pdus() -> [(&'static [u8], Pdu<'static>); 10] {
        let list = variable(ObjectName::VmdSpecific(id(b"A")));
        let write_results = [
            WriteResult::Success,
            WriteResult::Failure(DataAccessError(3)),
        ];
        let write_results = view(
            &write_results,
            WriteResult::encode,
            WriteResults::from_encoded,
        );
        let failure = AccessResult::Failure(DataAccessError(10));
        let failure_and_value = [failure, AccessResult::Success(Data::Integer(5))];
        [
            (
                &hex!("a010020107a40ba109a0073005a003800141"),
                request_pdu(Request::Read(ReadRequest::new(list))),
            ),
            (
                &hex!("a00f020107a40a8001ffa105a103800141"),
                request_pdu(Request::Read(ReadRequest {
                    specification_with_result: true,
                    access: LIST_NAME,
                })),
            ),
            (
                &hex!("a10d020107a408a10680010a850105"),
                response_pdu(Response::Read(ReadResponse::new(results(
                    &failure_and_value,
                )))),
            ),
            (
                &hex!("a111020107a40ca005a103800141a103850105"),
                response_pdu(Response::Read(ReadResponse {
                    access: Some(LIST_NAME),
                    results: one_result(),
                })),
            ),
            (
                &hex!("a115020107a410a009a0073005a003800141a103850105"),
                response_pdu(Response::Read(ReadResponse {
                    access: Some(list),
                    results: one_result(),
                })),
            ),
            (
                &hex!("a013020107a50ea0073005a003800141a003850105"),
                request_pdu(Request::Write(WriteRequest::new(list, one_value()))),
            ),
            (
                &hex!("a00f020107a50aa103800141a003850105"),
                request_pdu(Request::Write(WriteRequest::new(LIST_NAME, one_value()))),
            ),
            (
                &hex!("a10a020107a5058100800103"),
                response_pdu(Response::Write(WriteResponse::new(write_results))),
            ),
            (
                &hex!("a310a00ea0073005a003800141a003850105"),
                report_pdu(list, one_result()),
            ),
            (
                &hex!("a30ca00aa103800141a003850105"),
                report_pdu(LIST_NAME, one_result()),
            ),
        ]
    }

    #[test]
    fn decodes_and_encodes_each_form_of_a_service() {
        for (octets, pdu) in pdus() {
            assert_eq!(strict(octets), Ok(pdu));
            assert_eq!(written(|w| pdu.encode(w)), octets);
        }
    }

    #[test]
    fn each_service_has_the_number_of_its_tag() {
        for (octets, pdu) in pdus() {
            // The tag of the service comes after the invoke ID, if the PDU has one.
            let (number, tag) = match pdu {
                Pdu::ConfirmedRequest(pdu) => (pdu.service.number(), octets[5]),
                Pdu::ConfirmedResponse(pdu) => (pdu.service.number(), octets[5]),
                Pdu::Unconfirmed(pdu) => (pdu.service.number(), octets[2]),
                _ => panic!("no service: {octets:02X?}"),
            };
            assert_eq!(number, u32::from(tag & 0x1F), "{octets:02X?}");
        }
    }

    #[test]
    fn decodes_a_report_with_two_variables() {
        // Note 16. The four octets of the time value are zero here.
        let octets = hex!(
            "a35ba059a046301fa01da11b1a04544553541a135472616e736665725f5265706f72745f41434b\
             3023a021a11f1a04544553541a175472616e736665725f5365745f54696d655f5374616d70\
             a00fa2078601008a008a00850400000000"
        );
        let Pdu::Unconfirmed(pdu) = strict(&octets).unwrap() else {
            panic!("not unconfirmed")
        };
        let UnconfirmedService::InformationReport(report) = pdu.service else {
            panic!("not a report")
        };
        let VariableAccess::Variables(variables) = report.access else {
            panic!("not a list")
        };
        assert_eq!((variables.len(), report.results.len()), (2, 2));
        let results: Vec<_> = report.results.iter().collect();
        let AccessResult::Success(Data::Structure(members)) = results[0] else {
            panic!("not a structure")
        };
        assert_eq!(members.len(), 3);
        assert_eq!(results[1], AccessResult::Success(Data::Integer(0)));

        let names = [&b"Transfer_Report_ACK"[..], b"Transfer_Set_Time_Stamp"]
            .map(|item| VariableSpecification::Name(domain_specific(b"TEST", item)));
        assert!(variables.iter().map(|entry| entry.variable).eq(names));
        // The integer is not in its shortest form, and a list keeps its octets.
        assert_eq!(written(|w| Pdu::Unconfirmed(pdu).encode(w)), octets);
    }

    #[test]
    fn decodes_a_report_that_names_a_variable_list() {
        let octets = hex!("a317a015a10ba1091a04544553541a0141a00680010a830100");
        let report = report(&octets);
        let name = VariableAccess::ListName(domain_specific(b"TEST", b"A"));
        assert_eq!(report.access, name);
        let expected = [
            AccessResult::Failure(DataAccessError(10)),
            AccessResult::Success(Data::Boolean(false)),
        ];
        assert_eq!(report.results.iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn decodes_a_report_with_one_variable_that_names_a_data_set() {
        // Note 16, "A report that names its data set in two ways". The value is one bit string.
        let octets = hex!("a319a017a00f300da00ba1091a04544553541a0141a00484020000");
        let report = report(&octets);
        assert_eq!(report.access, variable(domain_specific(b"TEST", b"A")));
        let bits = BitString {
            unused_bits: 0,
            bytes: &[0x00],
        };
        let expected = [AccessResult::Success(Data::BitString(bits))];
        assert_eq!(report.results.iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn a_report_with_fewer_values_than_variables_decodes() {
        for (octets, counts) in [
            (
                &hex!("a317a015a00e3005a0038001413005a003800142a003850105")[..],
                (2, 1),
            ),
            (
                &hex!("a314a012a00e3005a0038001413005a003800142a000"),
                (2, 0),
            ),
            (&hex!("a313a011a0073005a003800141a006850105850105"), (1, 2)),
        ] {
            let report = report(octets);
            let VariableAccess::Variables(variables) = report.access else {
                panic!("not a list")
            };
            assert_eq!((variables.len(), report.results.len()), counts);
        }
    }

    #[test]
    fn decodes_a_read_request_and_its_response() {
        let octets = hex!("a018020107a413a111a00f300da00ba1091a04544553541a0141");
        let Request::Read(read) = request(&octets) else {
            panic!("not a read")
        };
        assert_eq!(read.access, variable(domain_specific(b"TEST", b"A")));
        assert!(!read.specification_with_result);

        let octets = hex!("a110020107a40ba109a207860100840203a8");
        let Response::Read(read) = response(&octets) else {
            panic!("not a read")
        };
        assert_eq!((read.access, read.results.len()), (None, 1));
        let Some(AccessResult::Success(Data::Structure(members))) = read.results.iter().next()
        else {
            panic!("not a structure")
        };
        assert_eq!(members.len(), 2);
    }

    #[test]
    fn specification_with_result_is_false_if_absent() {
        let access = hex!("a105a103800141");
        let absent = confirmed(0xA0, &element(0xA4, &access));
        for (field, expected) in [
            (&[][..], false),
            (&hex!("800100"), false),
            (&hex!("800101"), true),
            (&hex!("8001ff"), true),
        ] {
            let octets = confirmed(0xA0, &element(0xA4, &[field, &access].concat()));
            let Request::Read(read) = request(&octets) else {
                panic!("not a read")
            };
            assert_eq!(read.specification_with_result, expected, "{field:02X?}");
            // The encoder writes the field only if it is true.
            let again = written(|w| request_pdu(Request::Read(read)).encode(w));
            assert_eq!(again == absent, !expected);
        }
    }

    #[test]
    fn a_read_response_can_hold_a_failure_and_a_value() {
        let octets = hex!("a10d020107a408a10680010a850105");
        let Response::Read(read) = response(&octets) else {
            panic!("not a read")
        };
        let expected = [
            AccessResult::Failure(DataAccessError::OBJECT_NON_EXISTENT),
            AccessResult::Success(Data::Integer(5)),
        ];
        assert_eq!(read.results.iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn decodes_a_write_request_with_a_structure_of_12_members() {
        // Note 09, section 2. The types are those of note 01, section 3.5, and each value is zero.
        let octets = hex!(
            "a045020107a540a00f300da00ba1091a04544553541a0141a02da22ba2078601008a008a00\
             85010085010085010085010085010084020300830100830100830100830100850100"
        );
        let Request::Write(write) = request(&octets) else {
            panic!("not a write")
        };
        assert_eq!(write.access, variable(domain_specific(b"TEST", b"A")));
        let values: Vec<_> = write.data.iter().collect();
        let [Data::Structure(members)] = values[..] else {
            panic!("not one structure: {values:?}")
        };
        assert_eq!(members.len(), 12);
        let members: Vec<_> = members.iter().collect();
        assert!(matches!(members[0], Data::Structure(name) if name.len() == 3));
        assert_eq!(members[11], Data::Integer(0));
        let pdu = request_pdu(Request::Write(write));
        assert_eq!(written(|w| pdu.encode(w)), octets);
    }

    #[test]
    fn decodes_a_write_response_with_a_success_and_a_failure() {
        let octets = hex!("a10a020107a5058100800103");
        let Pdu::ConfirmedResponse(pdu) = strict(&octets).unwrap() else {
            panic!("not a response")
        };
        let Response::Write(response) = pdu.service else {
            panic!("not a write")
        };
        let results: Vec<_> = response.results.iter().collect();
        assert_eq!(
            results,
            [
                WriteResult::Success,
                WriteResult::Failure(DataAccessError(3))
            ]
        );
    }

    #[test]
    fn accepts_the_encodings_of_real_peers() {
        // Indefinite lengths, integers that are not in their shortest form, a long length, and a
        // boolean that is not `FF`.
        let list = variable(ObjectName::VmdSpecific(id(b"A")));
        let input = hex!("a08002020007a480800101a180a0803080a080800141000000000000000000000000");
        let Request::Read(read) = request(&input) else {
            panic!("not a read")
        };
        assert!(read.specification_with_result);
        let VariableAccess::Variables(variables) = read.access else {
            panic!("not a list")
        };
        let VariableAccess::Variables(expected) = list else {
            panic!("not a list")
        };
        assert!(variables.iter().eq(expected.iter()));

        let input = hex!("a18002020007a480a080a18080014100000000a1808002000385020005000000000000");
        let Response::Read(read) = response(&input) else {
            panic!("not a read")
        };
        assert_eq!(read.access, Some(LIST_NAME));
        let values = [
            AccessResult::Failure(DataAccessError(3)),
            AccessResult::Success(Data::Integer(5)),
        ];
        assert!(read.results.iter().eq(values));

        let input = hex!("a08002020007a580a0803080a080800141000000000000a08085020005000000000000");
        let Request::Write(write) = request(&input) else {
            panic!("not a write")
        };
        let VariableAccess::Variables(variables) = write.access else {
            panic!("not a list")
        };
        assert!(variables.iter().eq(expected.iter()));
        assert!(write.data.iter().eq([Data::Integer(5)]));

        let input = hex!("a18002020007a5808181008002000300000000");
        let Response::Write(write) = response(&input) else {
            panic!("not a write")
        };
        let expected = [
            WriteResult::Success,
            WriteResult::Failure(DataAccessError(3)),
        ];
        assert!(write.results.iter().eq(expected));

        let input = hex!("a380a080a1808001410000a08085020005000000000000");
        let report = report(&input);
        assert_eq!(report.access, LIST_NAME);
        assert!(report.results.iter().eq([values[1]]));
    }

    #[test]
    fn a_tag_that_is_not_permitted_is_an_error() {
        let tag_error = |offset| wrong(DecodeErrorKind::InvalidTag, offset);
        let (name, result) = (hex!("a103800141"), hex!("a103850105"));
        // The variable access of each service.
        for tag in tags_except(&[0xA0, 0xA1]) {
            let access = [tag, 0x00];
            let explicit = [&element(0xA0, &access)[..], &result].concat();
            for (input, offset) in [
                (confirmed(0xA0, &element(0xA4, &element(0xA1, &access))), 9),
                (confirmed(0xA1, &element(0xA4, &explicit)), 9),
                (confirmed(0xA0, &element(0xA5, &access)), 7),
                (element(0xA3, &element(0xA0, &access)), 4),
            ] {
                assert_eq!(strict(&input), tag_error(offset), "{input:02X?}");
            }
        }
        // The second field of a write request and of an information report.
        for tag in tags_except(&[0xA0]) {
            let fields = [&name[..], &[tag, 0x00]].concat();
            let input = confirmed(0xA0, &element(0xA5, &fields));
            assert_eq!(strict(&input), tag_error(12), "{input:02X?}");
            let input = element(0xA3, &element(0xA0, &fields));
            assert_eq!(strict(&input), tag_error(9), "{input:02X?}");
        }
        for tag in tags_except(&[0x80, 0x81]) {
            let input = confirmed(0xA1, &element(0xA5, &[tag, 0x00]));
            assert_eq!(strict(&input), tag_error(7), "{input:02X?}");
        }
        // The fields of a read request and of a read response in the other form.
        for (pdu, tag) in [(0xA0, 0xA0), (0xA0, 0x81), (0xA1, 0x80), (0xA1, 0x81)] {
            let input = confirmed(pdu, &element(0xA4, &[tag, 0x00]));
            assert_eq!(strict(&input), tag_error(7), "{input:02X?}");
        }
        // The services in the other form.
        for (pdu, tag) in [(0xA0, 0x84), (0xA0, 0x85), (0xA1, 0x84), (0xA1, 0x85)] {
            assert_eq!(strict(&confirmed(pdu, &[tag, 0x00])), tag_error(5));
        }
        assert_eq!(strict(&hex!("a3028000")), tag_error(2));
    }

    #[test]
    fn rejects_wrong_lengths_and_values() {
        let length = DecodeErrorKind::InvalidLength;
        let value = DecodeErrorKind::InvalidValue;
        let two_names = hex!("a10aa103800141a103800142");
        for (input, kind) in [
            // `specificationWithResult` with no octet, and with two octets.
            (
                confirmed(0xA0, &element(0xA4, &hex!("8000a105a103800141"))),
                value,
            ),
            (
                confirmed(0xA0, &element(0xA4, &hex!("8002ffffa105a103800141"))),
                value,
            ),
            // An explicit tag with no element, and with two elements.
            (confirmed(0xA0, &element(0xA4, &hex!("a100"))), value),
            (confirmed(0xA0, &element(0xA4, &two_names)), value),
            (
                confirmed(0xA1, &element(0xA4, &hex!("a000a103850105"))),
                value,
            ),
            // An error with no code, and a success with content.
            (confirmed(0xA1, &element(0xA5, &hex!("8000"))), value),
            (confirmed(0xA1, &element(0xA5, &hex!("810100"))), length),
        ] {
            assert_eq!(strict(&input), wrong(kind, 7), "{input:02X?}");
        }
    }

    #[test]
    fn a_missing_field_is_an_error() {
        let (name, list) = (hex!("a103800141"), hex!("a0073005a003800141"));
        let (request, response) = (0xA0, 0xA1);
        let missing = |offset| wrong(DecodeErrorKind::InvalidValue, offset);
        for (pdu, service, fields) in [
            // A read request with no variable access, and a read response with no list of results.
            (request, 0xA4, &[][..]),
            (request, 0xA4, &hex!("8001ff")),
            (response, 0xA4, &[]),
            (response, 0xA4, &hex!("a005a103800141")),
            // A write request with no field, and with only its variable access.
            (request, 0xA5, &[]),
            (request, 0xA5, &name),
            (request, 0xA5, &list),
        ] {
            let input = confirmed(pdu, &element(service, fields));
            assert_eq!(strict(&input), missing(5), "{input:02X?}");
            let indefinite = [&[service, 0x80], fields, &[0x00, 0x00]].concat();
            let input = confirmed(pdu, &indefinite);
            assert_eq!(strict(&input), missing(5), "{input:02X?}");
        }
        for fields in [&[][..], &name, &list] {
            let input = element(0xA3, &element(0xA0, fields));
            assert_eq!(strict(&input), missing(2), "{input:02X?}");
        }
    }

    #[test]
    fn an_unknown_field_follows_the_two_modes() {
        let read_request = request_pdu(Request::Read(ReadRequest::new(LIST_NAME)));
        let read_response = response_pdu(Response::Read(ReadResponse::new(one_result())));
        let write = request_pdu(Request::Write(WriteRequest::new(LIST_NAME, one_value())));
        let report = report_pdu(LIST_NAME, one_result());
        for (input, deviations, expected) in [
            (
                confirmed(0xA0, &element(0xA4, &hex!("8200a105a1038001410500"))),
                &[(2, 7), (5, 16)][..],
                read_request,
            ),
            (
                confirmed(0xA1, &element(0xA4, &hex!("a103850105a200"))),
                &[(2, 12)],
                read_response,
            ),
            // After the last field, a second list of values is also unknown.
            (
                confirmed(0xA0, &element(0xA5, &hex!("a103800141a003850105a0008100"))),
                &[(0, 17), (1, 19)],
                write,
            ),
            (
                element(0xA3, &element(0xA0, &hex!("a103800141a003850105a0000500"))),
                &[(0, 14), (5, 16)],
                report,
            ),
        ] {
            assert_deviations(decode, &input, &unknown_fields(deviations), &Ok(expected));
        }
    }

    #[test]
    fn a_field_in_the_wrong_order_follows_the_two_modes() {
        let order = Deviation::FieldOrder { layer: Layer::Mms };
        let read_request = request_pdu(Request::Read(ReadRequest {
            specification_with_result: true,
            access: LIST_NAME,
        }));
        let read_response = response_pdu(Response::Read(ReadResponse {
            access: Some(LIST_NAME),
            results: one_result(),
        }));
        let repeated = |offset| wrong(DecodeErrorKind::InvalidValue, offset);
        for (pdu, fields, offset, expected) in [
            (
                0xA0,
                &hex!("a105a1038001418001ff")[..],
                14,
                Ok(read_request),
            ),
            (
                0xA1,
                &hex!("a103850105a005a103800141"),
                12,
                Ok(read_response),
            ),
            // A field that occurs two times.
            (0xA0, &hex!("8001ff8001ffa105a103800141"), 10, repeated(10)),
            (0xA1, &hex!("a103850105a103850105"), 12, repeated(12)),
        ] {
            let input = confirmed(pdu, &element(0xA4, fields));
            assert_deviations(decode, &input, &[(order, offset)], &expected);
        }
    }

    #[test]
    fn a_name_that_is_not_standard_follows_the_two_modes() {
        let dot = Deviation::MmsIdentifierCharacter { octet: b'.' };
        let name = VariableAccess::ListName(ObjectName::VmdSpecific(id(b".")));
        let expected = Ok(report_pdu(name, one_result()));
        let input = hex!("a30ca00aa10380012ea003850105");
        assert_deviations(decode, &input, &[(dot, 6)], &expected);
    }

    #[test]
    fn a_service_has_the_limits_of_the_caller() {
        // The last element is the name of a variable in the read request, a success in the write
        // response, and a boolean in a structure in the other three.
        let read_response = hex!("a10c020107a407a105a203830100");
        let write_request = hex!("a011020107a50ca103800141a005a203830100");
        let report = hex!("a30ea00ca103800141a005a203830100");
        for (input, elements, levels, last) in [
            (&hex!("a010020107a40ba109a0073005a003800141")[..], 8, 7, 15),
            (&read_response, 6, 5, 11),
            (&write_request, 8, 5, 16),
            (&hex!("a107020107a5028100"), 4, 3, 7),
            (&report, 7, 5, 13),
        ] {
            assert_ber_limits(decode, input, (elements, levels), last);
        }
        // The first value of a list has the depth 1, and the length applies to each value.
        for (input, offset) in [
            (&read_response[..], 11),
            (&write_request, 16),
            (&report, 13),
        ] {
            for mode in MODES {
                let limits = LIMITS.with_max_mms_data_depth(2).with_max_mms_value_len(1);
                assert!(run(decode, mode, &limits, input).0.is_ok());
                for (limits, kind) in [
                    (
                        LIMITS.with_max_mms_data_depth(1),
                        DecodeErrorKind::DepthExceeded,
                    ),
                    (LIMITS.with_max_mms_value_len(0), DecodeErrorKind::SizeLimit),
                ] {
                    assert_eq!(run(decode, mode, &limits, input).0, wrong(kind, offset));
                }
            }
        }
    }

    #[test]
    fn a_view_from_encoded_items_examines_them() {
        let items = [
            WriteResult::Success,
            WriteResult::Failure(DataAccessError(-129)),
            WriteResult::Failure(DataAccessError(300)),
        ];
        let content = hex!("81008002ff7f8002012c");
        let results = WriteResults {
            content: &content,
            len: 3,
        };
        assert_both(WriteResults::from_encoded, &content, &Ok(results));
        let octets = confirmed(0xA1, &element(0xA5, &content));
        let decoded = Response::Write(WriteResponse { results });
        assert_eq!(response(&octets), decoded);
        assert_eq!(results.iter().collect::<Vec<_>>(), items);
        assert_eq!((results.len(), results.is_empty()), (3, false));
        assert_eq!(results.as_bytes(), content);

        // An item that ends too early, an item with a wrong tag, and an error with no code.
        let truncated = Err(ber_error(DecodeErrorKind::Truncated, 2));
        assert_both(WriteResults::from_encoded, &content[..5], &truncated);
        let invalid = |kind| Err(mms_error(kind, 2));
        let tag = invalid(DecodeErrorKind::InvalidTag);
        assert_both(WriteResults::from_encoded, &hex!("81008200"), &tag);
        let value = invalid(DecodeErrorKind::InvalidValue);
        assert_both(WriteResults::from_encoded, &hex!("81008000"), &value);

        // A list with no item.
        let empty = run(WriteResults::from_encoded, Mode::Strict, &LIMITS, &[]).0;
        let empty = empty.unwrap();
        assert_eq!((empty.len(), empty.is_empty()), (0, true));
        assert_eq!(empty.iter().next(), None);
    }

    #[test]
    fn a_view_from_encoded_items_has_the_ber_limits_of_the_caller() {
        assert_ber_limits(WriteResults::from_encoded, &hex!("8100"), (1, 1), 0);
        let limits = LIMITS.with_max_ber_elements(1);
        let input = hex!("81008100");
        let result = run(WriteResults::from_encoded, Mode::Strict, &limits, &input).0;
        let expected = Err(ber_error(DecodeErrorKind::ElementLimit, 2));
        assert_eq!(result, expected);
    }

    /// Returns lists of results: an empty one, a short one, and one whose length has two octets.
    fn lists_of_results() -> [Vec<AccessResult<'static>>; 3] {
        let value = AccessResult::Success(Data::Integer(5));
        let failure = AccessResult::Failure(DataAccessError(3));
        let long = AccessResult::Success(Data::OctetString(&[0xAA; 200]));
        [vec![], vec![failure, value], vec![long, value]]
    }

    /// Writes the results as a caller does before it wraps them.
    fn encode_items(items: &[AccessResult<'_>], w: &mut Writer<'_>) -> Result<(), EncodeError> {
        items.iter().rev().try_for_each(|item| item.encode(w))
    }

    #[test]
    fn wrap_information_report_gives_the_octets_of_encode() {
        for access in [LIST_NAME, variable(domain_specific(b"TEST", b"A"))] {
            for items in lists_of_results() {
                let octets = written(|w| {
                    encode_items(&items, w)?;
                    wrap_information_report(w, &access)
                });
                let pdu = report_pdu(access, results(&items));
                assert_eq!(octets, written(|w| pdu.encode(w)));
                assert_eq!(strict(&octets), Ok(pdu));
            }
        }
    }

    #[test]
    fn wrap_read_response_gives_the_octets_of_encode() {
        for invoke_id in [0, 7, u32::MAX] {
            for items in lists_of_results() {
                let octets = written(|w| {
                    encode_items(&items, w)?;
                    wrap_read_response(w, invoke_id)
                });
                let read = Response::Read(ReadResponse::new(results(&items)));
                let pdu = Pdu::ConfirmedResponse(ConfirmedResponse::new(invoke_id, read));
                assert_eq!(octets, written(|w| pdu.encode(w)));
                assert_eq!(strict(&octets), Ok(pdu));
            }
        }
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        type Wrap = fn(&mut Writer<'_>) -> Result<(), EncodeError>;
        for (_, pdu) in pdus() {
            assert_all_or_none(|w| pdu.encode(w));
        }
        assert_all_or_none(|w| WriteResult::Success.encode(w));
        assert_all_or_none(|w| WriteResult::Failure(DataAccessError(3)).encode(w));

        // The two functions that wrap all octets of the writer.
        let report: Wrap = |w| wrap_information_report(w, &LIST_NAME);
        let response: Wrap = |w| wrap_read_response(w, 7);
        for wrap in [report, response] {
            for items in lists_of_results() {
                let before = written(|w| encode_items(&items, w));
                let all = written(|w| w.prepend(&before).and_then(|()| wrap(w)));
                for size in before.len()..all.len() {
                    let mut buf = vec![0; size];
                    let mut w = Writer::new(&mut buf);
                    w.prepend(&before).unwrap();
                    assert_eq!(wrap(&mut w), Err(EncodeError::BufferFull));
                    assert_eq!(w.as_bytes(), before);
                }
                let mut buf = vec![0; all.len()];
                let mut w = Writer::new(&mut buf);
                w.prepend(&before).unwrap();
                assert_eq!((wrap(&mut w), w.as_bytes()), (Ok(()), &all[..]));
            }
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        let Some(pdu) = check_modes(decode, input) else {
            return;
        };
        let octets = written(|w| pdu.encode(w));
        assert!(octets.len() <= input.len());
        assert_eq!(run(decode, Mode::Tolerant, &LIMITS, &octets).0, Ok(pdu));
        if let Pdu::ConfirmedResponse(pdu) = pdu
            && let Response::Write(WriteResponse { results }) = pdu.service
        {
            assert_eq!(results.iter().count(), results.len());
            let items: Vec<_> = results.iter().collect();
            let again = view(&items, WriteResult::encode, WriteResults::from_encoded);
            assert!(again.iter().eq(items));
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        let others = [
            &hex!("a08002020007a480800101a180a0803080a080800141000000000000000000000000")[..],
            &hex!("a18002020007a480a080a18080014100000000a1808002000385020005000000000000"),
            &hex!("a08002020007a580a0803080a080800141000000000000a08085020005000000000000"),
            &hex!("a18002020007a5808181008002000300000000"),
            &hex!("a380a080a1808001410000a08085020005000000000000"),
            // Fields after the last one.
            &hex!("a013020107a50ea103800141a003850105a0000500"),
        ];
        for vector in pdus().map(|(octets, _)| octets).into_iter().chain(others) {
            for_each_change(vector, check);
        }
    }

    /// Octets that look like a PDU with one of the services.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let access = select(vec![
            hex!("a103800141").to_vec(),
            hex!("a0073005a003800141").to_vec(),
        ]);
        let explicit = (select(vec![0xA0, 0xA1]), access.clone());
        let list = (
            select(vec![0xA0, 0xA1]),
            vec(
                select(vec![&hex!("80010a")[..], &hex!("850105"), &hex!("8100")]),
                0..3,
            ),
        );
        let field = prop_oneof![
            4 => access,
            4 => explicit.prop_map(|(tag, access)| element(tag, &access)),
            4 => list.prop_map(|(tag, items)| element(tag, &items.concat())),
            1 => Just(hex!("8001ff").to_vec()),
            1 => Just(hex!("8100").to_vec()),
            1 => (any::<u8>(), vec(any::<u8>(), 0..3))
                .prop_map(|(tag, octets)| element(tag, &octets)),
        ];
        let service = select(vec![
            (0xA0, 0xA4),
            (0xA0, 0xA5),
            (0xA1, 0xA4),
            (0xA1, 0xA5),
            (0xA3, 0xA0),
        ]);
        (service, vec(field, 0..4)).prop_map(|((pdu, service), fields)| {
            let service = element(service, &fields.concat());
            if pdu == 0xA3 {
                element(pdu, &service)
            } else {
                confirmed(pdu, &service)
            }
        })
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_octets()],
        ) {
            check(&input);
        }

        #[test]
        fn an_encoded_service_decodes_to_the_same_service(
            request in arb_access_request(),
            response in arb_access_response(),
            report in arb_report(),
        ) {
            let report = Pdu::Unconfirmed(Unconfirmed::new(report));
            for pdu in [request_pdu(request), response_pdu(response), report] {
                assert_decodes_again(&pdu);
            }
        }
    }
}
