// SPDX-License-Identifier: GPL-3.0-or-later

//! The initiate PDUs, which open an MMS association, and the names of the services.
//!
//! The request and the response have the same fields. Each peer gives its limits and the services
//! that it supports:
//!
//! ```
//! use tase2::ber::BitString;
//! use tase2::mms::initiate::{Initiate, cbb, service_bit, service_bit_name};
//!
//! // The bits 0, 1, and 2 of the parameter CBB, and the bits 4 and 5 of the services.
//! let parameters = BitString { unused_bits: 5, bytes: &[0xE0, 0x00] };
//! let services = BitString { unused_bits: 2, bytes: &[0x0C] };
//! let request = Initiate::new(5, 5, 1, parameters, services);
//!
//! assert!(request.parameter_cbb.bit(cbb::VNAM));
//! assert!(request.services_supported.bit(service_bit::READ));
//! assert_eq!(service_bit_name(service_bit::READ), Some("read"));
//! ```
//!
//! # The numbers of the services
//!
//! There are three number spaces, and each one has its own function for the names:
//!
//! | Number | Function |
//! |---|---|
//! | The service number of a confirmed request or response | [`confirmed_service_name`] |
//! | The service number of an unconfirmed PDU | [`unconfirmed_service_name`] |
//! | The bit of [`Initiate::services_supported`] | [`service_bit_name`] |
//!
//! The numbers 0 to 77 are the same in the first and in the last one. For example, the bit 80 is
//! `eventNotification`, but the confirmed service 80 is `getDataExchangeAttributes`.
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::{integer_field, layout, mms_error};
use crate::ber::fields::{Layout, read_fields};
use crate::ber::{BitString, Reader, Tag, Tlv, Writer};
use crate::dialect::DecodeCtx;
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};

const LOCAL_DETAIL: Tag = Tag::context(0);
const MAX_OUTSTANDING_CALLING: Tag = Tag::context(1);
const MAX_OUTSTANDING_CALLED: Tag = Tag::context(2);
const NESTING_LEVEL: Tag = Tag::context(3);
const DETAIL: Tag = Tag::context(4).constructed();

// The fields of the detail.
const VERSION: Tag = Tag::context(0);
const PARAMETER_CBB: Tag = Tag::context(1);
const SERVICES_SUPPORTED: Tag = Tag::context(2);

const INITIATE_FIELDS: Layout<5> = layout([
    LOCAL_DETAIL,
    MAX_OUTSTANDING_CALLING,
    MAX_OUTSTANDING_CALLED,
    NESTING_LEVEL,
    DETAIL,
]);

/// The decoder skips the additional services, the additional CBB, and the privilege class, which
/// only one source has.
const DETAIL_FIELDS: Layout<3> = Layout {
    skip: &[3, 4, 5],
    ..layout([VERSION, PARAMETER_CBB, SERVICES_SUPPORTED])
};

/// The content of an initiate request or an initiate response.
///
/// The local detail, the two limits, and the nesting level can be zero or negative. The decoder
/// does not examine the range of these values, so a user of them must do that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Initiate<'a> {
    /// The maximum size of an MMS PDU, in octets. The request has the value of the calling peer,
    /// and the response has the value of the called peer.
    pub local_detail: Option<i64>,
    /// The maximum number of outstanding services for the calling peer.
    pub max_outstanding_calling: i64,
    /// The maximum number of outstanding services for the called peer.
    pub max_outstanding_called: i64,
    /// The maximum nesting level of data.
    pub nesting_level: Option<i64>,
    /// The version of MMS.
    pub version: i64,
    /// The parameters that the peer supports. The module [`cbb`] has the numbers of the bits. CBB
    /// is the abbreviation for conformance building block.
    pub parameter_cbb: BitString<'a>,
    /// The services that the peer supports. The module [`service_bit`] has the numbers of the bits.
    pub services_supported: BitString<'a>,
}

impl<'a> Initiate<'a> {
    /// Makes the content of an initiate PDU from its required fields.
    #[must_use]
    pub const fn new(
        max_outstanding_calling: i64,
        max_outstanding_called: i64,
        version: i64,
        parameter_cbb: BitString<'a>,
        services_supported: BitString<'a>,
    ) -> Self {
        Self {
            local_detail: None,
            max_outstanding_calling,
            max_outstanding_called,
            nesting_level: None,
            version,
            parameter_cbb,
            services_supported,
        }
    }
}

/// The bit numbers of the parameter CBB.
///
/// The sources disagree on the bit 8, and the bit 9 is reserved. Only one source has the bits after
/// the bit 10.
pub mod cbb {
    /// The bit `str1`.
    pub const STR1: usize = 0;
    /// The bit `str2`.
    pub const STR2: usize = 1;
    /// The bit `vnam`.
    pub const VNAM: usize = 2;
    /// The bit `valt`.
    pub const VALT: usize = 3;
    /// The bit `vadr`.
    pub const VADR: usize = 4;
    /// The bit `vsca`.
    pub const VSCA: usize = 5;
    /// The bit `tpy`.
    pub const TPY: usize = 6;
    /// The bit `vlis`.
    pub const VLIS: usize = 7;
    /// The bit `cei`.
    pub const CEI: usize = 10;
}

/// The bit numbers of the supported services, which are also the service numbers up to 77.
///
/// The module has a constant only for some of the services. [`service_bit_name`] knows each bit.
pub mod service_bit {
    /// The service `status`.
    pub const STATUS: usize = 0;
    /// The service `getNameList`.
    pub const GET_NAME_LIST: usize = 1;
    /// The service `identify`.
    pub const IDENTIFY: usize = 2;
    /// The service `read`.
    pub const READ: usize = 4;
    /// The service `write`.
    pub const WRITE: usize = 5;
    /// The service `getVariableAccessAttributes`.
    pub const GET_VARIABLE_ACCESS_ATTRIBUTES: usize = 6;
    /// The service `defineNamedVariableList`.
    pub const DEFINE_NAMED_VARIABLE_LIST: usize = 11;
    /// The service `getNamedVariableListAttributes`.
    pub const GET_NAMED_VARIABLE_LIST_ATTRIBUTES: usize = 12;
    /// The service `deleteNamedVariableList`.
    pub const DELETE_NAMED_VARIABLE_LIST: usize = 13;
    /// The unconfirmed service `unsolicitedStatus`.
    pub const UNSOLICITED_STATUS: usize = 78;
    /// The unconfirmed service `informationReport`.
    pub const INFORMATION_REPORT: usize = 79;
    /// The unconfirmed service `eventNotification`.
    pub const EVENT_NOTIFICATION: usize = 80;
    /// The service `conclude`, which has its own PDUs.
    pub const CONCLUDE: usize = 83;
    /// The service `cancel`, which has its own PDUs.
    pub const CANCEL: usize = 84;
}

/// Returns the name of a confirmed service number, or `None` if the number has no name.
///
/// The number 79 is reserved. Only one source has the numbers after 77.
#[must_use]
pub const fn confirmed_service_name(number: u32) -> Option<&'static str> {
    Some(match number {
        0..=77 => return shared_service_name(number as usize),
        78 => "additionalService",
        80 => "getDataExchangeAttributes",
        81 => "exchangeData",
        82 => "defineAccessControlList",
        83 => "getAccessControlListAttributes",
        84 => "reportAccessControlledObjects",
        85 => "deleteAccessControlList",
        86 => "changeAccessControl",
        _ => return None,
    })
}

/// Returns the name of an unconfirmed service number, which is 0, 1, or 2, or `None` for another
/// number.
#[must_use]
pub const fn unconfirmed_service_name(number: u32) -> Option<&'static str> {
    Some(match number {
        0 => "informationReport",
        1 => "unsolicitedStatus",
        2 => "eventNotification",
        _ => return None,
    })
}

/// Returns the name of a bit of the supported services, or `None` if the bit has no name.
///
/// Only one source has the bits after 84.
#[must_use]
pub const fn service_bit_name(bit: usize) -> Option<&'static str> {
    Some(match bit {
        0..=77 => return shared_service_name(bit),
        service_bit::UNSOLICITED_STATUS => "unsolicitedStatus",
        service_bit::INFORMATION_REPORT => "informationReport",
        service_bit::EVENT_NOTIFICATION => "eventNotification",
        81 => "attachToEventCondition",
        82 => "attachToSemaphore",
        service_bit::CONCLUDE => "conclude",
        service_bit::CANCEL => "cancel",
        85 => "getDataExchangeAttributes",
        86 => "exchangeData",
        87 => "defineAccessControlList",
        88 => "getAccessControlListAttributes",
        89 => "reportAccessControlledObjects",
        90 => "deleteAccessControlList",
        91 => "alterAccessControl",
        92 => "reconfigureProgramInvocation",
        _ => return None,
    })
}

/// Returns the name of a number from 0 to 77, which is a confirmed service and also its bit.
const fn shared_service_name(number: usize) -> Option<&'static str> {
    Some(match number {
        0 => "status",
        1 => "getNameList",
        2 => "identify",
        3 => "rename",
        4 => "read",
        5 => "write",
        6 => "getVariableAccessAttributes",
        7 => "defineNamedVariable",
        8 => "defineScatteredAccess",
        9 => "getScatteredAccessAttributes",
        10 => "deleteVariableAccess",
        11 => "defineNamedVariableList",
        12 => "getNamedVariableListAttributes",
        13 => "deleteNamedVariableList",
        14 => "defineNamedType",
        15 => "getNamedTypeAttributes",
        16 => "deleteNamedType",
        17 => "input",
        18 => "output",
        19 => "takeControl",
        20 => "relinquishControl",
        21 => "defineSemaphore",
        22 => "deleteSemaphore",
        23 => "reportSemaphoreStatus",
        24 => "reportPoolSemaphoreStatus",
        25 => "reportSemaphoreEntryStatus",
        26 => "initiateDownloadSequence",
        27 => "downloadSegment",
        28 => "terminateDownloadSequence",
        29 => "initiateUploadSequence",
        30 => "uploadSegment",
        31 => "terminateUploadSequence",
        32 => "requestDomainDownload",
        33 => "requestDomainUpload",
        34 => "loadDomainContent",
        35 => "storeDomainContent",
        36 => "deleteDomain",
        37 => "getDomainAttributes",
        38 => "createProgramInvocation",
        39 => "deleteProgramInvocation",
        40 => "start",
        41 => "stop",
        42 => "resume",
        43 => "reset",
        44 => "kill",
        45 => "getProgramInvocationAttributes",
        46 => "obtainFile",
        47 => "defineEventCondition",
        48 => "deleteEventCondition",
        49 => "getEventConditionAttributes",
        50 => "reportEventConditionStatus",
        51 => "alterEventConditionMonitoring",
        52 => "triggerEvent",
        53 => "defineEventAction",
        54 => "deleteEventAction",
        55 => "getEventActionAttributes",
        56 => "reportEventActionStatus",
        57 => "defineEventEnrollment",
        58 => "deleteEventEnrollment",
        59 => "alterEventEnrollment",
        60 => "reportEventEnrollmentStatus",
        61 => "getEventEnrollmentAttributes",
        62 => "acknowledgeEventNotification",
        63 => "getAlarmSummary",
        64 => "getAlarmEnrollmentSummary",
        65 => "readJournal",
        66 => "writeJournal",
        67 => "initializeJournal",
        68 => "reportJournalStatus",
        69 => "createJournal",
        70 => "deleteJournal",
        71 => "getCapabilityList",
        72 => "fileOpen",
        73 => "fileRead",
        74 => "fileClose",
        75 => "fileRename",
        76 => "fileDelete",
        77 => "fileDirectory",
        _ => return None,
    })
}

/// Decodes the content of an initiate request or an initiate response. The caller examines the tag,
/// which is the only difference between the two. `parent` is the reader that returned `tlv`.
#[cfg_attr(not(test), expect(dead_code, reason = "Task 5 uses it"))]
pub(crate) fn decode_initiate<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Initiate<'a>, DecodeError> {
    let required = |field: Option<Tlv<'a>>, parent: &Tlv<'_>| {
        field.ok_or(mms_error(DecodeErrorKind::InvalidValue, parent.offset))
    };
    let mut fields = parent.enter(tlv)?;
    let [local_detail, calling, called, nesting_level, detail] =
        read_fields(&mut fields, &INITIATE_FIELDS, ctx)?;
    let (calling, called) = (required(calling, tlv)?, required(called, tlv)?);
    let detail = required(detail, tlv)?;
    let [version, parameters, services] =
        read_fields(&mut fields.enter(&detail)?, &DETAIL_FIELDS, ctx)?;
    Ok(Initiate {
        local_detail: local_detail.as_ref().map(integer_field).transpose()?,
        max_outstanding_calling: integer_field(&calling)?,
        max_outstanding_called: integer_field(&called)?,
        nesting_level: nesting_level.as_ref().map(integer_field).transpose()?,
        version: integer_field(&required(version, &detail)?)?,
        parameter_cbb: bit_string(&required(parameters, &detail)?)?,
        services_supported: bit_string(&required(services, &detail)?)?,
    })
}

fn bit_string<'a>(tlv: &Tlv<'a>) -> Result<BitString<'a>, DecodeError> {
    BitString::from_content(tlv.content).map_err(|kind| mms_error(kind, tlv.offset))
}

/// Writes an initiate PDU with this tag in front of the octets that the writer holds.
///
/// The function does not examine the bit strings, and a decoder can reject the result.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
/// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
#[cfg_attr(not(test), expect(dead_code, reason = "Task 5 uses it"))]
pub(crate) fn encode_initiate(
    initiate: &Initiate<'_>,
    tag: Tag,
    w: &mut Writer<'_>,
) -> Result<(), EncodeError> {
    w.all_or_none(|w| {
        let start = w.mark();
        w.bit_string(SERVICES_SUPPORTED, &initiate.services_supported)?;
        w.bit_string(PARAMETER_CBB, &initiate.parameter_cbb)?;
        w.integer(VERSION, initiate.version)?;
        w.wrap(DETAIL, start)?;
        if let Some(level) = initiate.nesting_level {
            w.integer(NESTING_LEVEL, level)?;
        }
        w.integer(MAX_OUTSTANDING_CALLED, initiate.max_outstanding_called)?;
        w.integer(MAX_OUTSTANDING_CALLING, initiate.max_outstanding_calling)?;
        if let Some(size) = initiate.local_detail {
            w.integer(LOCAL_DETAIL, size)?;
        }
        w.wrap(tag, start)
    })
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::dialect::{Deviation, Mode};
    use crate::error::Layer;
    use crate::mms::testutil::{
        LIMITS, arb_bits, arb_integer, assert_all_or_none, assert_both, assert_deviations,
        check_modes, decode_first, element, for_each_change, run, unknown_fields, written,
    };
    use crate::testdata::{INITIATE_REQUEST, INITIATE_RESPONSE, hex};

    type Outcome<'a> = Result<Initiate<'a>, DecodeError>;

    const REQUEST: Tag = Tag::context(8).constructed();
    const RESPONSE: Tag = Tag::context(9).constructed();

    /// The required fields of an initiate PDU, without its detail.
    const LIMIT_ELEMENTS: [&[u8]; 2] = [&hex!("810105"), &hex!("820106")];

    /// The fields of the detail. Bit 1 of the parameter CBB is set, and bit 4 of the services.
    const DETAIL_ELEMENTS: [&[u8]; 3] = [&hex!("800101"), &hex!("81020540"), &hex!("82020308")];

    /// The value of a PDU with only these fields.
    const SMALL: Initiate<'static> = Initiate {
        local_detail: None,
        max_outstanding_calling: 5,
        max_outstanding_called: 6,
        nesting_level: None,
        version: 1,
        parameter_cbb: BitString {
            unused_bits: 5,
            bytes: &[0x40],
        },
        services_supported: BitString {
            unused_bits: 3,
            bytes: &[0x08],
        },
    };

    fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<'a> {
        decode_first(decode_initiate, input, ctx)
    }

    fn initiate(input: &[u8]) -> Outcome<'_> {
        let result = run(decode, Mode::Strict, &LIMITS, input).0;
        assert_both(decode, input, &result);
        result
    }

    fn wrong(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(mms_error(kind, offset))
    }

    /// Returns a PDU with these fields in front of its detail. The detail starts at the offset 2,
    /// plus the length of the fields.
    fn pdu(fields: &[&[u8]], detail: &[&[u8]]) -> Vec<u8> {
        let detail = element(0xA4, &detail.concat());
        element(0xA8, &[&fields.concat()[..], &detail].concat())
    }

    #[test]
    fn decodes_the_initiate_request_of_the_reference_capture() {
        let request = initiate(INITIATE_REQUEST).unwrap();
        assert_eq!(
            (request.local_detail, request.nesting_level, request.version),
            (Some(32_000), Some(4), 1)
        );
        assert_eq!(
            (
                request.max_outstanding_calling,
                request.max_outstanding_called
            ),
            (20, 20)
        );
        assert_eq!(
            (
                request.parameter_cbb.unused_bits,
                request.parameter_cbb.bytes
            ),
            (5, &[0xFB, 0x00][..])
        );
        assert_eq!(
            (
                request.services_supported.unused_bits,
                request.services_supported.bytes.len()
            ),
            (3, 11)
        );
        for bit in [
            service_bit::GET_NAME_LIST,
            service_bit::IDENTIFY,
            service_bit::READ,
            service_bit::WRITE,
            service_bit::INFORMATION_REPORT,
            service_bit::EVENT_NOTIFICATION,
            service_bit::CONCLUDE,
            service_bit::CANCEL,
        ] {
            assert!(request.services_supported.bit(bit), "bit {bit}");
        }
        assert!(!request.services_supported.bit(service_bit::STATUS));
        assert!(request.parameter_cbb.bit(cbb::VLIS) && !request.parameter_cbb.bit(cbb::VSCA));
    }

    #[test]
    fn the_response_of_the_reference_capture_has_the_same_values() {
        let response = initiate(INITIATE_RESPONSE).unwrap();
        assert_eq!(Ok(response), initiate(INITIATE_REQUEST));
        // The caller gives the tag, which is the only difference between the two PDUs.
        for (tag, octets) in [(REQUEST, INITIATE_REQUEST), (RESPONSE, INITIATE_RESPONSE)] {
            assert_eq!(written(|w| encode_initiate(&response, tag, w)), octets);
        }
    }

    #[test]
    fn an_initiate_without_the_optional_fields_decodes() {
        let octets = pdu(&LIMIT_ELEMENTS, &DETAIL_ELEMENTS);
        assert_eq!(initiate(&octets), Ok(SMALL));
        assert_eq!(written(|w| encode_initiate(&SMALL, REQUEST, w)), octets);

        // Each optional field, without the other one.
        let [calling, called] = LIMIT_ELEMENTS;
        let octets = pdu(&[&hex!("800107"), calling, called], &DETAIL_ELEMENTS);
        let expected = Initiate {
            local_detail: Some(7),
            ..SMALL
        };
        assert_eq!(initiate(&octets), Ok(expected));
        assert_eq!(written(|w| encode_initiate(&expected, REQUEST, w)), octets);
        let octets = pdu(&[calling, called, &hex!("830107")], &DETAIL_ELEMENTS);
        let expected = Initiate {
            nesting_level: Some(7),
            ..SMALL
        };
        assert_eq!(initiate(&octets), Ok(expected));
        assert_eq!(written(|w| encode_initiate(&expected, REQUEST, w)), octets);
    }

    #[test]
    fn a_new_initiate_has_no_optional_field() {
        let new = Initiate::new(5, 6, 1, SMALL.parameter_cbb, SMALL.services_supported);
        assert_eq!(new, SMALL);
    }

    #[test]
    fn skips_the_later_fields_of_the_detail() {
        let [version, parameters, services] = DETAIL_ELEMENTS;
        // The decoder does not examine the form or the content of these fields.
        for later in [
            &hex!("830103")[..],
            &hex!("84020700"),
            &hex!("8500"),
            &hex!("a30101840207808500"),
            &hex!("a3808301050000a501ff"),
        ] {
            let input = pdu(&LIMIT_ELEMENTS, &[version, parameters, services, later]);
            assert_eq!(initiate(&input), Ok(SMALL), "{input:02X?}");
        }
        // The definition has them after the three other fields.
        let order = Deviation::FieldOrder { layer: Layer::Mms };
        for (detail, offsets) in [
            ([version, parameters, &hex!("8300"), services], &[19][..]),
            ([version, &hex!("a500"), parameters, services], &[15, 19]),
        ] {
            let input = pdu(&LIMIT_ELEMENTS, &detail);
            let deviations: Vec<_> = offsets.iter().map(|&offset| (order, offset)).collect();
            assert_deviations(decode, &input, &deviations, &Ok(SMALL));
        }
    }

    #[test]
    fn a_missing_field_is_an_error() {
        let value = DecodeErrorKind::InvalidValue;
        let [calling, called] = LIMIT_ELEMENTS;
        let [version, parameters, services] = DETAIL_ELEMENTS;
        for (input, offset) in [
            // The two limits, and the detail.
            (pdu(&[called], &DETAIL_ELEMENTS), 0),
            (pdu(&[calling], &DETAIL_ELEMENTS), 0),
            (element(0xA8, &LIMIT_ELEMENTS.concat()), 0),
            // The three fields of the detail, which starts at the offset 8.
            (pdu(&LIMIT_ELEMENTS, &[parameters, services]), 8),
            (pdu(&LIMIT_ELEMENTS, &[version, services]), 8),
            (pdu(&LIMIT_ELEMENTS, &[version, parameters]), 8),
            // No field at all.
            (hex!("a800").to_vec(), 0),
            (pdu(&LIMIT_ELEMENTS, &[]), 8),
        ] {
            assert_eq!(initiate(&input), wrong(value, offset), "{input:02X?}");
        }
    }

    #[test]
    fn an_unknown_field_follows_the_two_modes() {
        let [calling, called] = LIMIT_ELEMENTS;
        let [version, parameters, services] = DETAIL_ELEMENTS;
        for (input, deviations) in [
            (
                pdu(&[&hex!("0500"), calling, called], &DETAIL_ELEMENTS),
                &[(5, 2)][..],
            ),
            (
                pdu(&[calling, &hex!("860100"), called], &DETAIL_ELEMENTS),
                &[(6, 5)],
            ),
            (
                pdu(
                    &LIMIT_ELEMENTS,
                    &[&hex!("3000"), version, parameters, services],
                ),
                &[(16, 10)],
            ),
            (
                pdu(
                    &LIMIT_ELEMENTS,
                    &[version, parameters, services, &hex!("86000300")],
                ),
                &[(6, 21), (3, 23)],
            ),
        ] {
            assert_deviations(decode, &input, &unknown_fields(deviations), &Ok(SMALL));
        }
    }

    #[test]
    fn a_field_in_the_wrong_order_follows_the_two_modes() {
        let order = Deviation::FieldOrder { layer: Layer::Mms };
        let [calling, called] = LIMIT_ELEMENTS;
        let [version, parameters, services] = DETAIL_ELEMENTS;
        for (input, offset) in [
            (pdu(&[called, calling], &DETAIL_ELEMENTS), 5),
            (pdu(&LIMIT_ELEMENTS, &[version, services, parameters]), 17),
        ] {
            assert_deviations(decode, &input, &[(order, offset)], &Ok(SMALL));
        }
        // A field that occurs two times.
        for (input, offset) in [
            (pdu(&[calling, calling, called], &DETAIL_ELEMENTS), 5),
            (
                pdu(&LIMIT_ELEMENTS, &[version, version, parameters, services]),
                13,
            ),
        ] {
            let expected = wrong(DecodeErrorKind::InvalidValue, offset);
            assert_deviations(decode, &input, &[(order, offset)], &expected);
        }
    }

    #[test]
    fn rejects_wrong_forms_and_values() {
        let tag = DecodeErrorKind::InvalidTag;
        let value = DecodeErrorKind::InvalidValue;
        let [calling, called] = LIMIT_ELEMENTS;
        for (number, before, after) in [
            (0, &[][..], &LIMIT_ELEMENTS[..]),
            (1, &[], &[called]),
            (2, &[calling], &[]),
            (3, &LIMIT_ELEMENTS, &[]),
        ] {
            let offset = 2 + before.concat().len();
            // The other form, no octet, and nine octets.
            for (field, kind) in [
                (element(0xA0 | number, &hex!("020105")), tag),
                (element(0x80 | number, &[]), value),
                (element(0x80 | number, &[0; 9]), value),
            ] {
                let input = pdu(&[before, &[&field], after].concat(), &DETAIL_ELEMENTS);
                assert_eq!(initiate(&input), wrong(kind, offset), "{input:02X?}");
            }
        }
        let input = element(
            0xA8,
            &[&LIMIT_ELEMENTS.concat()[..], &[0x84, 0x00]].concat(),
        );
        assert_eq!(initiate(&input), wrong(tag, 8));

        // The fields of the detail. A bit string can also have 8 unused bits, which is not valid.
        for (field, index, kind, offset) in [
            (&hex!("a003020101")[..], 0, tag, 10),
            (&hex!("8000"), 0, value, 10),
            (&hex!("a10403020540"), 1, tag, 13),
            (&hex!("8100"), 1, value, 13),
            (&hex!("81020840"), 1, value, 13),
            (&hex!("a20403020540"), 2, tag, 17),
            (&hex!("8200"), 2, value, 17),
            (&hex!("82020840"), 2, value, 17),
        ] {
            let mut detail = DETAIL_ELEMENTS;
            detail[index] = field;
            let input = pdu(&LIMIT_ELEMENTS, &detail);
            assert_eq!(initiate(&input), wrong(kind, offset), "{input:02X?}");
        }
    }

    #[test]
    fn accepts_the_encodings_of_real_peers() {
        // Indefinite lengths, and integers that are not in their shortest form.
        let input = hex!("a8808102000582020006a48080020001810205408202030800000000");
        assert_eq!(initiate(&input), Ok(SMALL));
    }

    /// The names of the services 0 to 77, in the order of their numbers (note 20, section 1).
    const NAMES: &str = "\
        status getNameList identify rename read write getVariableAccessAttributes \
        defineNamedVariable defineScatteredAccess getScatteredAccessAttributes \
        deleteVariableAccess defineNamedVariableList getNamedVariableListAttributes \
        deleteNamedVariableList defineNamedType getNamedTypeAttributes deleteNamedType input \
        output takeControl relinquishControl defineSemaphore deleteSemaphore \
        reportSemaphoreStatus reportPoolSemaphoreStatus reportSemaphoreEntryStatus \
        initiateDownloadSequence downloadSegment terminateDownloadSequence \
        initiateUploadSequence uploadSegment terminateUploadSequence requestDomainDownload \
        requestDomainUpload loadDomainContent storeDomainContent deleteDomain \
        getDomainAttributes createProgramInvocation deleteProgramInvocation start stop resume \
        reset kill getProgramInvocationAttributes obtainFile defineEventCondition \
        deleteEventCondition getEventConditionAttributes reportEventConditionStatus \
        alterEventConditionMonitoring triggerEvent defineEventAction deleteEventAction \
        getEventActionAttributes reportEventActionStatus defineEventEnrollment \
        deleteEventEnrollment alterEventEnrollment reportEventEnrollmentStatus \
        getEventEnrollmentAttributes acknowledgeEventNotification getAlarmSummary \
        getAlarmEnrollmentSummary readJournal writeJournal initializeJournal \
        reportJournalStatus createJournal deleteJournal getCapabilityList fileOpen fileRead \
        fileClose fileRename fileDelete fileDirectory";

    #[test]
    fn names_each_service_number() {
        let names: Vec<_> = NAMES.split_whitespace().collect();
        assert_eq!(names.len(), 78);
        for (number, name) in (0..).zip(&names) {
            assert_eq!(confirmed_service_name(number), Some(*name), "{number}");
        }
        for (bit, name) in names.iter().enumerate() {
            assert_eq!(service_bit_name(bit), Some(*name), "{bit}");
        }

        // The later numbers of the confirmed services. The number 79 is reserved.
        for (number, name) in [
            (78, Some("additionalService")),
            (79, None),
            (80, Some("getDataExchangeAttributes")),
            (81, Some("exchangeData")),
            (82, Some("defineAccessControlList")),
            (83, Some("getAccessControlListAttributes")),
            (84, Some("reportAccessControlledObjects")),
            (85, Some("deleteAccessControlList")),
            (86, Some("changeAccessControl")),
            (87, None),
            (0x1_0000, None),
            (u32::MAX, None),
        ] {
            assert_eq!(confirmed_service_name(number), name, "{number}");
        }

        // Note 20, section 2.
        for (number, name) in [
            (0, Some("informationReport")),
            (1, Some("unsolicitedStatus")),
            (2, Some("eventNotification")),
            (3, None),
            (u32::MAX, None),
        ] {
            assert_eq!(unconfirmed_service_name(number), name, "{number}");
        }

        // The later bits (note 20, section 10).
        for (bit, name) in [
            (78, Some("unsolicitedStatus")),
            (79, Some("informationReport")),
            (80, Some("eventNotification")),
            (81, Some("attachToEventCondition")),
            (82, Some("attachToSemaphore")),
            (83, Some("conclude")),
            (84, Some("cancel")),
            (85, Some("getDataExchangeAttributes")),
            (86, Some("exchangeData")),
            (87, Some("defineAccessControlList")),
            (88, Some("getAccessControlListAttributes")),
            (89, Some("reportAccessControlledObjects")),
            (90, Some("deleteAccessControlList")),
            (91, Some("alterAccessControl")),
            (92, Some("reconfigureProgramInvocation")),
            (93, None),
            (usize::MAX, None),
        ] {
            assert_eq!(service_bit_name(bit), name, "{bit}");
        }
        assert_ne!(confirmed_service_name(80), service_bit_name(80));
    }

    #[test]
    fn each_constant_has_the_number_of_its_bit() {
        for (bit, name) in [
            (service_bit::STATUS, "status"),
            (service_bit::GET_NAME_LIST, "getNameList"),
            (service_bit::IDENTIFY, "identify"),
            (service_bit::READ, "read"),
            (service_bit::WRITE, "write"),
            (
                service_bit::GET_VARIABLE_ACCESS_ATTRIBUTES,
                "getVariableAccessAttributes",
            ),
            (
                service_bit::DEFINE_NAMED_VARIABLE_LIST,
                "defineNamedVariableList",
            ),
            (
                service_bit::GET_NAMED_VARIABLE_LIST_ATTRIBUTES,
                "getNamedVariableListAttributes",
            ),
            (
                service_bit::DELETE_NAMED_VARIABLE_LIST,
                "deleteNamedVariableList",
            ),
            (service_bit::UNSOLICITED_STATUS, "unsolicitedStatus"),
            (service_bit::INFORMATION_REPORT, "informationReport"),
            (service_bit::EVENT_NOTIFICATION, "eventNotification"),
            (service_bit::CONCLUDE, "conclude"),
            (service_bit::CANCEL, "cancel"),
        ] {
            assert_eq!(service_bit_name(bit), Some(name));
        }
        // Note 20, section 10: the names str1, str2, vnam, valt, vadr, vsca, tpy, vlis, and cei.
        let bits = [
            cbb::STR1,
            cbb::STR2,
            cbb::VNAM,
            cbb::VALT,
            cbb::VADR,
            cbb::VSCA,
            cbb::TPY,
            cbb::VLIS,
            cbb::CEI,
        ];
        assert_eq!(bits, [0, 1, 2, 3, 4, 5, 6, 7, 10]);
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        let request = initiate(INITIATE_REQUEST).unwrap();
        for value in [request, SMALL] {
            assert_all_or_none(|w| encode_initiate(&value, REQUEST, w));
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        if let Some(value) = check_modes(decode, input) {
            let octets = written(|w| encode_initiate(&value, REQUEST, w));
            assert!(octets.len() <= input.len());
            assert_eq!(initiate(&octets), Ok(value));
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        let small = pdu(&LIMIT_ELEMENTS, &DETAIL_ELEMENTS);
        for vector in [INITIATE_REQUEST, INITIATE_RESPONSE, &small] {
            for_each_change(vector, check);
        }
    }

    fn arb_initiate() -> impl Strategy<Value = Initiate<'static>> {
        let options = (option::of(arb_integer()), option::of(arb_integer()));
        let integers = (arb_integer(), arb_integer(), arb_integer());
        (options, integers, arb_bits(), arb_bits()).prop_map(
            |(options, integers, parameter_cbb, services_supported)| {
                let (local_detail, nesting_level) = options;
                let (max_outstanding_calling, max_outstanding_called, version) = integers;
                Initiate {
                    local_detail,
                    max_outstanding_calling,
                    max_outstanding_called,
                    nesting_level,
                    version,
                    parameter_cbb,
                    services_supported,
                }
            },
        )
    }

    /// Octets that look like an initiate PDU.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let field = |tags: Vec<u8>| {
            (select(tags), vec(0..8_u8, 1..3)).prop_map(|(tag, octets)| element(tag, &octets))
        };
        let extra = move || vec(field(vec![0x80, 0x82, 0x83, 0x84, 0x85, 0xA5, 0x30]), 0..2);
        (extra(), extra(), extra(), extra()).prop_map(|(first, second, third, fourth)| {
            let [version, parameters, services] = DETAIL_ELEMENTS;
            let detail = [
                version,
                &third.concat(),
                parameters,
                services,
                &fourth.concat(),
            ];
            let fields = [
                &first.concat()[..],
                &LIMIT_ELEMENTS.concat(),
                &second.concat(),
            ];
            pdu(&fields, &detail)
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
        fn an_encoded_initiate_decodes_to_the_same_initiate(value in arb_initiate()) {
            let octets = written(|w| encode_initiate(&value, REQUEST, w));
            prop_assert_eq!(initiate(&octets), Ok(value));
        }
    }
}
