// SPDX-License-Identifier: GPL-3.0-or-later

//! The service error and the reject, which tell a peer why a service or a PDU failed.
//!
//! The PDUs `confirmed-error`, `cancel-error`, `initiate-error`, and `conclude-error` hold a
//! service error. A reject is a PDU of its own, and it is about a PDU that is not valid.
//!
//! ```
//! use tase2::mms::error::{Reject, ServiceError};
//!
//! let error = ServiceError::new(7, 2);
//! assert_eq!(error.class_name(), Some("access"));
//! assert_eq!(error.code_name(), Some("object-non-existent"));
//!
//! let mut reject = Reject::new(1, 1);
//! reject.original_invoke_id = Some(5);
//! assert_eq!(reject.category_name(), Some("confirmed-requestPDU"));
//! assert_eq!(reject.code_name(), Some("unrecognized-service"));
//! ```
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::{
    integer_field, layout, mms_error, only_element, read_next, skip_unknown_field, undecoded,
};
use crate::ber::fields::{Layout, read_fields};
use crate::ber::{Class, Reader, Tag, Tlv, Writer, decode_unsigned};
use crate::dialect::{DecodeCtx, Deviation};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};

// The fields of a service error.
const ERROR_CLASS: Tag = Tag::context(0).constructed();
const ADDITIONAL_CODE: Tag = Tag::context(1);
const ADDITIONAL_DESCRIPTION: Tag = Tag::context(2);
const SERVICE_SPECIFIC: Tag = Tag::context(3).constructed();

const SERVICE_ERROR_FIELDS: Layout<4> = layout([
    ERROR_CLASS,
    ADDITIONAL_CODE,
    ADDITIONAL_DESCRIPTION,
    SERVICE_SPECIFIC,
]);

const REJECT: Tag = Tag::context(4).constructed();

/// The first field of a reject. The tag of the second one gives the category of the reason.
const ORIGINAL_INVOKE_ID: Tag = Tag::context(0);

/// An error class or a category of a reject.
struct Names {
    /// The number of its tag.
    number: u32,
    name: &'static str,
    /// The names of its codes, from the code 0. A code with no name has an empty string.
    codes: &'static [&'static str],
}

/// Each error class.
const CLASSES: [Names; 13] = [
    Names {
        number: 0,
        name: "vmd-state",
        codes: &[
            "other",
            "vmd-state-conflict",
            "vmd-operational-problem",
            "domain-transfer-problem",
            "state-machine-id-invalid",
        ],
    },
    Names {
        number: 1,
        name: "application-reference",
        codes: &[
            "other",
            "application-unreachable",
            "connection-lost",
            "application-reference-invalid",
            "context-unsupported",
        ],
    },
    Names {
        number: 2,
        name: "definition",
        codes: &[
            "other",
            "object-undefined",
            "invalid-address",
            "type-unsupported",
            "type-inconsistent",
            "object-exists",
            "object-attribute-inconsistent",
        ],
    },
    Names {
        number: 3,
        name: "resource",
        codes: &[
            "other",
            "memory-unavailable",
            "processor-resource-unavailable",
            "mass-storage-unavailable",
            "capability-unavailable",
            "capability-unknown",
        ],
    },
    Names {
        number: 4,
        name: "service",
        codes: &[
            "other",
            "primitives-out-of-sequence",
            "object-state-conflict",
            "pdu-size",
            "continuation-invalid",
            "object-constraint-conflict",
        ],
    },
    Names {
        number: 5,
        name: "service-preempt",
        codes: &["other", "timeout", "deadlock", "cancel"],
    },
    Names {
        number: 6,
        name: "time-resolution",
        codes: &["other", "unsupportable-time-resolution"],
    },
    Names {
        number: 7,
        name: "access",
        codes: &[
            "other",
            "object-access-unsupported",
            "object-non-existent",
            "object-access-denied",
            "object-invalidated",
        ],
    },
    Names {
        number: 8,
        name: "initiate",
        codes: &[
            "other",
            "version-incompatible",
            "max-segment-insufficient",
            "max-services-outstanding-calling-insufficient",
            "max-services-outstanding-called-insufficient",
            "service-CBB-insufficient",
            "parameter-CBB-insufficient",
            "nesting-level-insufficient",
        ],
    },
    Names {
        number: 9,
        name: "conclude",
        codes: &["other", "further-communication-required"],
    },
    Names {
        number: 10,
        name: "cancel",
        codes: &["other", "invoke-id-unknown", "cancel-not-possible"],
    },
    Names {
        number: 11,
        name: "file",
        codes: &[
            "other",
            "filename-ambiguous",
            "file-busy",
            "filename-syntax-error",
            "content-type-invalid",
            "position-invalid",
            "file-access-denied",
            "file-non-existent",
            "duplicate-filename",
            "insufficient-space-in-filestore",
        ],
    },
    Names {
        number: 12,
        name: "others",
        codes: &[],
    },
];

/// Each category of a reject.
const CATEGORIES: [Names; 11] = [
    Names {
        number: 1,
        name: "confirmed-requestPDU",
        codes: &[
            "other",
            "unrecognized-service",
            "unrecognized-modifier",
            "invalid-invokeID",
            "invalid-argument",
            "invalid-modifier",
            "max-serv-outstanding-exceeded",
            "",
            "max-recursion-exceeded",
            "value-out-of-range",
        ],
    },
    Names {
        number: 2,
        name: "confirmed-responsePDU",
        codes: &[
            "other",
            "unrecognized-service",
            "invalid-invokeID",
            "invalid-result",
            "",
            "max-recursion-exceeded",
            "value-out-of-range",
        ],
    },
    Names {
        number: 3,
        name: "confirmed-errorPDU",
        codes: &[
            "other",
            "unrecognized-service",
            "invalid-invokeID",
            "invalid-serviceError",
            "value-out-of-range",
        ],
    },
    Names {
        number: 4,
        name: "unconfirmedPDU",
        codes: &[
            "other",
            "unrecognized-service",
            "invalid-argument",
            "max-recursion-exceeded",
            "value-out-of-range",
        ],
    },
    Names {
        number: 5,
        name: "pdu-error",
        codes: &["unknown-pdu-type", "invalid-pdu", "illegal-acse-mapping"],
    },
    Names {
        number: 6,
        name: "cancel-requestPDU",
        codes: &["other", "invalid-invokeID"],
    },
    Names {
        number: 7,
        name: "cancel-responsePDU",
        codes: &["other", "invalid-invokeID"],
    },
    Names {
        number: 8,
        name: "cancel-errorPDU",
        codes: &[
            "other",
            "invalid-invokeID",
            "invalid-serviceError",
            "value-out-of-range",
        ],
    },
    Names {
        number: 9,
        name: "conclude-requestPDU",
        codes: &["other", "invalid-argument"],
    },
    Names {
        number: 10,
        name: "conclude-responsePDU",
        codes: &["other", "invalid-result"],
    },
    Names {
        number: 11,
        name: "conclude-errorPDU",
        codes: &["other", "invalid-serviceError", "value-out-of-range"],
    },
];

impl Names {
    /// Returns the row with this number, or `None` if the table does not have it.
    fn find(table: &'static [Self], number: u32) -> Option<&'static Self> {
        table.iter().find(|names| names.number == number)
    }

    fn code_name(&self, code: i64) -> Option<&'static str> {
        let name = *self.codes.get(usize::try_from(code).ok()?)?;
        Some(name).filter(|name| !name.is_empty())
    }
}

/// The reason why a service failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ServiceError<'a> {
    /// The tag number of the error class, from 0 to 12.
    pub class: u32,
    /// The code of the error. Its meaning depends on the class. Each code decodes, so a peer can
    /// send one that has no name.
    pub code: i64,
    /// A second code, which a peer can add.
    pub additional_code: Option<i64>,
    /// A description of the error, as text.
    pub additional_description: Option<&'a [u8]>,
    /// More information, whose form depends on the service. The decoder does not decode this
    /// content.
    pub service_specific: Option<&'a [u8]>,
}

impl ServiceError<'_> {
    /// Makes an error with no additional information.
    #[must_use]
    pub const fn new(class: u32, code: i64) -> Self {
        Self {
            class,
            code,
            additional_code: None,
            additional_description: None,
            service_specific: None,
        }
    }

    /// Returns the name of the class in MMS, or `None` if the class is not from 0 to 12.
    #[must_use]
    pub fn class_name(&self) -> Option<&'static str> {
        Names::find(&CLASSES, self.class).map(|class| class.name)
    }

    /// Returns the name of the code in its class, or `None` if the code has no name.
    ///
    /// The class 12 has no names. One source calls the code 3 of the class 4 reserved, and also the
    /// codes 1 and 2 of the class 8. The function gives the names that the other sources have.
    #[must_use]
    pub fn code_name(&self) -> Option<&'static str> {
        Names::find(&CLASSES, self.class)?.code_name(self.code)
    }
}

/// The PDU that a peer sends about a PDU that it does not accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Reject {
    /// The invoke ID of the PDU that the peer does not accept. It can be absent, for example if the
    /// type of that PDU is not known.
    pub original_invoke_id: Option<u32>,
    /// The tag number of the reason, from 1 to 11. Except for `pdu-error`, it gives the type of the
    /// PDU that the peer does not accept.
    pub category: u32,
    /// The code of the reason. Its meaning depends on the category. Each code decodes, so a peer
    /// can send one that has no name.
    ///
    /// The sources disagree on the content of the categories 6 to 8, and the decoder accepts an
    /// integer only.
    pub code: i64,
}

impl Reject {
    /// Makes a reject with no invoke ID.
    #[must_use]
    pub const fn new(category: u32, code: i64) -> Self {
        Self {
            original_invoke_id: None,
            category,
            code,
        }
    }

    /// Returns the name of the category in MMS, or `None` if the category is not from 1 to 11.
    #[must_use]
    pub fn category_name(&self) -> Option<&'static str> {
        Names::find(&CATEGORIES, self.category).map(|category| category.name)
    }

    /// Returns the name of the code in its category, or `None` if the code has no name.
    #[must_use]
    pub fn code_name(&self) -> Option<&'static str> {
        Names::find(&CATEGORIES, self.category)?.code_name(self.code)
    }
}

/// Decodes the content of the element that holds a service error. The caller examines the tag,
/// which depends on the PDU. `parent` is the reader that returned `tlv`.
#[cfg_attr(not(test), expect(dead_code, reason = "Task 5 uses it"))]
pub(crate) fn decode_service_error<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ServiceError<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [class, additional_code, description, service_specific] =
        read_fields(&mut fields, &SERVICE_ERROR_FIELDS, ctx)?;
    let (class, code) = decode_error_class(&class.ok_or(missing)?, &fields, ctx)?;
    Ok(ServiceError {
        class,
        code,
        additional_code: additional_code.as_ref().map(integer_field).transpose()?,
        additional_description: description.map(|text| text.content),
        service_specific: service_specific
            .map(|information| undecoded(&information, &fields))
            .transpose()?,
    })
}

/// Decodes the error class and the code inside `tlv`. The tag of the code gives the class.
fn decode_error_class<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<(u32, i64), DecodeError> {
    let (code, _) = only_element(tlv, parent)?;
    let class = code.tag.number;
    let is_permitted = Names::find(&CLASSES, class).is_some() && !code.tag.constructed;
    match code.tag.class {
        Class::Context if is_permitted => {}
        Class::Universal if is_permitted => {
            ctx.tolerate(Deviation::MmsErrorClassNotContext, Layer::Mms, code.offset)?;
        }
        _ => return Err(mms_error(DecodeErrorKind::InvalidTag, code.offset)),
    }
    Ok((class, integer_field(&code)?))
}

/// Writes the fields of a service error in front of the octets that the writer holds. The caller
/// writes the element around them.
///
/// The function does not examine the service-specific information, and a decoder can reject it.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::InvalidValue`] if the class is not from 0 to 12.
/// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
/// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
#[cfg_attr(not(test), expect(dead_code, reason = "Task 5 uses it"))]
pub(crate) fn encode_service_error(
    error: &ServiceError<'_>,
    w: &mut Writer<'_>,
) -> Result<(), EncodeError> {
    if Names::find(&CLASSES, error.class).is_none() {
        return Err(EncodeError::InvalidValue);
    }
    w.all_or_none(|w| {
        if let Some(content) = error.service_specific {
            w.octets(SERVICE_SPECIFIC, content)?;
        }
        if let Some(text) = error.additional_description {
            w.octets(ADDITIONAL_DESCRIPTION, text)?;
        }
        if let Some(code) = error.additional_code {
            w.integer(ADDITIONAL_CODE, code)?;
        }
        let start = w.mark();
        w.integer(Tag::context(error.class), error.code)?;
        w.wrap(ERROR_CLASS, start)
    })
}

/// Decodes the content of a reject. The caller examines the tag. `parent` is the reader that
/// returned `tlv`.
#[cfg_attr(not(test), expect(dead_code, reason = "Task 5 uses it"))]
pub(crate) fn decode_reject<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Reject, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    let mut original_invoke_id = None;
    let mut reason = read_next(&mut fields, tlv)?;
    if reason.tag == ORIGINAL_INVOKE_ID {
        original_invoke_id = Some(decode_invoke_id(&reason)?);
        reason = read_next(&mut fields, tlv)?;
    }
    if !is_reason(reason.tag) {
        return Err(mms_error(DecodeErrorKind::InvalidTag, reason.offset));
    }
    let code = integer_field(&reason)?;
    while !fields.is_empty() {
        let field = fields.read()?;
        if is_reason(field.tag) {
            return Err(mms_error(DecodeErrorKind::InvalidValue, field.offset));
        }
        skip_unknown_field(&field, ctx)?;
    }
    Ok(Reject {
        original_invoke_id,
        category: reason.tag.number,
        code,
    })
}

/// Returns `true` if the tag is the one of a reason, in one of the categories.
fn is_reason(tag: Tag) -> bool {
    tag == Tag::context(tag.number) && Names::find(&CATEGORIES, tag.number).is_some()
}

fn decode_invoke_id(tlv: &Tlv<'_>) -> Result<u32, DecodeError> {
    let invalid = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let id = decode_unsigned(tlv.content).map_err(|_| invalid)?;
    u32::try_from(id).map_err(|_| invalid)
}

/// Writes a reject in front of the octets that the writer holds.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::InvalidValue`] if the category is not from 1 to 11.
/// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
#[cfg_attr(not(test), expect(dead_code, reason = "Task 5 uses it"))]
pub(crate) fn encode_reject(reject: &Reject, w: &mut Writer<'_>) -> Result<(), EncodeError> {
    if Names::find(&CATEGORIES, reject.category).is_none() {
        return Err(EncodeError::InvalidValue);
    }
    w.all_or_none(|w| {
        let start = w.mark();
        w.integer(Tag::context(reject.category), reject.code)?;
        if let Some(id) = reject.original_invoke_id {
            w.unsigned(ORIGINAL_INVOKE_ID, id.into())?;
        }
        w.wrap(REJECT, start)
    })
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::ber::Budget;
    use crate::dialect::Mode;
    use crate::mms::testutil::{
        LIMITS, MODES, arb_integer, arb_part, arb_static, assert_all_or_none, assert_both,
        assert_deviations, ber_error, check_modes, decode_first, element, for_each_change, run,
        tags_except, unknown_fields, written,
    };
    use crate::testdata::hex;

    type Outcome<T> = Result<T, DecodeError>;

    /// Decodes the input as the content of the element that holds a service error. The element has
    /// no header, so the offsets start at its content.
    fn decode_error<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<ServiceError<'a>> {
        let budget = Budget::new(ctx.limits);
        let tlv = Tlv {
            tag: Tag::context(10).constructed(),
            content: input,
            indefinite: false,
            offset: 0,
            content_offset: 0,
        };
        decode_service_error(&tlv, &Reader::new(input, &budget), ctx)
    }

    /// Decodes the first element of the input, which holds a service error, as an initiate error.
    fn decode_whole<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<ServiceError<'a>> {
        decode_first(decode_service_error, input, ctx)
    }

    /// Decodes the service error in the second field of an element, as in a cancel error.
    fn decode_nested_error<'a>(
        input: &'a [u8],
        ctx: &mut DecodeCtx<'_>,
    ) -> Outcome<ServiceError<'a>> {
        let budget = Budget::new(ctx.limits);
        let mut reader = Reader::new(input, &budget);
        let outer = reader.read()?;
        let mut fields = reader.enter(&outer)?;
        read_next(&mut fields, &outer)?;
        let error = read_next(&mut fields, &outer)?;
        decode_service_error(&error, &fields, ctx)
    }

    fn decode_one_reject(input: &[u8], ctx: &mut DecodeCtx<'_>) -> Outcome<Reject> {
        decode_first(decode_reject, input, ctx)
    }

    fn decode_error_with(mode: Mode, input: &[u8]) -> (Outcome<ServiceError<'_>>, Vec<Deviation>) {
        let (error, seen) = run(decode_error, mode, &LIMITS, input);
        let deviations = seen.into_iter().map(|(deviation, _)| deviation);
        (error, deviations.collect())
    }

    fn service_error(input: &[u8]) -> Outcome<ServiceError<'_>> {
        let result = run(decode_error, Mode::Strict, &LIMITS, input).0;
        assert_both(decode_error, input, &result);
        result
    }

    fn reject(input: &[u8]) -> Outcome<Reject> {
        let result = run(decode_one_reject, Mode::Strict, &LIMITS, input).0;
        assert_both(decode_one_reject, input, &result);
        result
    }

    fn wrong<T>(kind: DecodeErrorKind, offset: usize) -> Outcome<T> {
        Err(mms_error(kind, offset))
    }

    /// Returns service errors with different fields, with the octets.
    fn errors() -> [(&'static [u8], ServiceError<'static>); 5] {
        let access = ServiceError::new(7, 2);
        [
            (&hex!("a003870102"), access),
            (
                &hex!("a0038701028102ff7f"),
                ServiceError {
                    additional_code: Some(-129),
                    ..access
                },
            ),
            (
                &hex!("a00387010282024142"),
                ServiceError {
                    additional_description: Some(b"AB"),
                    ..access
                },
            ),
            // The number of deleted lists, which one open implementation sends.
            (
                &hex!("a003870102a303860102"),
                ServiceError {
                    service_specific: Some(&hex!("860102")),
                    ..access
                },
            ),
            (
                &hex!("a0048c02ff7f8101058200a300"),
                ServiceError {
                    class: 12,
                    code: -129,
                    additional_code: Some(5),
                    additional_description: Some(b""),
                    service_specific: Some(&[]),
                },
            ),
        ]
    }

    /// Returns rejects with and without an invoke ID, with the octets.
    fn rejects() -> [(&'static [u8], Reject); 4] {
        let reject = |original_invoke_id, category, code| Reject {
            original_invoke_id,
            category,
            code,
        };
        [
            (&hex!("a406800105810101"), reject(Some(5), 1, 1)),
            (&hex!("a403850100"), reject(None, 5, 0)),
            (&hex!("a4048b02ff7f"), reject(None, 11, -129)),
            (
                &hex!("a40a800500ffffffff8a0101"),
                reject(Some(u32::MAX), 10, 1),
            ),
        ]
    }

    #[test]
    fn decodes_a_service_error_with_each_field() {
        for (octets, error) in errors() {
            assert_eq!(service_error(octets), Ok(error));
            assert_eq!(written(|w| encode_service_error(&error, w)), octets);
        }
        let error = service_error(&hex!("a003870102")).unwrap();
        assert_eq!((error.class, error.code), (7, 2));
        assert_eq!(
            (error.class_name(), error.code_name()),
            (Some("access"), Some("object-non-existent"))
        );
    }

    #[test]
    fn accepts_a_universal_class_tag_only_in_the_tolerant_mode() {
        // Note 20, section 3: the content of the initiate error of one open implementation.
        let (error, seen) = decode_error_with(Mode::Tolerant, &hex!("a003080100"));
        assert_eq!(error.map(|e| (e.class, e.code)), Ok((8, 0)));
        assert_eq!(seen, [Deviation::MmsErrorClassNotContext]);
        let (error, _) = decode_error_with(Mode::Strict, &hex!("a003080100"));
        assert_eq!(
            error.unwrap_err().kind,
            DecodeErrorKind::Rejected(Deviation::MmsErrorClassNotContext)
        );
    }

    #[test]
    fn each_class_from_1_can_have_a_universal_tag() {
        let deviation = Deviation::MmsErrorClassNotContext;
        for class in 1..=12 {
            let input = [0xA0, 0x03, class, 0x01, 0x03];
            let error = ServiceError::new(class.into(), 3);
            assert_deviations(decode_error, &input, &[(deviation, 2)], &Ok(error));
            // The code is not valid. The decoder examines the tag first.
            let input = [0xA0, 0x02, class, 0x00];
            let expected = wrong(DecodeErrorKind::InvalidValue, 2);
            assert_deviations(decode_error, &input, &[(deviation, 2)], &expected);
        }
    }

    #[test]
    fn decodes_a_reject_with_and_without_an_invoke_id() {
        let with = reject(&hex!("a406800105810101")).unwrap();
        assert_eq!(
            (with.original_invoke_id, with.category, with.code),
            (Some(5), 1, 1)
        );
        assert_eq!(
            (with.category_name(), with.code_name()),
            (Some("confirmed-requestPDU"), Some("unrecognized-service"))
        );
        let without = reject(&hex!("a403850100")).unwrap();
        assert_eq!(
            (
                without.original_invoke_id,
                without.category_name(),
                without.code_name()
            ),
            (None, Some("pdu-error"), Some("unknown-pdu-type"))
        );
        for (octets, value) in rejects() {
            assert_eq!(reject(octets), Ok(value));
            assert_eq!(written(|w| encode_reject(&value, w)), octets);
        }
    }

    #[test]
    fn a_reject_has_exactly_one_reason() {
        let value = DecodeErrorKind::InvalidValue;
        assert_eq!(reject(&hex!("a403800105")), wrong(value, 0));
        assert_eq!(reject(&hex!("a406810101850100")), wrong(value, 5));
        // Each category as the second reason, the same one included, and with an invoke ID.
        for tag in 0x81..=0x8B {
            let input = [0xA4, 0x06, 0x85, 0x01, 0x00, tag, 0x01, 0x00];
            assert_eq!(reject(&input), wrong(value, 5));
            let input = [0xA4, 0x08, 0x80, 0x01, 0x05, 0x85, 0x01, 0x00, tag, 0x00];
            assert_eq!(reject(&input), wrong(value, 8));
        }
        // An unknown element does not hide the second reason.
        let input = hex!("a4088101013000850100");
        let unknown = unknown_fields(&[(16, 5)]);
        assert_deviations(decode_one_reject, &input, &unknown, &wrong(value, 7));
    }

    #[test]
    fn a_tag_number_outside_its_range_is_an_error() {
        let tag = DecodeErrorKind::InvalidTag;
        assert_eq!(reject(&hex!("a4038c0100")), wrong(tag, 2));
        assert_eq!(service_error(&hex!("a0038d0100")), wrong(tag, 2));
        // The numbers 31 and 257, which have the long form.
        assert_eq!(reject(&hex!("a4049f1f0100")), wrong(tag, 2));
        assert_eq!(reject(&hex!("a4059f82010100")), wrong(tag, 2));
        assert_eq!(service_error(&hex!("a0049f1f0100")), wrong(tag, 2));
        assert_eq!(service_error(&hex!("a0059f82010100")), wrong(tag, 2));
        // The universal tag 0.
        let expected = Err(ber_error(tag, 2));
        assert_eq!(service_error(&hex!("a003000100")), expected);

        let mut buf = [0; 32];
        let mut w = Writer::new(&mut buf);
        for category in [0, 12, 31, u32::MAX] {
            let result = encode_reject(&Reject::new(category, 1), &mut w);
            assert_eq!(result, Err(EncodeError::InvalidValue), "{category}");
        }
        for class in [13, 31, u32::MAX] {
            let result = encode_service_error(&ServiceError::new(class, 1), &mut w);
            assert_eq!(result, Err(EncodeError::InvalidValue), "{class}");
        }
        assert!(w.is_empty());
    }

    #[test]
    fn a_tag_that_is_not_permitted_is_an_error() {
        let tag = DecodeErrorKind::InvalidTag;
        let classes: Vec<_> = (0x01..=0x0C).chain(0x80..=0x8C).collect();
        for class in tags_except(&classes) {
            let input = [0xA0, 0x03, class, 0x01, 0x00];
            assert_eq!(service_error(&input), wrong(tag, 2));
        }
        // The first reason, with and without an invoke ID in front of it.
        let reasons: Vec<_> = (0x80..=0x8B).collect();
        for reason in tags_except(&reasons) {
            let input = [0xA4, 0x03, reason, 0x01, 0x00];
            assert_eq!(reject(&input), wrong(tag, 2));
        }
        for reason in tags_except(&reasons[1..]) {
            let input = [0xA4, 0x06, 0x80, 0x01, 0x05, reason, 0x01, 0x00];
            assert_eq!(reject(&input), wrong(tag, 5));
        }
        // The fields of a service error in the other form.
        for (input, offset) in [
            (&hex!("800100")[..], 0),
            (&hex!("a003870102a103020105"), 5),
            (&hex!("a003870102a2021a00"), 5),
            (&hex!("a003870102830105"), 5),
        ] {
            assert_eq!(service_error(input), wrong(tag, offset), "{input:02X?}");
        }
    }

    #[test]
    fn rejects_wrong_values() {
        let value = DecodeErrorKind::InvalidValue;
        for (input, offset) in [
            // The element `A0` holds no class, or two classes.
            (&hex!("a000")[..], 0),
            (&hex!("a006870102870102"), 0),
            // An integer with no octet, and one with nine octets.
            (&hex!("a0028700"), 2),
            (&hex!("a00b8709000000000000000000"), 2),
            (&hex!("a0038701028100"), 5),
            (&hex!("a0038701028109000000000000000000"), 5),
        ] {
            let expected = wrong(value, offset);
            assert_eq!(service_error(input), expected, "{input:02X?}");
        }
        for (input, offset) in [
            (&hex!("a4028100")[..], 2),
            (&hex!("a40b8109000000000000000000"), 2),
            // A category whose content is a null in one source.
            (&hex!("a4028600"), 2),
            // An invoke ID with no octet, one that is negative, and one with 33 bits.
            (&hex!("a4058000810101"), 2),
            (&hex!("a4068001ff810101"), 2),
            (&hex!("a40a80050100000000810101"), 2),
        ] {
            assert_eq!(reject(input), wrong(value, offset), "{input:02X?}");
        }
    }

    #[test]
    fn a_part_that_is_not_decoded_must_be_complete() {
        let input = |part: &[u8]| [&hex!("a003870102")[..], &element(0xA3, part)].concat();
        for part in [&hex!("860102")[..], &hex!("a8801a01410000"), &[]] {
            let error = ServiceError {
                service_specific: Some(part),
                ..ServiceError::new(7, 2)
            };
            assert_eq!(service_error(&input(part)), Ok(error));
        }
        let truncated = DecodeErrorKind::Truncated;
        for (part, kind, offset) in [
            (&hex!("8601")[..], truncated, 7),
            (&hex!("86010281"), truncated, 10),
            (&hex!("a8021a01"), truncated, 9),
            (&hex!("860102000100"), DecodeErrorKind::InvalidTag, 10),
        ] {
            let expected = Err(ber_error(kind, offset));
            assert_eq!(service_error(&input(part)), expected, "{part:02X?}");
        }
        // The elements of the part count for the limits. The last one is at the level 4.
        let input = input(&hex!("a802a100"));
        for mode in MODES {
            let limits = LIMITS.with_max_ber_elements(5).with_max_ber_depth(4);
            assert!(run(decode_error, mode, &limits, &input).0.is_ok());
            let limits = LIMITS.with_max_ber_elements(4);
            let expected = Err(ber_error(DecodeErrorKind::ElementLimit, 9));
            assert_eq!(run(decode_error, mode, &limits, &input).0, expected);
            let limits = LIMITS.with_max_ber_depth(3);
            let expected = Err(ber_error(DecodeErrorKind::DepthExceeded, 9));
            assert_eq!(run(decode_error, mode, &limits, &input).0, expected);
        }
    }

    #[test]
    fn an_unknown_field_follows_the_two_modes() {
        let error = ServiceError {
            additional_code: Some(5),
            ..ServiceError::new(7, 2)
        };
        for (input, deviations) in [
            (&hex!("0500a003870102810105")[..], &[(5, 0)][..]),
            (&hex!("a003870102840100810105a500"), &[(4, 5), (5, 11)]),
        ] {
            assert_deviations(decode_error, input, &unknown_fields(deviations), &Ok(error));
        }

        for (rest, deviations) in [
            (&hex!("3000")[..], &[(16, 8)][..]),
            (&hex!("8c0100"), &[(12, 8)]),
            // An invoke ID after the reason, and a reason in the other form.
            (&hex!("800106"), &[(0, 8)]),
            (&hex!("a100"), &[(1, 8)]),
            (&hex!("4100c100"), &[(1, 8), (1, 10)]),
        ] {
            let input = element(0xA4, &[&hex!("800105810101"), rest].concat());
            let expected = Ok(Reject {
                original_invoke_id: Some(5),
                ..Reject::new(1, 1)
            });
            let deviations = unknown_fields(deviations);
            assert_deviations(decode_one_reject, &input, &deviations, &expected);
        }
    }

    #[test]
    fn a_field_in_the_wrong_order_follows_the_two_modes() {
        let order = Deviation::FieldOrder { layer: Layer::Mms };
        let error = ServiceError {
            additional_code: Some(5),
            additional_description: Some(b""),
            service_specific: Some(&[]),
            ..ServiceError::new(7, 2)
        };
        for (input, offsets) in [
            (&hex!("810105a0038701028200a300")[..], &[3][..]),
            (&hex!("a3008200810105a003870102"), &[2, 4, 7]),
        ] {
            let deviations: Vec<_> = offsets.iter().map(|&offset| (order, offset)).collect();
            assert_deviations(decode_error, input, &deviations, &Ok(error));
        }
        // A field that occurs two times.
        for (input, offset) in [
            (&hex!("a003870102a003870102")[..], 5),
            (&hex!("a003870102810105810105"), 8),
            (&hex!("a00387010282008200"), 7),
            (&hex!("a003870102a300a300"), 7),
        ] {
            let expected = wrong(DecodeErrorKind::InvalidValue, offset);
            assert_deviations(decode_error, input, &[(order, offset)], &expected);
        }
    }

    #[test]
    fn a_missing_field_is_an_error() {
        let value = DecodeErrorKind::InvalidValue;
        // The offset is the one of the element that holds the service error.
        for input in [
            &hex!("aa00")[..],
            &hex!("aa800000"),
            &hex!("aa03810105"),
            &hex!("aa078101058200a300"),
        ] {
            assert_both(decode_whole, input, &wrong(value, 0));
            assert_eq!(check_modes(decode_whole, input), None);
        }
        for input in [
            &hex!("a705800107a100")[..],
            &hex!("a708800107a103810105"),
            &hex!("a707800107a102a300"),
        ] {
            assert_both(decode_nested_error, input, &wrong(value, 5));
            assert_eq!(check_modes(decode_nested_error, input), None);
        }

        for input in [&hex!("a400")[..], &hex!("a4800000"), &hex!("a403800105")] {
            assert_eq!(reject(input), wrong(value, 0));
        }
    }

    #[test]
    fn accepts_the_encodings_of_real_peers() {
        // Indefinite lengths, and integers that are not in their shortest form.
        let error = ServiceError {
            additional_code: Some(5),
            service_specific: Some(&hex!("860102")),
            ..ServiceError::new(7, 2)
        };
        let input = hex!("a08087020002000081020005a3808601020000");
        assert_eq!(service_error(&input), Ok(error));
        let input = hex!("a48080020005810200010000");
        let expected = Reject {
            original_invoke_id: Some(5),
            ..Reject::new(1, 1)
        };
        assert_eq!(reject(&input), Ok(expected));
    }

    /// The number of a class or a category, its name, and its codes with their names.
    type Row = (u32, &'static str, &'static str);

    /// The rows of note 20, section 4.
    const CLASS_ROWS: [Row; 13] = [
        (
            0,
            "vmd-state",
            "0 other, 1 vmd-state-conflict, 2 vmd-operational-problem, 3 domain-transfer-problem, \
             4 state-machine-id-invalid",
        ),
        (
            1,
            "application-reference",
            "0 other, 1 application-unreachable, 2 connection-lost, \
             3 application-reference-invalid, 4 context-unsupported",
        ),
        (
            2,
            "definition",
            "0 other, 1 object-undefined, 2 invalid-address, 3 type-unsupported, \
             4 type-inconsistent, 5 object-exists, 6 object-attribute-inconsistent",
        ),
        (
            3,
            "resource",
            "0 other, 1 memory-unavailable, 2 processor-resource-unavailable, \
             3 mass-storage-unavailable, 4 capability-unavailable, 5 capability-unknown",
        ),
        (
            4,
            "service",
            "0 other, 1 primitives-out-of-sequence, 2 object-state-conflict, 3 pdu-size, \
             4 continuation-invalid, 5 object-constraint-conflict",
        ),
        (
            5,
            "service-preempt",
            "0 other, 1 timeout, 2 deadlock, 3 cancel",
        ),
        (
            6,
            "time-resolution",
            "0 other, 1 unsupportable-time-resolution",
        ),
        (
            7,
            "access",
            "0 other, 1 object-access-unsupported, 2 object-non-existent, 3 object-access-denied, \
             4 object-invalidated",
        ),
        (
            8,
            "initiate",
            "0 other, 1 version-incompatible, 2 max-segment-insufficient, \
             3 max-services-outstanding-calling-insufficient, \
             4 max-services-outstanding-called-insufficient, 5 service-CBB-insufficient, \
             6 parameter-CBB-insufficient, 7 nesting-level-insufficient",
        ),
        (9, "conclude", "0 other, 1 further-communication-required"),
        (
            10,
            "cancel",
            "0 other, 1 invoke-id-unknown, 2 cancel-not-possible",
        ),
        (
            11,
            "file",
            "0 other, 1 filename-ambiguous, 2 file-busy, 3 filename-syntax-error, \
             4 content-type-invalid, 5 position-invalid, 6 file-access-denied, \
             7 file-non-existent, 8 duplicate-filename, 9 insufficient-space-in-filestore",
        ),
        (12, "others", ""),
    ];

    /// The rows of note 20, section 5.
    const CATEGORY_ROWS: [Row; 11] = [
        (
            1,
            "confirmed-requestPDU",
            "0 other, 1 unrecognized-service, 2 unrecognized-modifier, 3 invalid-invokeID, \
             4 invalid-argument, 5 invalid-modifier, 6 max-serv-outstanding-exceeded, \
             8 max-recursion-exceeded, 9 value-out-of-range",
        ),
        (
            2,
            "confirmed-responsePDU",
            "0 other, 1 unrecognized-service, 2 invalid-invokeID, 3 invalid-result, \
             5 max-recursion-exceeded, 6 value-out-of-range",
        ),
        (
            3,
            "confirmed-errorPDU",
            "0 other, 1 unrecognized-service, 2 invalid-invokeID, 3 invalid-serviceError, \
             4 value-out-of-range",
        ),
        (
            4,
            "unconfirmedPDU",
            "0 other, 1 unrecognized-service, 2 invalid-argument, 3 max-recursion-exceeded, \
             4 value-out-of-range",
        ),
        (
            5,
            "pdu-error",
            "0 unknown-pdu-type, 1 invalid-pdu, 2 illegal-acse-mapping",
        ),
        (6, "cancel-requestPDU", "0 other, 1 invalid-invokeID"),
        (7, "cancel-responsePDU", "0 other, 1 invalid-invokeID"),
        (
            8,
            "cancel-errorPDU",
            "0 other, 1 invalid-invokeID, 2 invalid-serviceError, 3 value-out-of-range",
        ),
        (9, "conclude-requestPDU", "0 other, 1 invalid-argument"),
        (10, "conclude-responsePDU", "0 other, 1 invalid-result"),
        (
            11,
            "conclude-errorPDU",
            "0 other, 1 invalid-serviceError, 2 value-out-of-range",
        ),
    ];

    /// Returns the name of a code in a row, or `None` if the row does not have the code.
    fn name_in(codes: &'static str, code: i64) -> Option<&'static str> {
        let mut names = codes.split(", ").filter_map(|code| code.split_once(' '));
        let row = names.find(|(number, _)| *number == code.to_string());
        row.map(|(_, name)| name)
    }

    #[test]
    fn names_each_class_code_and_reject_reason() {
        let numbers = || (-1..=12).chain([i64::MIN, i64::MAX, 1 << 32]);
        for (class, name, codes) in CLASS_ROWS {
            for code in numbers() {
                let error = ServiceError::new(class, code);
                assert_eq!(error.class_name(), Some(name));
                assert_eq!(error.code_name(), name_in(codes, code), "{class}, {code}");
            }
        }
        for (category, name, codes) in CATEGORY_ROWS {
            for code in numbers() {
                let reject = Reject::new(category, code);
                assert_eq!(reject.category_name(), Some(name));
                let expected = name_in(codes, code);
                assert_eq!(reject.code_name(), expected, "{category}, {code}");
            }
        }
        for class in [13, u32::MAX] {
            let error = ServiceError::new(class, 0);
            assert_eq!((error.class_name(), error.code_name()), (None, None));
        }
        for category in [0, 12, u32::MAX] {
            let reject = Reject::new(category, 0);
            assert_eq!((reject.category_name(), reject.code_name()), (None, None));
        }
    }

    #[test]
    fn a_new_error_and_a_new_reject_have_no_optional_field() {
        let error = ServiceError {
            class: 1,
            code: 2,
            additional_code: None,
            additional_description: None,
            service_specific: None,
        };
        assert_eq!(ServiceError::new(1, 2), error);
        let reject = Reject {
            original_invoke_id: None,
            category: 1,
            code: 2,
        };
        assert_eq!(Reject::new(1, 2), reject);
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        for (_, error) in errors() {
            assert_all_or_none(|w| encode_service_error(&error, w));
        }
        for (_, reject) in rejects() {
            assert_all_or_none(|w| encode_reject(&reject, w));
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        check_modes(decode_whole, input);
        check_modes(decode_nested_error, input);
        if let Some(error) = check_modes(decode_error, input) {
            assert!(error.class_name().is_some());
            let octets = written(|w| encode_service_error(&error, w));
            assert!(octets.len() <= input.len());
            assert_eq!(service_error(&octets), Ok(error));
        }
        if let Some(value) = check_modes(decode_one_reject, input) {
            assert!(value.category_name().is_some());
            let octets = written(|w| encode_reject(&value, w));
            assert!(octets.len() <= input.len());
            assert_eq!(reject(&octets), Ok(value));
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        let errors = errors().map(|(octets, _)| octets);
        let rejects = rejects().map(|(octets, _)| octets);
        let others = [
            &hex!("a003080100")[..],
            &hex!("a08087020002000081020005a3808601020000"),
            &hex!("a48080020005810200010000"),
            // An initiate error, and a cancel error.
            &hex!("aa05a003880100"),
            &hex!("a70a800107a105a0038a0101"),
        ];
        for vector in errors.into_iter().chain(rejects).chain(others) {
            for_each_change(vector, check);
        }
    }

    fn arb_error() -> impl Strategy<Value = ServiceError<'static>> {
        let options = (
            option::of(arb_integer()),
            option::of(arb_static(0..=300)),
            option::of(arb_part()),
        );
        (0..=12_u32, arb_integer(), options).prop_map(|(class, code, options)| {
            let (additional_code, additional_description, service_specific) = options;
            ServiceError {
                class,
                code,
                additional_code,
                additional_description,
                service_specific,
            }
        })
    }

    fn arb_reject() -> impl Strategy<Value = Reject> {
        (option::of(any::<u32>()), 1..=11_u32, arb_integer()).prop_map(
            |(original_invoke_id, category, code)| Reject {
                original_invoke_id,
                category,
                code,
            },
        )
    }

    /// Octets that look like the content of a service error, or like a reject.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let integer = |tags| {
            (tags, vec(any::<u8>(), 0..3)).prop_map(|(tag, octets): (u8, _)| element(tag, &octets))
        };
        let class = integer(prop_oneof![0x80..=0x8D_u8, 0x01..=0x0D_u8].boxed());
        let class = vec(class, 0..3).prop_map(|items| element(0xA0, &items.concat()));
        let tags = vec![0x81, 0x82, 0xA3, 0x84, 0x30];
        let other = prop_oneof![4 => class.boxed(), 6 => integer(select(tags).boxed())];
        let error = vec(other, 0..5).prop_map(|items| items.concat());
        let reason = vec(integer((0x80..=0x8C_u8).boxed()), 0..4);
        let reject = reason.prop_map(|items| element(0xA4, &items.concat()));
        prop_oneof![error, reject]
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_octets()],
        ) {
            check(&input);
        }

        #[test]
        fn an_encoded_error_decodes_to_the_same_error(error in arb_error()) {
            let octets = written(|w| encode_service_error(&error, w));
            prop_assert_eq!(service_error(&octets), Ok(error));
        }

        #[test]
        fn an_encoded_reject_decodes_to_the_same_reject(value in arb_reject()) {
            let octets = written(|w| encode_reject(&value, w));
            prop_assert_eq!(reject(&octets), Ok(value));
        }
    }
}
