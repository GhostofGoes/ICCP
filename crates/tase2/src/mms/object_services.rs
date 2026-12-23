// SPDX-License-Identifier: GPL-3.0-or-later

//! The services that are about objects and not about their values. They are the name list,
//! Identify, the attributes of a variable, the named lists of variables, and the event
//! notification.
//!
//! In TASE.2, a data set is a named list of variables. To answer a name list request, write the
//! names in reverse order, and make a list from their octets:
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::mms::name::Identifier;
//! use tase2::mms::object_services::{GetNameListResponse, Identifiers};
//! use tase2::mms::service::Response;
//! use tase2::mms::{ConfirmedResponse, Pdu};
//!
//! let mut names = [0; 16];
//! let mut writer = Writer::new(&mut names);
//! for name in [b"A1", b"A2"].iter().rev() {
//!     Identifier::from_bytes(*name).encode(&mut writer)?;
//! }
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! let identifiers = Identifiers::from_encoded(writer.as_bytes(), &mut ctx)?;
//!
//! // The server has no more names.
//! let response = Response::GetNameList(GetNameListResponse::new(identifiers, false));
//! let mut buf = [0; 32];
//! let mut writer = Writer::new(&mut buf);
//! Pdu::ConfirmedResponse(ConfirmedResponse::new(7, response)).encode(&mut writer)?;
//! assert_eq!(
//!     writer.as_bytes(),
//!     b"\xA1\x12\x02\x01\x07\xA1\x0D\xA0\x08\x1A\x02A1\x1A\x02A2\x81\x01\x00"
//! );
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::data::BinaryTime;
use super::name::{
    IDENTIFIER, Identifier, ObjectName, decode_explicit_name, decode_identifier, decode_object_name,
};
use super::types::{TypeSpecification, decode_type};
use super::variable::{Address, VariableList, decode_explicit_address, decode_variable_list};
use super::{
    bool_field, count_items, decoded_items, flag_field, integer_field, layout, mms_error,
    null_field, only_element, read_next, read_required, skip_unknown_fields, undecoded,
    unsigned_field,
};
use crate::ber::fields::{Layout, read_fields};
use crate::ber::{Budget, Oid, Reader, Tag, Tlv, Writer};
use crate::dialect::DecodeCtx;
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};

// The tags of the services. If a tag has no suffix, a request and a response have the same one.
pub(super) const GET_NAME_LIST: Tag = Tag::context(1).constructed();
pub(super) const IDENTIFY_REQUEST: Tag = Tag::context(2);
pub(super) const IDENTIFY_RESPONSE: Tag = Tag::context(2).constructed();
pub(super) const GET_ATTRIBUTES: Tag = Tag::context(6).constructed();
pub(super) const DEFINE_LIST_REQUEST: Tag = Tag::context(11).constructed();
pub(super) const DEFINE_LIST_RESPONSE: Tag = Tag::context(11);
pub(super) const GET_LIST_ATTRIBUTES: Tag = Tag::context(12).constructed();
pub(super) const DELETE_LIST: Tag = Tag::context(13).constructed();

/// The tag of the event notification in an unconfirmed PDU.
pub(super) const EVENT_NOTIFICATION: Tag = Tag::context(2).constructed();

// The fields of a name list request.
const OBJECT_CLASS: Tag = Tag::context(0).constructed();
const OBJECT_SCOPE: Tag = Tag::context(1).constructed();
const CONTINUE_AFTER: Tag = Tag::context(2);

// The two sets of object classes.
const BASIC_CLASS: Tag = Tag::context(0);
const ADDITIONAL_CLASS: Tag = Tag::context(1);

// The three scopes of a name list.
const VMD_SCOPE: Tag = Tag::context(0);
const DOMAIN_SCOPE: Tag = Tag::context(1);
const ASSOCIATION_SCOPE: Tag = Tag::context(2);

// The fields of a name list response.
const IDENTIFIERS: Tag = Tag::context(0).constructed();
const MORE_FOLLOWS: Tag = Tag::context(1);

// The fields of an Identify response.
const VENDOR: Tag = Tag::context(0);
const MODEL: Tag = Tag::context(1);
const REVISION: Tag = Tag::context(2);
const ABSTRACT_SYNTAXES: Tag = Tag::context(3).constructed();

/// The tag of each item of the list of abstract syntaxes.
const OBJECT_IDENTIFIER: Tag = Tag::universal(6);

// The two forms of a request for the attributes of a variable.
const BY_NAME: Tag = Tag::context(0).constructed();
const BY_ADDRESS: Tag = Tag::context(1).constructed();

/// The first field of the two responses with attributes.
const MMS_DELETABLE: Tag = Tag::context(0);

// The other fields of the attributes of a variable.
const ADDRESS: Tag = Tag::context(1).constructed();
const TYPE_SPECIFICATION: Tag = Tag::context(2).constructed();

/// The second field of a define request. The first one is an object name, which has its own tag.
const DEFINED_VARIABLES: Tag = Tag::context(0).constructed();

/// The second field of the attributes of a list.
const LISTED_VARIABLES: Tag = Tag::context(1).constructed();

// The fields of a delete request.
const SCOPE_OF_DELETE: Tag = Tag::context(0);
const LIST_NAMES: Tag = Tag::context(1).constructed();
const DOMAIN_NAME: Tag = Tag::context(2);

// The fields of a delete response.
const NUMBER_MATCHED: Tag = Tag::context(0);
const NUMBER_DELETED: Tag = Tag::context(1);

// The fields of an event notification. No source has a field with the number 5.
const ENROLLMENT: Tag = Tag::context(0).constructed();
const CONDITION: Tag = Tag::context(1).constructed();
const SEVERITY: Tag = Tag::context(2);
const CURRENT_STATE: Tag = Tag::context(3);
const TRANSITION_TIME: Tag = Tag::context(4).constructed();
const NOTIFICATION_LOST: Tag = Tag::context(6);
const ACKNOWLEDGMENT_RULE: Tag = Tag::context(7);
const ACTION_RESULT: Tag = Tag::context(8).constructed();

// The two forms of a condition that are not an object name. An object name has `80`, `A1`, or `82`.
const WRAPPED_NAME: Tag = Tag::context(0).constructed();
const UNDEFINED_CONDITION: Tag = Tag::context(1);

// The three forms of an event time.
const TIME_OF_DAY: Tag = Tag::context(0);
const SEQUENCE_NUMBER: Tag = Tag::context(1);
const UNDEFINED_TIME: Tag = Tag::context(2);

const NAME_LIST_REQUEST_FIELDS: Layout<3> = layout([OBJECT_CLASS, OBJECT_SCOPE, CONTINUE_AFTER]);
const NAME_LIST_RESPONSE_FIELDS: Layout<2> = layout([IDENTIFIERS, MORE_FOLLOWS]);
const IDENTIFY_FIELDS: Layout<4> = layout([VENDOR, MODEL, REVISION, ABSTRACT_SYNTAXES]);
const DELETE_REQUEST_FIELDS: Layout<3> = layout([SCOPE_OF_DELETE, LIST_NAMES, DOMAIN_NAME]);
const DELETE_RESPONSE_FIELDS: Layout<2> = layout([NUMBER_MATCHED, NUMBER_DELETED]);

/// The decoder skips the name of an access control list and the meaning of the variable, which only
/// one source has.
const ATTRIBUTES_FIELDS: Layout<3> = Layout {
    skip: &[3, 4],
    ..layout([MMS_DELETABLE, ADDRESS, TYPE_SPECIFICATION])
};

/// The decoder skips the name of an access control list, which only one source has.
const LIST_ATTRIBUTES_FIELDS: Layout<2> = Layout {
    skip: &[2],
    ..layout([MMS_DELETABLE, LISTED_VARIABLES])
};

const EVENT_FIELDS: Layout<8> = layout([
    ENROLLMENT,
    CONDITION,
    SEVERITY,
    CURRENT_STATE,
    TRANSITION_TIME,
    NOTIFICATION_LOST,
    ACKNOWLEDGMENT_RULE,
    ACTION_RESULT,
]);

/// The class of the objects in a name list.
///
/// Each code decodes. The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "MMS has exactly two sets of object classes"
)]
pub enum ObjectClass {
    /// A class of the basic set (`80`). For example, 0 is a variable, 2 is a named list of
    /// variables, and 9 is a domain.
    Basic(i64),
    /// A class of the second set (`81`), which only one source has: 0 is a list of event
    /// conditions, and 1 is a unit control.
    Additional(i64),
}

/// The scope of the objects in a name list.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "MMS has exactly three scopes for the name of an object"
)]
pub enum Scope<'a> {
    /// The objects of the whole virtual manufacturing device (VMD) (`80`).
    Vmd,
    /// The objects of the domain with this name (`81`).
    Domain(Identifier<'a>),
    /// The objects of this application association (`82`).
    Association,
}

/// A request for the names of objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct GetNameListRequest<'a> {
    /// The class of the objects.
    pub object_class: ObjectClass,
    /// The scope of the objects.
    pub scope: Scope<'a>,
    /// The last name that the client has, if it asks for the next part of a list. The sources
    /// disagree on the form of this field, and the decoder accepts the primitive form only.
    pub continue_after: Option<Identifier<'a>>,
}

/// The answer to a name list request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct GetNameListResponse<'a> {
    /// The names.
    pub identifiers: Identifiers<'a>,
    /// Is `true` if the server has more names. The client then sends a new request, with the last
    /// name in [`GetNameListRequest::continue_after`].
    ///
    /// If the PDU does not have the field, the value is `true`. The encoder omits this value.
    pub more_follows: bool,
}

/// The names in a name list response.
///
/// The list borrows the encoded names, and a decoder examined each one. Two lists are equal only if
/// they have the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identifiers<'a> {
    content: &'a [u8],
    len: usize,
}

/// The answer to an Identify request: the product of the server.
///
/// The decoder does not examine the characters of the three strings. It accepts only the primitive
/// form, which a real product sends. One source has a different form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct IdentifyResponse<'a> {
    /// The name of the vendor.
    pub vendor: &'a [u8],
    /// The name of the model.
    pub model: &'a [u8],
    /// The revision of the model.
    pub revision: &'a [u8],
    /// The abstract syntaxes that the server supports.
    pub abstract_syntaxes: Option<Oids<'a>>,
}

/// The object identifiers in an Identify response.
///
/// The list borrows the encoded object identifiers, and a decoder examined each one. Two lists are
/// equal only if they have the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oids<'a> {
    content: &'a [u8],
    len: usize,
}

/// A request for the attributes of a variable.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "MMS has exactly two forms of this request"
)]
pub enum AttributesRequest<'a> {
    /// The name of the variable (`A0`).
    Name(ObjectName<'a>),
    /// The address of the variable (`A1`).
    Address(Address<'a>),
}

/// The attributes of a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AttributesResponse<'a> {
    /// Is `true` if a client can delete the variable with an MMS service.
    pub mms_deletable: bool,
    /// The address of the variable.
    pub address: Option<Address<'a>>,
    /// The type of the variable.
    pub type_specification: TypeSpecification<'a>,
}

/// A request to define a named list of variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DefineListRequest<'a> {
    /// The name of the new list.
    pub name: ObjectName<'a>,
    /// The variables of the list.
    pub variables: VariableList<'a>,
}

/// The attributes of a named list of variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ListAttributesResponse<'a> {
    /// Is `true` if a client can delete the list with an MMS service.
    pub mms_deletable: bool,
    /// The variables of the list.
    pub variables: VariableList<'a>,
}

/// A request to delete named lists of variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DeleteListRequest<'a> {
    /// The lists to delete. Each code decodes, and these have a meaning:
    ///
    /// - 0: the lists in [`names`](Self::names).
    /// - 1: the lists of the application association.
    /// - 2: the lists of the domain in [`domain`](Self::domain).
    /// - 3: the lists of the VMD.
    ///
    /// If the PDU does not have the field, the value is 0. The encoder always writes the field. By
    /// its source code, the server of libiec61850 does not answer a request without it.
    pub scope: i64,
    /// The names of the lists.
    pub names: Option<ObjectNames<'a>>,
    /// The name of the domain. The sources disagree on the form of this field, and the decoder
    /// accepts the primitive form only.
    pub domain: Option<Identifier<'a>>,
}

/// The names of the lists in a delete request.
///
/// The list borrows the encoded names, and a decoder examined each one. Two lists are equal only if
/// they have the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectNames<'a> {
    content: &'a [u8],
    len: usize,
}

/// The answer to a delete request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DeleteListResponse {
    /// The number of lists that the request selected.
    pub matched: u64,
    /// The number of lists that the server deleted.
    pub deleted: u64,
}

/// A message about an event. In TASE.2, it reports a device action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct EventNotification<'a> {
    /// The name of the event enrollment.
    pub enrollment: ObjectName<'a>,
    /// The name of the event condition.
    pub condition: EventCondition<'a>,
    /// The severity of the event.
    pub severity: u64,
    /// The state of the event condition: 0 is disabled, 1 is idle, and 2 is active. Each code
    /// decodes.
    pub current_state: Option<i64>,
    /// The time of the event.
    pub transition_time: EventTime,
    /// Is `true` if the server lost an earlier notification. If the PDU does not have the field,
    /// the value is `false`. The encoder omits this value.
    pub notification_lost: bool,
    /// The rule for the acknowledgment of the event: 0 is none, 1 is simple, 2 is ack-active, and 3
    /// is ack-all. Each code decodes.
    pub alarm_acknowledgment_rule: Option<i64>,
    /// The result of the action of the event. The sources disagree on its layout, so the decoder
    /// does not decode this content.
    pub action_result: Option<&'a [u8]>,
}

/// The name of the condition of an event.
///
/// The sources have two layouts for this field, and none of them shows which one a peer of TASE.2
/// sends. The decoder accepts both, and the encoder writes the layout of the variant.
/// [`WrappedName`](Self::WrappedName) and [`Undefined`](Self::Undefined) are the two alternatives
/// of the layout of the Wireshark module.
///
/// The number in each description is the octet of the tag inside the field, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EventCondition<'a> {
    /// The name, in the layout of two other sources (`80`, `A1`, or `82`).
    Name(ObjectName<'a>),
    /// The name, in the layout of the Wireshark module (`A0`).
    WrappedName(ObjectName<'a>),
    /// No name, in the layout of the Wireshark module (`81`).
    Undefined,
}

/// The time of an event.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EventTime {
    /// A time of day, with or without a date (`80`).
    TimeOfDay(BinaryTime),
    /// A time sequence number (`81`).
    SequenceNumber(u64),
    /// No time (`82`). Only one source has this form.
    Undefined,
}

// After an error of one of the private `encode` functions, a part of the service can remain.

impl ObjectClass {
    fn encode(self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        match self {
            Self::Basic(code) => w.integer(BASIC_CLASS, code)?,
            Self::Additional(code) => w.integer(ADDITIONAL_CLASS, code)?,
        }
        w.wrap(OBJECT_CLASS, start)
    }
}

impl Scope<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        match self {
            Self::Vmd => w.null(VMD_SCOPE)?,
            Self::Domain(name) => w.octets(DOMAIN_SCOPE, name.as_bytes())?,
            Self::Association => w.null(ASSOCIATION_SCOPE)?,
        }
        w.wrap(OBJECT_SCOPE, start)
    }
}

impl<'a> GetNameListRequest<'a> {
    /// Makes a request for the first names of a list.
    #[must_use]
    pub const fn new(object_class: ObjectClass, scope: Scope<'a>) -> Self {
        Self {
            object_class,
            scope,
            continue_after: None,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        if let Some(name) = self.continue_after {
            w.octets(CONTINUE_AFTER, name.as_bytes())?;
        }
        self.scope.encode(w)?;
        self.object_class.encode(w)?;
        w.wrap(GET_NAME_LIST, start)
    }
}

impl<'a> GetNameListResponse<'a> {
    /// Makes a response from its fields.
    #[must_use]
    pub const fn new(identifiers: Identifiers<'a>, more_follows: bool) -> Self {
        Self {
            identifiers,
            more_follows,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        if !self.more_follows {
            w.boolean(MORE_FOLLOWS, false)?;
        }
        w.octets(IDENTIFIERS, self.identifiers.content)?;
        w.wrap(GET_NAME_LIST, start)
    }
}

impl<'a> Identifiers<'a> {
    /// Makes a list from encoded identifiers, one after the other, and examines each one.
    ///
    /// [`Identifier::encode`] writes an identifier.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `content`.
    pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        Self::examine(content, Reader::new(content, &budget), ctx)
    }

    /// Examines and counts the identifiers that `items` gives. `content` holds the same
    /// identifiers.
    fn examine(
        content: &'a [u8],
        items: Reader<'a, '_>,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, DecodeError> {
        let len = count_items(items, ctx, decode_listed_identifier)?;
        Ok(Self { content, len })
    }

    /// Returns the identifiers, in the order of the PDU.
    ///
    /// The iterator decodes each identifier again and cannot fail.
    pub fn iter(&self) -> impl Iterator<Item = Identifier<'a>> + use<'a> {
        decoded_items(self.content, decode_listed_identifier)
    }

    /// Returns the count of identifiers.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the list has no identifier.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the encoded identifiers.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.content
    }
}

impl<'a> IdentifyResponse<'a> {
    /// Makes a response with no abstract syntaxes.
    #[must_use]
    pub const fn new(vendor: &'a [u8], model: &'a [u8], revision: &'a [u8]) -> Self {
        Self {
            vendor,
            model,
            revision,
            abstract_syntaxes: None,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        if let Some(syntaxes) = self.abstract_syntaxes {
            w.octets(ABSTRACT_SYNTAXES, syntaxes.content)?;
        }
        w.octets(REVISION, self.revision)?;
        w.octets(MODEL, self.model)?;
        w.octets(VENDOR, self.vendor)?;
        w.wrap(IDENTIFY_RESPONSE, start)
    }
}

impl<'a> Oids<'a> {
    /// Makes a list from encoded object identifiers, one after the other, and examines each one.
    ///
    /// To write an object identifier, use [`Writer::octets`] or [`Writer::oid`] with the universal
    /// tag 6.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `content`.
    pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        Self::examine(content, Reader::new(content, &budget), ctx)
    }

    /// Examines and counts the object identifiers that `items` gives. `content` holds the same
    /// object identifiers.
    fn examine(
        content: &'a [u8],
        items: Reader<'a, '_>,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, DecodeError> {
        let len = count_items(items, ctx, decode_oid)?;
        Ok(Self { content, len })
    }

    /// Returns the object identifiers, in the order of the PDU.
    ///
    /// The iterator decodes each object identifier again and cannot fail.
    pub fn iter(&self) -> impl Iterator<Item = Oid<'a>> + use<'a> {
        decoded_items(self.content, decode_oid)
    }

    /// Returns the count of object identifiers.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the list has no object identifier.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the encoded object identifiers.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.content
    }
}

impl AttributesRequest<'_> {
    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        match self {
            Self::Name(name) => name.encode_explicit(BY_NAME, w)?,
            Self::Address(address) => address.encode_explicit(BY_ADDRESS, w)?,
        }
        w.wrap(GET_ATTRIBUTES, start)
    }
}

impl<'a> AttributesResponse<'a> {
    /// Makes a response with no address.
    #[must_use]
    pub const fn new(mms_deletable: bool, type_specification: TypeSpecification<'a>) -> Self {
        Self {
            mms_deletable,
            address: None,
            type_specification,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        self.type_specification.encode(w)?;
        w.wrap(TYPE_SPECIFICATION, start)?;
        if let Some(address) = &self.address {
            address.encode_explicit(ADDRESS, w)?;
        }
        w.boolean(MMS_DELETABLE, self.mms_deletable)?;
        w.wrap(GET_ATTRIBUTES, start)
    }
}

impl<'a> DefineListRequest<'a> {
    /// Makes a request from its fields.
    #[must_use]
    pub const fn new(name: ObjectName<'a>, variables: VariableList<'a>) -> Self {
        Self { name, variables }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        w.octets(DEFINED_VARIABLES, self.variables.as_bytes())?;
        self.name.encode(w)?;
        w.wrap(DEFINE_LIST_REQUEST, start)
    }
}

impl<'a> ListAttributesResponse<'a> {
    /// Makes a response from its fields.
    #[must_use]
    pub const fn new(mms_deletable: bool, variables: VariableList<'a>) -> Self {
        Self {
            mms_deletable,
            variables,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        w.octets(LISTED_VARIABLES, self.variables.as_bytes())?;
        w.boolean(MMS_DELETABLE, self.mms_deletable)?;
        w.wrap(GET_LIST_ATTRIBUTES, start)
    }
}

impl<'a> DeleteListRequest<'a> {
    /// Makes a request to delete the lists with these names, which is the scope 0.
    #[must_use]
    pub const fn new(names: ObjectNames<'a>) -> Self {
        Self {
            scope: 0,
            names: Some(names),
            domain: None,
        }
    }

    /// Makes a request with this scope, and with no names and no domain.
    ///
    /// For the scope 2, also set [`domain`](Self::domain).
    #[must_use]
    pub const fn with_scope(scope: i64) -> Self {
        Self {
            scope,
            names: None,
            domain: None,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        if let Some(domain) = self.domain {
            w.octets(DOMAIN_NAME, domain.as_bytes())?;
        }
        if let Some(names) = self.names {
            w.octets(LIST_NAMES, names.content)?;
        }
        w.integer(SCOPE_OF_DELETE, self.scope)?;
        w.wrap(DELETE_LIST, start)
    }
}

impl<'a> ObjectNames<'a> {
    /// Makes a list from encoded names, one after the other, and examines each one.
    ///
    /// [`ObjectName::encode`] writes a name.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `content`.
    pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        Self::examine(content, Reader::new(content, &budget), ctx)
    }

    /// Examines and counts the names that `items` gives. `content` holds the same names.
    fn examine(
        content: &'a [u8],
        items: Reader<'a, '_>,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, DecodeError> {
        let len = count_items(items, ctx, decode_object_name)?;
        Ok(Self { content, len })
    }

    /// Returns the names, in the order of the PDU.
    ///
    /// The iterator decodes each name again and cannot fail.
    pub fn iter(&self) -> impl Iterator<Item = ObjectName<'a>> + use<'a> {
        decoded_items(self.content, decode_object_name)
    }

    /// Returns the count of names.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the list has no name.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the encoded names.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.content
    }
}

impl DeleteListResponse {
    /// Makes a response from its fields.
    #[must_use]
    pub const fn new(matched: u64, deleted: u64) -> Self {
        Self { matched, deleted }
    }

    pub(super) fn encode(self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        w.unsigned(NUMBER_DELETED, self.deleted)?;
        w.unsigned(NUMBER_MATCHED, self.matched)?;
        w.wrap(DELETE_LIST, start)
    }
}

impl<'a> EventNotification<'a> {
    /// Makes a notification with no optional field.
    #[must_use]
    pub const fn new(
        enrollment: ObjectName<'a>,
        condition: EventCondition<'a>,
        severity: u64,
        transition_time: EventTime,
    ) -> Self {
        Self {
            enrollment,
            condition,
            severity,
            current_state: None,
            transition_time,
            notification_lost: false,
            alarm_acknowledgment_rule: None,
            action_result: None,
        }
    }

    pub(super) fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        if let Some(result) = self.action_result {
            w.octets(ACTION_RESULT, result)?;
        }
        if let Some(rule) = self.alarm_acknowledgment_rule {
            w.integer(ACKNOWLEDGMENT_RULE, rule)?;
        }
        if self.notification_lost {
            w.boolean(NOTIFICATION_LOST, true)?;
        }
        self.transition_time.encode(w)?;
        if let Some(state) = self.current_state {
            w.integer(CURRENT_STATE, state)?;
        }
        w.unsigned(SEVERITY, self.severity)?;
        self.condition.encode(w)?;
        self.enrollment.encode_explicit(ENROLLMENT, w)?;
        w.wrap(EVENT_NOTIFICATION, start)
    }
}

impl EventCondition<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        match self {
            Self::Name(name) => name.encode(w)?,
            Self::WrappedName(name) => name.encode_explicit(WRAPPED_NAME, w)?,
            Self::Undefined => w.null(UNDEFINED_CONDITION)?,
        }
        w.wrap(CONDITION, start)
    }
}

impl EventTime {
    fn encode(self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        match self {
            Self::TimeOfDay(time) => time.encode(TIME_OF_DAY, w)?,
            Self::SequenceNumber(number) => w.unsigned(SEQUENCE_NUMBER, number)?,
            Self::Undefined => w.null(UNDEFINED_TIME)?,
        }
        w.wrap(TRANSITION_TIME, start)
    }
}

// The caller of each `pub(super)` function below examines the tag of the service. In each function,
// `parent` is the reader that returned `tlv`.

pub(super) fn decode_name_list_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<GetNameListRequest<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [class, scope, name] = read_fields(&mut fields, &NAME_LIST_REQUEST_FIELDS, ctx)?;
    let (class, scope) = class.zip(scope).ok_or(missing)?;
    Ok(GetNameListRequest {
        object_class: decode_object_class(&class, &fields)?,
        scope: decode_scope(&scope, &fields, ctx)?,
        continue_after: name.map(|name| decode_identifier(&name, ctx)).transpose()?,
    })
}

pub(super) fn decode_name_list_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<GetNameListResponse<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [names, more_follows] = read_fields(&mut fields, &NAME_LIST_RESPONSE_FIELDS, ctx)?;
    let names = names.ok_or(missing)?;
    Ok(GetNameListResponse {
        identifiers: Identifiers::examine(names.content, fields.enter(&names)?, ctx)?,
        // An absent field means that more names follow.
        more_follows: more_follows.map_or(Ok(true), |more| bool_field(&more))?,
    })
}

pub(super) fn decode_identify_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<IdentifyResponse<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [vendor, model, revision, syntaxes] = read_fields(&mut fields, &IDENTIFY_FIELDS, ctx)?;
    Ok(IdentifyResponse {
        vendor: vendor.ok_or(missing)?.content,
        model: model.ok_or(missing)?.content,
        revision: revision.ok_or(missing)?.content,
        abstract_syntaxes: syntaxes
            .map(|syntaxes| Oids::examine(syntaxes.content, fields.enter(&syntaxes)?, ctx))
            .transpose()?,
    })
}

pub(super) fn decode_attributes_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<AttributesRequest<'a>, DecodeError> {
    let (variable, content) = only_element(tlv, parent)?;
    match variable.tag {
        BY_NAME => decode_explicit_name(&variable, &content, ctx).map(AttributesRequest::Name),
        BY_ADDRESS => decode_explicit_address(&variable, &content).map(AttributesRequest::Address),
        _ => Err(mms_error(DecodeErrorKind::InvalidTag, variable.offset)),
    }
}

pub(super) fn decode_attributes_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<AttributesResponse<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [deletable, address, ty] = read_fields(&mut fields, &ATTRIBUTES_FIELDS, ctx)?;
    let (deletable, ty) = deletable.zip(ty).ok_or(missing)?;
    Ok(AttributesResponse {
        mms_deletable: bool_field(&deletable)?,
        address: address
            .map(|address| decode_explicit_address(&address, &fields))
            .transpose()?,
        type_specification: decode_explicit_type(&ty, &fields, ctx)?,
    })
}

pub(super) fn decode_define_list_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<DefineListRequest<'a>, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    let name = decode_object_name(&read_next(&mut fields, tlv)?, &fields, ctx)?;
    let variables = read_required(&mut fields, tlv, DEFINED_VARIABLES)?;
    let variables = decode_variable_list(&variables, &fields, ctx)?;
    skip_unknown_fields(&mut fields, ctx)?;
    Ok(DefineListRequest { name, variables })
}

pub(super) fn decode_list_attributes_response<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<ListAttributesResponse<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [deletable, variables] = read_fields(&mut fields, &LIST_ATTRIBUTES_FIELDS, ctx)?;
    let (deletable, variables) = deletable.zip(variables).ok_or(missing)?;
    Ok(ListAttributesResponse {
        mms_deletable: bool_field(&deletable)?,
        variables: decode_variable_list(&variables, &fields, ctx)?,
    })
}

pub(super) fn decode_delete_list_request<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<DeleteListRequest<'a>, DecodeError> {
    let mut fields = parent.enter(tlv)?;
    let [scope, names, domain] = read_fields(&mut fields, &DELETE_REQUEST_FIELDS, ctx)?;
    Ok(DeleteListRequest {
        scope: scope.map_or(Ok(0), |scope| integer_field(&scope))?,
        names: names
            .map(|names| ObjectNames::examine(names.content, fields.enter(&names)?, ctx))
            .transpose()?,
        domain: domain
            .map(|domain| decode_identifier(&domain, ctx))
            .transpose()?,
    })
}

pub(super) fn decode_delete_list_response(
    tlv: &Tlv<'_>,
    parent: &Reader<'_, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<DeleteListResponse, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [matched, deleted] = read_fields(&mut fields, &DELETE_RESPONSE_FIELDS, ctx)?;
    let (matched, deleted) = matched.zip(deleted).ok_or(missing)?;
    Ok(DeleteListResponse {
        matched: unsigned_field(&matched)?,
        deleted: unsigned_field(&deleted)?,
    })
}

pub(super) fn decode_event_notification<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<EventNotification<'a>, DecodeError> {
    let missing = mms_error(DecodeErrorKind::InvalidValue, tlv.offset);
    let mut fields = parent.enter(tlv)?;
    let [
        enrollment,
        condition,
        severity,
        state,
        time,
        lost,
        rule,
        result,
    ] = read_fields(&mut fields, &EVENT_FIELDS, ctx)?;
    let (enrollment, condition) = enrollment.zip(condition).ok_or(missing)?;
    let (severity, time) = severity.zip(time).ok_or(missing)?;
    Ok(EventNotification {
        enrollment: decode_explicit_name(&enrollment, &fields, ctx)?,
        condition: decode_condition(&condition, &fields, ctx)?,
        severity: unsigned_field(&severity)?,
        current_state: state.as_ref().map(integer_field).transpose()?,
        transition_time: decode_event_time(&time, &fields)?,
        notification_lost: flag_field(lost)?,
        alarm_acknowledgment_rule: rule.as_ref().map(integer_field).transpose()?,
        action_result: result
            .map(|result| undecoded(&result, &fields))
            .transpose()?,
    })
}

fn decode_object_class(tlv: &Tlv<'_>, parent: &Reader<'_, '_>) -> Result<ObjectClass, DecodeError> {
    let (class, _) = only_element(tlv, parent)?;
    match class.tag {
        BASIC_CLASS => integer_field(&class).map(ObjectClass::Basic),
        ADDITIONAL_CLASS => integer_field(&class).map(ObjectClass::Additional),
        _ => Err(mms_error(DecodeErrorKind::InvalidTag, class.offset)),
    }
}

fn decode_scope<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Scope<'a>, DecodeError> {
    let (scope, _) = only_element(tlv, parent)?;
    match scope.tag {
        VMD_SCOPE => null_field(&scope).map(|()| Scope::Vmd),
        DOMAIN_SCOPE => decode_identifier(&scope, ctx).map(Scope::Domain),
        ASSOCIATION_SCOPE => null_field(&scope).map(|()| Scope::Association),
        _ => Err(mms_error(DecodeErrorKind::InvalidTag, scope.offset)),
    }
}

/// Decodes the type inside `tlv`, which has an explicit tag.
fn decode_explicit_type<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<TypeSpecification<'a>, DecodeError> {
    let (ty, content) = only_element(tlv, parent)?;
    decode_type(&ty, &content, ctx)
}

fn decode_condition<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<EventCondition<'a>, DecodeError> {
    let (condition, content) = only_element(tlv, parent)?;
    match condition.tag {
        WRAPPED_NAME => {
            decode_explicit_name(&condition, &content, ctx).map(EventCondition::WrappedName)
        }
        UNDEFINED_CONDITION => null_field(&condition).map(|()| EventCondition::Undefined),
        _ => decode_object_name(&condition, &content, ctx).map(EventCondition::Name),
    }
}

fn decode_event_time(tlv: &Tlv<'_>, parent: &Reader<'_, '_>) -> Result<EventTime, DecodeError> {
    let (time, _) = only_element(tlv, parent)?;
    match time.tag {
        TIME_OF_DAY => BinaryTime::from_content(time.content)
            .map(EventTime::TimeOfDay)
            .map_err(|kind| mms_error(kind, time.offset)),
        SEQUENCE_NUMBER => unsigned_field(&time).map(EventTime::SequenceNumber),
        UNDEFINED_TIME => null_field(&time).map(|()| EventTime::Undefined),
        _ => Err(mms_error(DecodeErrorKind::InvalidTag, time.offset)),
    }
}

/// Decodes an item of [`Identifiers`].
fn decode_listed_identifier<'a>(
    tlv: &Tlv<'a>,
    _parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<Identifier<'a>, DecodeError> {
    if tlv.tag != IDENTIFIER {
        return Err(mms_error(DecodeErrorKind::InvalidTag, tlv.offset));
    }
    decode_identifier(tlv, ctx)
}

/// Decodes an item of [`Oids`].
fn decode_oid<'a>(
    tlv: &Tlv<'a>,
    _parent: &Reader<'a, '_>,
    _ctx: &mut DecodeCtx<'_>,
) -> Result<Oid<'a>, DecodeError> {
    if tlv.tag != OBJECT_IDENTIFIER {
        return Err(mms_error(DecodeErrorKind::InvalidTag, tlv.offset));
    }
    Oid::from_content(tlv.content).map_err(|kind| mms_error(kind, tlv.offset))
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::dialect::{Deviation, Mode};
    use crate::error::Layer;
    use crate::mms::service::{Request, Response, UnconfirmedService};
    use crate::mms::testutil::{
        LIMITS, MODES, arb_event, arb_object_request, arb_object_response, assert_all_or_none,
        assert_ber_limits, assert_both, assert_decodes_again, assert_deviations, assert_not_longer,
        ber_error, check_modes, confirmed, domain_specific, element, for_each_change, id,
        request_pdu, response_pdu, run, strict, tags_except, unknown_fields, view, written,
    };
    use crate::mms::variable::{VariableEntry, VariableSpecification};
    use crate::mms::{Pdu, Unconfirmed, decode};
    use crate::testdata::hex;

    type Outcome<'a> = Result<Pdu<'a>, DecodeError>;

    const A: ObjectName<'static> = ObjectName::VmdSpecific(id(b"A"));
    const B: ObjectName<'static> = ObjectName::VmdSpecific(id(b"B"));
    const A_OF_TEST: ObjectName<'static> = domain_specific(b"TEST", b"A");

    fn wrong(kind: DecodeErrorKind, offset: usize) -> Outcome<'static> {
        Err(mms_error(kind, offset))
    }

    fn event_pdu(event: EventNotification<'_>) -> Pdu<'_> {
        Pdu::Unconfirmed(Unconfirmed::new(UnconfirmedService::EventNotification(
            event,
        )))
    }

    /// Returns the request in a PDU whose service has these octets.
    fn request(service: &[u8]) -> Request<'static> {
        let Ok(Pdu::ConfirmedRequest(pdu)) = strict(confirmed(0xA0, service).leak()) else {
            panic!("not a request: {service:02X?}")
        };
        pdu.service
    }

    /// Returns the response in a PDU whose service has these octets.
    fn response(service: &[u8]) -> Response<'static> {
        let Ok(Pdu::ConfirmedResponse(pdu)) = strict(confirmed(0xA1, service).leak()) else {
            panic!("not a response: {service:02X?}")
        };
        pdu.service
    }

    /// Returns the event in a PDU whose service has these octets.
    fn event(service: &[u8]) -> EventNotification<'static> {
        let Ok(Pdu::Unconfirmed(pdu)) = strict(element(0xA3, service).leak()) else {
            panic!("not unconfirmed: {service:02X?}")
        };
        let UnconfirmedService::EventNotification(event) = pdu.service else {
            panic!("not an event: {service:02X?}")
        };
        event
    }

    fn identifiers(names: &[&[u8]]) -> Identifiers<'static> {
        let names: Vec<_> = names.iter().map(|name| id(name)).collect();
        view(&names, Identifier::encode, Identifiers::from_encoded)
    }

    fn object_names(names: &[ObjectName<'_>]) -> ObjectNames<'static> {
        view(names, ObjectName::encode, ObjectNames::from_encoded)
    }

    /// The object identifiers 1.0.9506.2.1 and 2.1.1.
    fn oids() -> Oids<'static> {
        Oids {
            content: &hex!("060528ca22020106025101"),
            len: 2,
        }
    }

    fn variables(names: &[ObjectName<'static>]) -> VariableList<'static> {
        let entry = |name: &_| VariableEntry::new(VariableSpecification::Name(*name));
        let entries: Vec<_> = names.iter().map(entry).collect();
        view(&entries, VariableEntry::encode, VariableList::from_encoded)
    }

    /// Returns one or more requests for each service, with the octets of the service.
    fn requests() -> [(&'static [u8], Request<'static>); 12] {
        let variable_lists = GetNameListRequest {
            continue_after: Some(id(b"B")),
            ..GetNameListRequest::new(ObjectClass::Basic(2), Scope::Domain(id(b"TEST")))
        };
        let of_domain = DeleteListRequest {
            scope: 2,
            names: None,
            domain: Some(id(b"TEST")),
        };
        [
            (
                &hex!("a109a003800100a1028000"),
                Request::GetNameList(GetNameListRequest::new(ObjectClass::Basic(0), Scope::Vmd)),
            ),
            (
                &hex!("a110a003800102a106810454455354820142"),
                Request::GetNameList(variable_lists),
            ),
            (
                &hex!("a109a003810101a1028200"),
                Request::GetNameList(GetNameListRequest::new(
                    ObjectClass::Additional(1),
                    Scope::Association,
                )),
            ),
            (&hex!("8200"), Request::Identify),
            (
                &hex!("a605a003800141"),
                Request::GetVariableAccessAttributes(AttributesRequest::Name(A)),
            ),
            (
                &hex!("a605a103800105"),
                Request::GetVariableAccessAttributes(AttributesRequest::Address(Address::Numeric(
                    5,
                ))),
            ),
            (
                &hex!("ab0c800141a0073005a003800142"),
                Request::DefineNamedVariableList(DefineListRequest::new(A, variables(&[B]))),
            ),
            (
                &hex!("ab0da1091a04544553541a0141a000"),
                Request::DefineNamedVariableList(DefineListRequest::new(A_OF_TEST, variables(&[]))),
            ),
            (
                &hex!("ac03800141"),
                Request::GetNamedVariableListAttributes(A),
            ),
            (
                &hex!("ac0ba1091a04544553541a0141"),
                Request::GetNamedVariableListAttributes(A_OF_TEST),
            ),
            (
                &hex!("ad13800100a10e800141a1091a04544553541a0141"),
                Request::DeleteNamedVariableList(DeleteListRequest::new(object_names(&[
                    A, A_OF_TEST,
                ]))),
            ),
            (
                &hex!("ad09800102820454455354"),
                Request::DeleteNamedVariableList(of_domain),
            ),
        ]
    }

    /// Returns one or more responses for each service, with the octets of the service.
    fn responses() -> [(&'static [u8], Response<'static>); 10] {
        let names = identifiers(&[b"A", b"B"]);
        let with_syntaxes = IdentifyResponse {
            abstract_syntaxes: Some(oids()),
            ..IdentifyResponse::new(b"A", b"", b"C")
        };
        let with_address = AttributesResponse {
            address: Some(Address::Numeric(5)),
            ..AttributesResponse::new(true, TypeSpecification::Boolean)
        };
        [
            (
                &hex!("a108a0061a01411a0142"),
                Response::GetNameList(GetNameListResponse::new(names, true)),
            ),
            (
                &hex!("a10ba0061a01411a0142810100"),
                Response::GetNameList(GetNameListResponse::new(names, false)),
            ),
            (
                &hex!("a209800141810142820143"),
                Response::Identify(IdentifyResponse::new(b"A", b"B", b"C")),
            ),
            (
                &hex!("a2158001418100820143a30b060528ca22020106025101"),
                Response::Identify(with_syntaxes),
            ),
            (
                &hex!("a608800100a203850110"),
                Response::GetVariableAccessAttributes(AttributesResponse::new(
                    false,
                    TypeSpecification::Integer(16),
                )),
            ),
            (
                &hex!("a60c8001ffa103800105a2028300"),
                Response::GetVariableAccessAttributes(with_address),
            ),
            (&hex!("8b00"), Response::DefineNamedVariableList),
            (
                &hex!("ac0c800100a1073005a003800142"),
                Response::GetNamedVariableListAttributes(ListAttributesResponse::new(
                    false,
                    variables(&[B]),
                )),
            ),
            (
                &hex!("ac058001ffa100"),
                Response::GetNamedVariableListAttributes(ListAttributesResponse::new(
                    true,
                    variables(&[]),
                )),
            ),
            (
                &hex!("ad06800102810101"),
                Response::DeleteNamedVariableList(DeleteListResponse::new(2, 1)),
            ),
        ]
    }

    /// Returns events with each layout of the condition and each form of the time, with the octets
    /// of the service. The third one has each optional field.
    fn events() -> [(&'static [u8], EventNotification<'static>); 4] {
        let with_date = EventTime::TimeOfDay(BinaryTime::new(1, Some(0x3BFF)));
        let without_date = EventTime::TimeOfDay(BinaryTime::new(1, None));
        let name = EventCondition::Name;
        [
            (
                &hex!("a217a003800141a103800142820140a4088006000000013bff"),
                EventNotification::new(A, name(B), 64, with_date),
            ),
            (
                &hex!("a21da003800141a10ba1091a04544553541a0141820140a406800400000001"),
                EventNotification::new(A, name(A_OF_TEST), 64, without_date),
            ),
            (
                &hex!(
                    "a226a003800141a105a003800142820140830102a4038101058601ff870101\
                     a807a003800141a100"
                ),
                EventNotification {
                    current_state: Some(2),
                    notification_lost: true,
                    alarm_acknowledgment_rule: Some(1),
                    action_result: Some(&hex!("a003800141a100")),
                    ..EventNotification::new(
                        A,
                        EventCondition::WrappedName(B),
                        64,
                        EventTime::SequenceNumber(5),
                    )
                },
            ),
            (
                &hex!("a210a003800141a1028100820140a4028200"),
                EventNotification::new(A, EventCondition::Undefined, 64, EventTime::Undefined),
            ),
        ]
    }

    /// Returns the PDUs of the three functions above, with the octets.
    fn pdus() -> Vec<(Vec<u8>, Pdu<'static>)> {
        let requests = requests()
            .map(|(octets, service)| (confirmed(0xA0, octets), request_pdu(service)))
            .into_iter();
        let responses =
            responses().map(|(octets, service)| (confirmed(0xA1, octets), response_pdu(service)));
        let events = events().map(|(octets, event)| (element(0xA3, octets), event_pdu(event)));
        requests.chain(responses).chain(events).collect()
    }

    #[test]
    fn decodes_and_encodes_each_form_of_a_service() {
        for (octets, pdu) in pdus() {
            assert_eq!(strict(&octets), Ok(pdu));
            assert_eq!(written(|w| pdu.encode(w)), octets);
        }
    }

    #[test]
    fn a_name_list_without_more_follows_has_more() {
        let Pdu::ConfirmedResponse(pdu) = strict(&hex!("a10d020107a108a0061a01411a0142")).unwrap()
        else {
            panic!("not a response")
        };
        let Response::GetNameList(list) = pdu.service else {
            panic!("not a name list")
        };
        assert!(list.more_follows);
        let names: Vec<_> = list
            .identifiers
            .iter()
            .map(|name| name.as_bytes())
            .collect();
        assert_eq!(names, [b"A", b"B"]);
        let Pdu::ConfirmedResponse(pdu) =
            strict(&hex!("a110020107a10ba0061a01411a0142810100")).unwrap()
        else {
            panic!("not a response")
        };
        assert!(matches!(pdu.service, Response::GetNameList(list) if !list.more_follows));
    }

    #[test]
    fn writes_more_follows_only_for_false() {
        for octets in [
            &hex!("a10d020107a108a0061a01411a0142")[..],
            &hex!("a110020107a10ba0061a01411a0142810100"),
        ] {
            let pdu = strict(octets).unwrap();
            assert_eq!(written(|w| pdu.encode(w)), octets);
        }
        // A peer can send the default value.
        for more in [&hex!("8101ff"), &hex!("810101")] {
            let service = element(0xA1, &[&hex!("a0061a01411a0142")[..], more].concat());
            let Response::GetNameList(list) = response(&service) else {
                panic!("not a name list")
            };
            assert!(list.more_follows);
            let again = written(|w| response_pdu(Response::GetNameList(list)).encode(w));
            assert_eq!(again, hex!("a10d020107a108a0061a01411a0142"));
        }
    }

    #[test]
    fn the_same_octets_are_a_conclude_request_and_a_define_response() {
        assert_eq!(strict(&hex!("8b00")), Ok(Pdu::ConcludeRequest));
        let Pdu::ConfirmedResponse(pdu) = strict(&hex!("a1050201078b00")).unwrap() else {
            panic!("not a response")
        };
        assert_eq!(pdu.service, Response::DefineNamedVariableList);
    }

    #[test]
    fn an_identify_request_with_content_is_an_error() {
        let length = DecodeErrorKind::InvalidLength;
        assert_eq!(strict(&hex!("a006020101820100")), wrong(length, 5));
        // The same applies to the define response, which also has no content.
        assert_eq!(strict(&hex!("a1060201018b0100")), wrong(length, 5));
    }

    #[test]
    fn decodes_a_name_list_request_for_each_scope() {
        for (octets, scope) in [
            (&hex!("8000")[..], Scope::Vmd),
            (&hex!("810454455354"), Scope::Domain(id(b"TEST"))),
            (&hex!("8200"), Scope::Association),
        ] {
            for (class_octets, class) in [
                (&hex!("800109")[..], ObjectClass::Basic(9)),
                (&hex!("810100"), ObjectClass::Additional(0)),
                (&hex!("8002012c"), ObjectClass::Basic(300)),
                (&hex!("8001ff"), ObjectClass::Basic(-1)),
            ] {
                let fields = [element(0xA0, class_octets), element(0xA1, octets)].concat();
                let service = element(0xA1, &fields);
                let list = GetNameListRequest::new(class, scope);
                assert_eq!(request(&service), Request::GetNameList(list));
            }
        }
    }

    #[test]
    fn decodes_a_name_list_request_that_continues_after_a_name() {
        let service = hex!("a10ea003800100a102800082035f4131");
        let Request::GetNameList(list) = request(&service) else {
            panic!("not a name list")
        };
        assert_eq!(list.continue_after, Some(id(b"_A1")));
        let without = GetNameListRequest {
            continue_after: None,
            ..list
        };
        assert_eq!(
            without,
            GetNameListRequest::new(ObjectClass::Basic(0), Scope::Vmd)
        );
    }

    #[test]
    fn decodes_an_identify_response() {
        // The three strings can have any octets, or none.
        let strings = hex!("8004546573748100820200ff");
        let Response::Identify(identify) = response(&element(0xA2, &strings)) else {
            panic!("not an Identify response")
        };
        assert_eq!((identify.vendor, identify.model), (&b"Test"[..], &b""[..]));
        assert_eq!(identify.revision, [0x00, 0xFF]);
        assert_eq!(identify.abstract_syntaxes, None);

        let syntaxes = hex!("a30b060528ca22020106025101");
        let service = element(0xA2, &[&strings[..], &syntaxes].concat());
        let Response::Identify(with_syntaxes) = response(&service) else {
            panic!("not an Identify response")
        };
        let list = with_syntaxes.abstract_syntaxes.unwrap();
        let texts: Vec<_> = list.iter().map(|oid| oid.to_string()).collect();
        assert_eq!(texts, ["1.0.9506.2.1", "2.1.1"]);
        let without = IdentifyResponse {
            abstract_syntaxes: None,
            ..with_syntaxes
        };
        assert_eq!(without, identify);
    }

    #[test]
    fn decodes_the_attributes_of_a_variable() {
        for (octets, variable) in [
            (
                &hex!("a60da00ba1091a04544553541a0141")[..],
                AttributesRequest::Name(A_OF_TEST),
            ),
            (
                &hex!("a605a003820141"),
                AttributesRequest::Name(ObjectName::AaSpecific(id(b"A"))),
            ),
            (
                &hex!("a606a10481024142"),
                AttributesRequest::Address(Address::Symbolic(b"AB")),
            ),
            (
                &hex!("a606a104820200ff"),
                AttributesRequest::Address(Address::Unconstrained(&[0x00, 0xFF])),
            ),
        ] {
            let service = Request::GetVariableAccessAttributes(variable);
            assert_eq!(request(octets), service);
            let pdu = request_pdu(service);
            assert_eq!(written(|w| pdu.encode(w)), confirmed(0xA0, octets));
        }

        // The type is a structure with one component, the boolean `A`.
        let service = hex!("a618800100a10481024142a20da20ba1093007800141a1028300");
        let Response::GetVariableAccessAttributes(attributes) = response(&service) else {
            panic!("not the attributes of a variable")
        };
        assert!(!attributes.mms_deletable);
        assert_eq!(attributes.address, Some(Address::Symbolic(b"AB")));
        let TypeSpecification::Structure { components, .. } = attributes.type_specification else {
            panic!("not a structure")
        };
        let components: Vec<_> = components.iter().collect();
        let [component] = components[..] else {
            panic!("not one component: {components:?}")
        };
        assert_eq!(component.name, Some(id(b"A")));
        assert_eq!(component.ty.get(), TypeSpecification::Boolean);
    }

    #[test]
    fn defines_reads_and_deletes_a_named_variable_list() {
        let define = hex!("ab1ba1091a04544553541a0141a00e3005a0038001413005a003800142");
        let Request::DefineNamedVariableList(define) = request(&define) else {
            panic!("not a define request")
        };
        assert_eq!(define.name, A_OF_TEST);
        let names: Vec<_> = define
            .variables
            .iter()
            .map(|entry| entry.variable)
            .collect();
        assert_eq!(names, [A, B].map(VariableSpecification::Name));
        assert_eq!(response(&hex!("8b00")), Response::DefineNamedVariableList);

        let read = request(&hex!("ac0ba1091a04544553541a0141"));
        assert_eq!(read, Request::GetNamedVariableListAttributes(A_OF_TEST));
        let read = response(&hex!("ac138001ffa10e3005a0038001413005a003800142"));
        let Response::GetNamedVariableListAttributes(attributes) = read else {
            panic!("not the attributes of a list")
        };
        assert!(attributes.mms_deletable);
        assert_eq!(attributes.variables, define.variables);

        let delete = request(&hex!("ad10800100a10ba1091a04544553541a0141"));
        let Request::DeleteNamedVariableList(delete) = delete else {
            panic!("not a delete request")
        };
        assert_eq!((delete.scope, delete.domain), (0, None));
        assert!(delete.names.unwrap().iter().eq([A_OF_TEST]));
        let deleted = response(&hex!("ad0780020100810101"));
        let Response::DeleteNamedVariableList(deleted) = deleted else {
            panic!("not a delete response")
        };
        assert_eq!((deleted.matched, deleted.deleted), (256, 1));
    }

    #[test]
    fn a_delete_request_without_a_scope_has_the_scope_zero() {
        let delete = |scope: &[u8], fields: &[u8]| {
            let service = element(0xAD, &[scope, fields].concat());
            let Request::DeleteNamedVariableList(delete) = request(&service) else {
                panic!("not a delete request: {service:02X?}")
            };
            delete
        };
        let names = Some(object_names(&[A]));
        let domain = Some(id(b"B"));
        for (fields, names, domain) in [
            (&hex!("a103800141820142")[..], names, domain),
            (&hex!("a103800141"), names, None),
            (&hex!("820142"), None, domain),
            (&[], None, None),
        ] {
            for (scope_octets, scope) in [
                (&[][..], 0),
                (&hex!("800100"), 0),
                (&hex!("800103"), 3),
                (&hex!("8001ff"), -1),
            ] {
                let expected = DeleteListRequest {
                    scope,
                    names,
                    domain,
                };
                assert_eq!(delete(scope_octets, fields), expected);
            }
            // The encoder writes the scope also if it is zero.
            let pdu = request_pdu(Request::DeleteNamedVariableList(delete(&[], fields)));
            let service = element(0xAD, &[&hex!("800100"), fields].concat());
            assert_eq!(written(|w| pdu.encode(w)), confirmed(0xA0, &service));
        }
    }

    #[test]
    fn a_delete_request_with_a_scope_needs_no_names() {
        for (service, scope, domain) in [
            (&hex!("ad03800101")[..], 1, None),
            (&hex!("ad09800102820454455354"), 2, Some(id(b"TEST"))),
            (&hex!("ad03800103"), 3, None),
        ] {
            let mut delete = DeleteListRequest::with_scope(scope);
            assert_eq!(
                (delete.scope, delete.names, delete.domain),
                (scope, None, None)
            );
            delete.domain = domain;
            let delete = Request::DeleteNamedVariableList(delete);
            assert_eq!(request(service), delete);
            let encoded = written(|w| request_pdu(delete).encode(w));
            assert_eq!(encoded, confirmed(0xA0, service));
        }
    }

    /// Returns the octets of an event service with these fields. The first four are the enrollment,
    /// the condition, the severity, and the time.
    fn event_octets(fields: [&[u8]; 5]) -> Vec<u8> {
        element(0xA2, &fields.concat())
    }

    #[test]
    fn decodes_both_layouts_of_an_event_notification() {
        let name = EventCondition::Name;
        for (octets, condition) in [
            (&hex!("a103800142")[..], name(B)),
            (&hex!("a10ba1091a04544553541a0141"), name(A_OF_TEST)),
            (&hex!("a103820142"), name(ObjectName::AaSpecific(id(b"B")))),
            (&hex!("a105a003800142"), EventCondition::WrappedName(B)),
            (
                &hex!("a10da00ba1091a04544553541a0141"),
                EventCondition::WrappedName(A_OF_TEST),
            ),
            (&hex!("a1028100"), EventCondition::Undefined),
        ] {
            let time = hex!("a4028200");
            let service = event_octets([&hex!("a003800141"), octets, &hex!("820140"), &time, &[]]);
            let expected = EventNotification::new(A, condition, 64, EventTime::Undefined);
            assert_eq!(event(&service), expected);
            let encoded = written(|w| event_pdu(expected).encode(w));
            assert_eq!(encoded, element(0xA3, &service));
        }
    }

    #[test]
    fn decodes_each_form_of_an_event_time() {
        let time_of_day =
            |milliseconds, days| EventTime::TimeOfDay(BinaryTime::new(milliseconds, days));
        for (octets, time) in [
            (&hex!("a406800405265bff")[..], time_of_day(86_399_999, None)),
            (&hex!("a4088006000000013bff"), time_of_day(1, Some(0x3BFF))),
            (&hex!("a403810105"), EventTime::SequenceNumber(5)),
            (
                &hex!("a40b810900ffffffffffffffff"),
                EventTime::SequenceNumber(u64::MAX),
            ),
            (&hex!("a4028200"), EventTime::Undefined),
        ] {
            let condition = hex!("a1028100");
            let severity = hex!("82020100");
            let service = event_octets([&hex!("a003800141"), &condition, &severity, octets, &[]]);
            let expected = EventNotification::new(A, EventCondition::Undefined, 256, time);
            assert_eq!(event(&service), expected);
            let encoded = written(|w| event_pdu(expected).encode(w));
            assert_eq!(encoded, element(0xA3, &service));
        }
    }

    /// The four required fields of an event, which are 16 octets.
    const EVENT_START: &[u8] = &hex!("a003800141a1028100820140a4028200");

    #[test]
    fn the_optional_fields_of_an_event_are_independent() {
        let event_with = |fields: &[u8]| event(&element(0xA2, &[EVENT_START, fields].concat()));
        let none = event_with(&[]);
        let expected =
            EventNotification::new(A, EventCondition::Undefined, 64, EventTime::Undefined);
        assert_eq!(none, expected);
        for (fields, expected) in [
            (
                &hex!("8601ff")[..],
                EventNotification {
                    notification_lost: true,
                    ..none
                },
            ),
            (&hex!("860100"), none),
            (
                &hex!("8701ff"),
                EventNotification {
                    alarm_acknowledgment_rule: Some(-1),
                    ..none
                },
            ),
            (
                &hex!("a800"),
                EventNotification {
                    action_result: Some(&[]),
                    ..none
                },
            ),
        ] {
            assert_eq!(event_with(fields), expected);
        }
        // The state comes in front of the time.
        let service = event_octets([
            &hex!("a003800141"),
            &hex!("a1028100"),
            &hex!("820140"),
            &hex!("8302012c"),
            &hex!("a4028200"),
        ]);
        let with_state = EventNotification {
            current_state: Some(300),
            ..none
        };
        assert_eq!(event(&service), with_state);
    }

    #[test]
    fn a_part_that_is_not_decoded_must_be_complete() {
        // The content of the action result starts at the offset 22.
        let input = |part: &[u8]| {
            let service = [EVENT_START, &element(0xA8, part)].concat();
            element(0xA3, &element(0xA2, &service))
        };
        for part in [
            &[][..],
            &hex!("a003800141a100"),
            &hex!("a003800141a18080010500000500"),
        ] {
            let input = input(part);
            let Ok(Pdu::Unconfirmed(pdu)) = strict(&input) else {
                panic!("not unconfirmed: {input:02X?}")
            };
            let UnconfirmedService::EventNotification(event) = pdu.service else {
                panic!("not an event: {input:02X?}")
            };
            assert_eq!(event.action_result, Some(part));
        }
        for (part, kind, offset) in [
            (&hex!("a00380")[..], DecodeErrorKind::Truncated, 22),
            (&hex!("a0038001"), DecodeErrorKind::Truncated, 22),
            (&hex!("a0028005"), DecodeErrorKind::Truncated, 24),
            (
                &hex!("a003800141a104a1028005"),
                DecodeErrorKind::Truncated,
                31,
            ),
            (&hex!("a0020000"), DecodeErrorKind::InvalidTag, 24),
        ] {
            let expected = Err(ber_error(kind, offset));
            assert_eq!(strict(&input(part)), expected, "{part:02X?}");
        }
    }

    #[test]
    fn skips_the_later_fields_of_the_attribute_responses() {
        let attributes = AttributesResponse::new(false, TypeSpecification::Boolean);
        let list = ListAttributesResponse::new(false, variables(&[]));
        let attributes = Response::GetVariableAccessAttributes(attributes);
        let list = Response::GetNamedVariableListAttributes(list);
        let (of_variable, of_list) = (hex!("800100a2028300"), hex!("800100a100"));
        // The decoder does not examine the form or the content of these fields.
        for (tag, fields, later, expected) in [
            (0xA6, &of_variable[..], &hex!("830141")[..], attributes),
            (0xA6, &of_variable, &hex!("840141"), attributes),
            (0xA6, &of_variable, &hex!("83008400"), attributes),
            (0xA6, &of_variable, &hex!("a3028005a400"), attributes),
            (0xAC, &of_list, &hex!("820141"), list),
            (0xAC, &of_list, &hex!("a2028005"), list),
        ] {
            let service = element(tag, &[fields, later].concat());
            assert_eq!(response(&service), expected, "{service:02X?}");
        }
        // The definition has them after the other fields.
        let order = Deviation::FieldOrder { layer: Layer::Mms };
        for (service, offset, expected) in [
            (&hex!("a6098001008300a2028300")[..], 12, attributes),
            (&hex!("ac078001008200a100"), 12, list),
        ] {
            let input = confirmed(0xA1, service);
            let expected = Ok(response_pdu(expected));
            assert_deviations(decode, &input, &[(order, offset)], &expected);
        }
    }

    #[test]
    fn accepts_the_encodings_of_real_peers() {
        // Indefinite lengths, integers that are not in their shortest form, a long length, and
        // booleans that are not `FF`.
        let of_domain = GetNameListRequest {
            continue_after: Some(id(b"B")),
            ..GetNameListRequest::new(ObjectClass::Basic(2), Scope::Domain(id(b"A")))
        };
        let by_address = AttributesRequest::Address(Address::Numeric(5));
        let delete = DeleteListRequest::new(object_names(&[A]));
        for (service, expected) in [
            (
                &hex!("a180a080800200020000a18081014100008201420000")[..],
                Request::GetNameList(of_domain),
            ),
            (
                &hex!("a680a1808002000500000000"),
                Request::GetVariableAccessAttributes(by_address),
            ),
            (
                &hex!("ac808001410000"),
                Request::GetNamedVariableListAttributes(A),
            ),
            (
                &hex!("ad8080020000a18080014100000000"),
                Request::DeleteNamedVariableList(delete),
            ),
        ] {
            assert_eq!(request(service), expected);
        }
        let with_syntax = IdentifyResponse {
            abstract_syntaxes: Some(Oids {
                content: &hex!("06025101"),
                len: 1,
            }),
            ..IdentifyResponse::new(b"A", b"B", b"C")
        };
        let with_address = AttributesResponse {
            address: Some(Address::Numeric(5)),
            ..AttributesResponse::new(true, TypeSpecification::Integer(16))
        };
        for (service, expected) in [
            (
                &hex!("a280800141810142820143a3800602510100000000")[..],
                Response::Identify(with_syntax),
            ),
            (
                &hex!("a680800101a180800200050000a2808502001000000000"),
                Response::GetVariableAccessAttributes(with_address),
            ),
            (
                &hex!("ad8080020002810200010000"),
                Response::DeleteNamedVariableList(DeleteListResponse::new(2, 1)),
            ),
        ] {
            assert_eq!(response(service), expected);
        }
        let expected = EventNotification {
            current_state: Some(2),
            notification_lost: true,
            alarm_acknowledgment_rule: Some(1),
            action_result: Some(&hex!("a0808001410000")),
            ..EventNotification::new(
                A,
                EventCondition::WrappedName(B),
                64,
                EventTime::SequenceNumber(5),
            )
        };
        let service = hex!(
            "a280a0808001410000a180a080800142000000008202004083020002a4808102000500008601\
             0187020001a880a080800141000000000000"
        );
        assert_eq!(event(&service), expected);

        // A list keeps the octets of its items, so only the items are equal.
        let service = hex!("a180a0801a01411a81014200008101800000");
        let Response::GetNameList(list) = response(&service) else {
            panic!("not a name list")
        };
        assert!(list.identifiers.iter().eq([id(b"A"), id(b"B")]));
        assert!(list.more_follows);
        let service = hex!("ab80800141a0803080a0808001420000000000000000");
        let Request::DefineNamedVariableList(define) = request(&service) else {
            panic!("not a define request")
        };
        assert_eq!(define.name, A);
        assert!(define.variables.iter().eq(variables(&[B]).iter()));
        let service = hex!("ac80800101a1803080a0808001420000000000000000");
        let Response::GetNamedVariableListAttributes(list) = response(&service) else {
            panic!("not the attributes of a list")
        };
        assert!(list.mms_deletable);
        assert!(list.variables.iter().eq(variables(&[B]).iter()));
    }

    /// Returns the octets of a PDU with one service. The service starts at the offset 5, or at the
    /// offset 2 in an unconfirmed PDU (`A3`).
    fn pdu(tag: u8, service: &[u8]) -> Vec<u8> {
        if tag == 0xA3 {
            element(tag, service)
        } else {
            confirmed(tag, service)
        }
    }

    #[test]
    fn a_tag_that_is_not_permitted_is_an_error() {
        type Service = fn(&[u8]) -> Vec<u8>;
        let tag_error = |offset| wrong(DecodeErrorKind::InvalidTag, offset);
        // Each row has a function that puts an item in a service, the permitted tags of the item,
        // and its offset.
        let rows: [(u8, Service, &[u8], usize); 13] = [
            // The class and the scope of a name list, and a name.
            (
                0xA0,
                |item| {
                    element(
                        0xA1,
                        &[&element(0xA0, item)[..], &hex!("a1028000")].concat(),
                    )
                },
                &[0x80, 0x81],
                9,
            ),
            (
                0xA0,
                |item| {
                    element(
                        0xA1,
                        &[&hex!("a003800100"), &element(0xA1, item)[..]].concat(),
                    )
                },
                &[0x80, 0x81, 0x82],
                14,
            ),
            (0xA1, |item| element(0xA1, &element(0xA0, item)), &[0x1A], 9),
            // An abstract syntax.
            (
                0xA1,
                |item| {
                    let strings = hex!("800141810142820143");
                    element(0xA2, &[&strings[..], &element(0xA3, item)].concat())
                },
                &[0x06],
                18,
            ),
            // A variable, an address, and a type.
            (0xA0, |item| element(0xA6, item), &[0xA0, 0xA1], 7),
            (
                0xA0,
                |item| element(0xA6, &element(0xA1, item)),
                &[0x80, 0x81, 0x82],
                9,
            ),
            (
                0xA1,
                |item| element(0xA6, &[&hex!("800100"), &element(0xA2, item)[..]].concat()),
                &[
                    0x83, 0x84, 0x85, 0x86, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8F, 0x90, 0x91, 0xA0,
                    0xA1, 0xA2, 0xA7,
                ],
                12,
            ),
            // The name and the variables of a list, and the name in the other two requests.
            (0xA0, |item| element(0xAB, item), &[0x80, 0xA1, 0x82], 7),
            (
                0xA0,
                |item| element(0xAB, &[&hex!("800141"), item].concat()),
                &[0xA0],
                10,
            ),
            (0xA0, |item| element(0xAC, item), &[0x80, 0xA1, 0x82], 7),
            (
                0xA0,
                |item| element(0xAD, &element(0xA1, item)),
                &[0x80, 0xA1, 0x82],
                9,
            ),
            // The condition and the time of an event.
            (
                0xA3,
                |item| {
                    let condition = element(0xA1, item);
                    let severity_and_time = hex!("820140a4028200");
                    let enrollment = hex!("a003800141");
                    element(
                        0xA2,
                        &[&enrollment[..], &condition, &severity_and_time].concat(),
                    )
                },
                &[0x80, 0x81, 0x82, 0xA0, 0xA1],
                11,
            ),
            (
                0xA3,
                |item| element(0xA2, &[&EVENT_START[..12], &element(0xA4, item)].concat()),
                &[0x80, 0x81, 0x82],
                18,
            ),
        ];
        for (tag, service, permitted, offset) in rows {
            for item in tags_except(permitted) {
                let input = pdu(tag, &service(&[item, 0x00]));
                assert_eq!(strict(&input), tag_error(offset), "{input:02X?}");
            }
        }
    }

    #[test]
    fn a_service_or_a_field_in_the_other_form_is_an_error() {
        let tag_error = |offset| wrong(DecodeErrorKind::InvalidTag, offset);
        for (tag, services) in [
            (0xA0, &[0x81, 0xA2, 0x86, 0x8B, 0x8C, 0x8D][..]),
            (0xA1, &[0x81, 0x82, 0x86, 0xAB, 0x8C, 0x8D]),
        ] {
            for service in services {
                let input = confirmed(tag, &[*service, 0x00]);
                assert_eq!(strict(&input), tag_error(5), "{input:02X?}");
            }
        }
        assert_eq!(strict(&hex!("a3028200")), tag_error(2));

        for (tag, service, fields) in [
            (0xA0, 0xA1, &[0x80, 0x81, 0xA2][..]),
            (0xA1, 0xA1, &[0x80, 0xA1]),
            (0xA1, 0xA2, &[0xA0, 0xA1, 0xA2, 0x83]),
            (0xA1, 0xA6, &[0xA0, 0x81, 0x82]),
            (0xA1, 0xAC, &[0xA0, 0x81]),
            // Two sources wrap the name of the domain, with the tag `A2`.
            (0xA0, 0xAD, &[0xA0, 0x81, 0xA2]),
            (0xA1, 0xAD, &[0xA0, 0xA1]),
            (
                0xA3,
                0xA2,
                &[0x80, 0x81, 0xA2, 0xA3, 0x84, 0xA6, 0xA7, 0x88],
            ),
        ] {
            for field in fields {
                let input = pdu(tag, &element(service, &[*field, 0x00]));
                let offset = if tag == 0xA3 { 4 } else { 7 };
                assert_eq!(strict(&input), tag_error(offset), "{input:02X?}");
            }
        }
    }

    #[test]
    fn rejects_wrong_lengths_and_values() {
        let length = DecodeErrorKind::InvalidLength;
        let value = DecodeErrorKind::InvalidValue;
        for (tag, service, kind, offset) in [
            // The class of a name list: no code, no element, and two elements.
            (0xA0, &hex!("a108a0028000a1028000")[..], value, 9),
            (0xA0, &hex!("a106a000a1028000"), value, 7),
            (0xA0, &hex!("a10ca006800100800100a1028000"), value, 7),
            // The scope: content, no name, no element, and two elements.
            (0xA0, &hex!("a10aa003800100a103800100"), length, 14),
            (0xA0, &hex!("a10aa003800100a103820100"), length, 14),
            (0xA0, &hex!("a109a003800100a1028100"), value, 14),
            (0xA0, &hex!("a107a003800100a100"), value, 12),
            (0xA0, &hex!("a10ba003800100a10480008200"), value, 12),
            // A name with no octet.
            (0xA0, &hex!("a10ba003800100a10280008200"), value, 16),
            (0xA1, &hex!("a104a0021a00"), value, 9),
            (0xA0, &hex!("ac028000"), value, 7),
            (0xA0, &hex!("ad04a1028000"), value, 9),
            (0xA0, &hex!("ad028200"), value, 7),
            // A boolean with no octet, and with two octets.
            (0xA1, &hex!("a104a0008100"), value, 9),
            (0xA1, &hex!("a106a0008102ffff"), value, 9),
            (0xA1, &hex!("a6068000a2028300"), value, 7),
            (0xA1, &hex!("ac068002ffffa100"), value, 7),
            // An object identifier with no octet, and one that ends inside an arc.
            (0xA1, &hex!("a20d800141810142820143a3020600"), value, 18),
            (0xA1, &hex!("a20f800141810142820143a304060228ca"), value, 18),
            // A variable: two elements, no name, no address, and a negative address.
            (0xA0, &hex!("a60aa003800141a003800141"), value, 5),
            (0xA0, &hex!("a602a000"), value, 7),
            (0xA0, &hex!("a602a100"), value, 7),
            (0xA0, &hex!("a605a1038001ff"), value, 9),
            (0xA1, &hex!("a609800100a100a2028300"), value, 10),
            // A type: no element, two elements, and a boolean with content.
            (0xA1, &hex!("a605800100a200"), value, 10),
            (0xA1, &hex!("a609800100a20483008300"), value, 10),
            (0xA1, &hex!("a608800100a203830100"), length, 12),
            // The name of one list only.
            (0xA0, &hex!("ac06800141800142"), value, 5),
            // A scope with no octet, and a negative count.
            (0xA0, &hex!("ad028000"), value, 7),
            (0xA1, &hex!("ad068001ff810100"), value, 7),
            (0xA1, &hex!("ad068001008101ff"), value, 10),
        ] {
            let input = confirmed(tag, service);
            assert_eq!(strict(&input), wrong(kind, offset), "{input:02X?}");
        }
    }

    #[test]
    fn rejects_wrong_lengths_and_values_in_an_event() {
        let length = DecodeErrorKind::InvalidLength;
        let value = DecodeErrorKind::InvalidValue;
        let correct: [&[u8]; 5] = [
            &hex!("a003800141"),
            &hex!("a1028100"),
            &hex!("820140"),
            &hex!("a4028200"),
            &[],
        ];
        // Each row replaces one field. The four required fields start at the offsets 4, 9, 13, and
        // 16.
        for (index, field, kind, offset) in [
            (0, &hex!("a000")[..], value, 4),
            (0, &hex!("a006800141800141"), value, 4),
            (1, &hex!("a100"), value, 9),
            (1, &hex!("a10481008100"), value, 9),
            (1, &hex!("a103810100"), length, 11),
            (1, &hex!("a102a000"), value, 11),
            (1, &hex!("a1028000"), value, 11),
            (2, &hex!("8201ff"), value, 13),
            (2, &hex!("8200"), value, 13),
            (3, &hex!("8300a4028200"), value, 16),
            (3, &hex!("a400"), value, 16),
            (3, &hex!("a40482008200"), value, 16),
            (3, &hex!("a4058003000000"), length, 18),
            (3, &hex!("a40780050000000000"), length, 18),
            (3, &hex!("a4038101ff"), value, 18),
            (3, &hex!("a403820100"), length, 18),
            (4, &hex!("8602ffff"), value, 20),
            (4, &hex!("8700"), value, 20),
        ] {
            let mut fields = correct;
            fields[index] = field;
            let input = element(0xA3, &event_octets(fields));
            assert_eq!(strict(&input), wrong(kind, offset), "{input:02X?}");
        }
    }

    #[test]
    fn a_missing_field_is_an_error() {
        for (tag, service, fields) in [
            // A name list request with no field, with no scope, and with no class.
            (0xA0, 0xA1, &[][..]),
            (0xA0, 0xA1, &hex!("a003800100")),
            (0xA0, 0xA1, &hex!("a1028000")),
            // A name list response with no list.
            (0xA1, 0xA1, &[]),
            (0xA1, 0xA1, &hex!("810100")),
            // An Identify response with no field, and without each of the three strings.
            (0xA1, 0xA2, &[]),
            (0xA1, 0xA2, &hex!("810142820143")),
            (0xA1, 0xA2, &hex!("800141820143")),
            (0xA1, 0xA2, &hex!("800141810142a300")),
            // The attributes of a variable: the request, and the response without each field.
            (0xA0, 0xA6, &[]),
            (0xA1, 0xA6, &[]),
            (0xA1, 0xA6, &hex!("a2028300")),
            (0xA1, 0xA6, &hex!("800100a103800105")),
            // A define request with no field, and with no variables.
            (0xA0, 0xAB, &[]),
            (0xA0, 0xAB, &hex!("800141")),
            // The attributes of a list: the request, and the response without each field.
            (0xA0, 0xAC, &[]),
            (0xA1, 0xAC, &[]),
            (0xA1, 0xAC, &hex!("800100")),
            (0xA1, 0xAC, &hex!("a100")),
            // A delete response without each field.
            (0xA1, 0xAD, &[]),
            (0xA1, 0xAD, &hex!("800101")),
            (0xA1, 0xAD, &hex!("810101")),
            // An event without each required field.
            (0xA3, 0xA2, &[]),
            (0xA3, 0xA2, &EVENT_START[5..]),
            (0xA3, 0xA2, &hex!("a003800141820140a4028200")),
            (0xA3, 0xA2, &hex!("a003800141a1028100a4028200")),
            (0xA3, 0xA2, &EVENT_START[..12]),
        ] {
            let offset = if tag == 0xA3 { 2 } else { 5 };
            let missing = wrong(DecodeErrorKind::InvalidValue, offset);
            let input = pdu(tag, &element(service, fields));
            assert_eq!(strict(&input), missing, "{input:02X?}");
            let indefinite = [&[service, 0x80], fields, &[0x00, 0x00]].concat();
            let input = pdu(tag, &indefinite);
            assert_eq!(strict(&input), missing, "{input:02X?}");
        }
    }

    #[test]
    fn an_unknown_field_follows_the_two_modes() {
        let names = GetNameListRequest::new(ObjectClass::Basic(0), Scope::Vmd);
        let no_names = GetNameListResponse::new(identifiers(&[]), false);
        let identify = IdentifyResponse::new(b"A", b"B", b"C");
        let attributes = AttributesResponse::new(false, TypeSpecification::Boolean);
        let define = DefineListRequest::new(A, variables(&[]));
        let list_attributes = ListAttributesResponse::new(false, variables(&[]));
        let delete = DeleteListRequest {
            scope: 0,
            names: None,
            domain: Some(id(b"A")),
        };
        let event = EventNotification::new(A, EventCondition::Undefined, 64, EventTime::Undefined);
        for (tag, service, fields, deviations, expected) in [
            (
                0xA0,
                0xA1,
                &hex!("8300a003800100a1028000")[..],
                &[(3, 7)][..],
                request_pdu(Request::GetNameList(names)),
            ),
            (
                0xA1,
                0xA1,
                &hex!("a0008101008200"),
                &[(2, 12)],
                response_pdu(Response::GetNameList(no_names)),
            ),
            (
                0xA1,
                0xA2,
                &hex!("8001418101428201438400"),
                &[(4, 16)],
                response_pdu(Response::Identify(identify)),
            ),
            (
                0xA1,
                0xA6,
                &hex!("800100a20283008500"),
                &[(5, 14)],
                response_pdu(Response::GetVariableAccessAttributes(attributes)),
            ),
            // After the last field, a second list of variables is also unknown.
            (
                0xA0,
                0xAB,
                &hex!("800141a000a0008100"),
                &[(0, 12), (1, 14)],
                request_pdu(Request::DefineNamedVariableList(define)),
            ),
            (
                0xA1,
                0xAC,
                &hex!("800100a1008300"),
                &[(3, 12)],
                response_pdu(Response::GetNamedVariableListAttributes(list_attributes)),
            ),
            (
                0xA0,
                0xAD,
                &hex!("8001008300820141"),
                &[(3, 10)],
                request_pdu(Request::DeleteNamedVariableList(delete)),
            ),
            (
                0xA1,
                0xAD,
                &hex!("8001028101018200"),
                &[(2, 13)],
                response_pdu(Response::DeleteNamedVariableList(DeleteListResponse::new(
                    2, 1,
                ))),
            ),
            (
                0xA3,
                0xA2,
                &hex!("a003800141a1028100820140a402820085008900"),
                &[(5, 20), (9, 22)],
                event_pdu(event),
            ),
        ] {
            let input = pdu(tag, &element(service, fields));
            assert_deviations(decode, &input, &unknown_fields(deviations), &Ok(expected));
        }
    }

    #[test]
    fn a_field_in_the_wrong_order_follows_the_two_modes() {
        let order = Deviation::FieldOrder { layer: Layer::Mms };
        for (tag, service, offset, in_order) in [
            (
                0xA0,
                &hex!("a109a1028000a003800100")[..],
                11,
                &hex!("a109a003800100a1028000")[..],
            ),
            (0xA1, &hex!("a105810100a000"), 10, &hex!("a105a000810100")),
            (
                0xA1,
                &hex!("a209800141820143810142"),
                13,
                &hex!("a209800141810142820143"),
            ),
            (
                0xA1,
                &hex!("a607a2028300800100"),
                11,
                &hex!("a607800100a2028300"),
            ),
            (0xA1, &hex!("ac05a100800100"), 9, &hex!("ac05800100a100")),
            (
                0xA0,
                &hex!("ad06820141800102"),
                10,
                &hex!("ad06800102820141"),
            ),
            (
                0xA1,
                &hex!("ad06810101800102"),
                10,
                &hex!("ad06800102810101"),
            ),
            (
                0xA3,
                &hex!("a210a1028100a003800141820140a4028200"),
                8,
                &hex!("a210a003800141a1028100820140a4028200"),
            ),
        ] {
            let (input, in_order) = (pdu(tag, service), pdu(tag, in_order));
            assert_deviations(decode, &input, &[(order, offset)], &strict(&in_order));
        }
        // A field that occurs two times.
        for (tag, service, offset) in [
            (0xA0, &hex!("a10aa003800100a003800100")[..], 12),
            (0xA1, &hex!("ad06800102800102"), 10),
            (0xA3, &hex!("a204a800a800"), 6),
        ] {
            let input = pdu(tag, service);
            let repeated = wrong(DecodeErrorKind::InvalidValue, offset);
            assert_deviations(decode, &input, &[(order, offset)], &repeated);
        }
    }

    #[test]
    fn a_name_that_is_not_standard_follows_the_two_modes() {
        let dot = Deviation::MmsIdentifierCharacter { octet: b'.' };
        // Each row has the offsets of its names.
        for (tag, service, offsets) in [
            (
                0xA0,
                &hex!("a10da003800100a10381012e82012e")[..],
                &[14, 17][..],
            ),
            (0xA1, &hex!("a108a0061a01411a012e"), &[12]),
            (0xA0, &hex!("a605a00380012e"), &[9]),
            (0xA1, &hex!("a60a800100a205a00380012e"), &[14]),
            (0xA0, &hex!("ab0c80012ea0073005a00380012e"), &[7, 16]),
            (0xA0, &hex!("ac0380012e"), &[7]),
            (0xA1, &hex!("ac0c800100a1073005a00380012e"), &[16]),
            (0xA0, &hex!("ad0b800100a10380012e82012e"), &[12, 15]),
            (
                0xA3,
                &hex!("a211a00380012ea10380012e820140a4028200"),
                &[6, 11],
            ),
            (
                0xA3,
                &hex!("a213a003800141a105a00380012e820140a4028200"),
                &[13],
            ),
        ] {
            let input = pdu(tag, service);
            let expected = run(decode, Mode::Tolerant, &LIMITS, &input).0;
            assert!(expected.is_ok(), "{input:02X?}");
            let deviations: Vec<_> = offsets.iter().map(|&offset| (dot, offset)).collect();
            assert_deviations(decode, &input, &deviations, &expected);
        }
    }

    #[test]
    fn a_service_has_the_limits_of_the_caller() {
        // Each row has the number of elements, the number of levels, and the offset of the last
        // element.
        for (tag, service, elements, levels, last) in [
            (0xA1, &hex!("a105a0031a0141")[..], 5, 4, 9),
            (0xA1, &hex!("a20f800141810142820143a30406025101"), 8, 4, 18),
            (0xA0, &hex!("a605a103800105"), 5, 4, 9),
            (0xA1, &hex!("a607800100a2028300"), 6, 4, 12),
            (0xA0, &hex!("ab0c800141a0073005a003800142"), 8, 6, 16),
            (0xA0, &hex!("ac03800141"), 4, 3, 7),
            (0xA1, &hex!("ac0c800100a1073005a003800142"), 8, 6, 16),
            (0xA0, &hex!("ad05a103800141"), 5, 4, 9),
            // The action result of an event.
            (
                0xA3,
                &hex!("a216a003800141a1028100820140a4028200a804a102a100"),
                12,
                5,
                24,
            ),
        ] {
            assert_ber_limits(decode, &pdu(tag, service), (elements, levels), last);
        }
    }

    #[test]
    fn a_type_in_a_pdu_has_at_most_seven_nested_structures() {
        // Each structure has one component with no name.
        let nested = |levels: u8, ty: &[u8]| {
            let tags = [0xA1, 0x30, 0xA1, 0xA2].repeat(levels.into());
            let ty = tags.iter().fold(ty.to_vec(), |ty, tag| element(*tag, &ty));
            let fields = [&hex!("800100")[..], &element(0xA2, &ty)].concat();
            confirmed(0xA1, &element(0xA6, &fields))
        };
        let too_deep = DecodeErrorKind::DepthExceeded;
        for (ty, largest) in [
            (&hex!("8300")[..], 7),
            (&hex!("850120"), 7),
            // A floating-point type, an array of booleans, and the name of a type.
            (&hex!("a706020120020108"), 6),
            (&hex!("a107810101a2028300"), 6),
            (&hex!("a003800141"), 6),
        ] {
            for mode in MODES {
                assert!(run(decode, mode, &LIMITS, &nested(largest, ty)).0.is_ok());
                let input = nested(largest.saturating_add(1), ty);
                let error = run(decode, mode, &LIMITS, &input).0.err().unwrap();
                assert_eq!((error.kind, error.layer), (too_deep, Layer::Ber));
            }
        }
    }

    #[test]
    fn a_view_from_encoded_items_examines_them() {
        let truncated = |offset| ber_error(DecodeErrorKind::Truncated, offset);
        let error = |kind, offset| mms_error(kind, offset);
        let tag = DecodeErrorKind::InvalidTag;
        let value = DecodeErrorKind::InvalidValue;

        // In each group, an item ends too early, has a wrong tag, or has a wrong content.
        let content = hex!("1a01411a024142");
        let list = Identifiers {
            content: &content,
            len: 2,
        };
        assert_both(Identifiers::from_encoded, &content, &Ok(list));
        assert!(list.iter().eq([id(b"A"), id(b"AB")]));
        assert_eq!((list.len(), list.is_empty()), (2, false));
        assert_eq!(list.as_bytes(), content);
        for (content, expected) in [
            (&hex!("1a01411a0241")[..], truncated(3)),
            (&hex!("1a0141800142"), error(tag, 3)),
            (&hex!("1a01411a00"), error(value, 3)),
        ] {
            assert_both(Identifiers::from_encoded, content, &Err(expected));
        }

        let list = oids();
        assert_both(Oids::from_encoded, list.content, &Ok(list));
        let items = [&hex!("28ca220201")[..], &hex!("5101")];
        let items = items.map(|content| Oid::from_content(content).unwrap());
        assert!(list.iter().eq(items));
        assert_eq!((list.len(), list.is_empty()), (2, false));
        assert_eq!(list.as_bytes(), hex!("060528ca22020106025101"));
        // The last content ends inside an arc.
        for (content, expected) in [
            (&hex!("06025101060251")[..], truncated(4)),
            (&hex!("060251011a025101"), error(tag, 4)),
            (&hex!("0602510106025181"), error(value, 4)),
        ] {
            assert_both(Oids::from_encoded, content, &Err(expected));
        }

        let items = [A, A_OF_TEST, ObjectName::AaSpecific(id(b"B"))];
        let content = hex!("800141a1091a04544553541a0141820142");
        let list = ObjectNames {
            content: &content,
            len: 3,
        };
        assert_both(ObjectNames::from_encoded, &content, &Ok(list));
        assert!(list.iter().eq(items));
        assert_eq!((list.len(), list.is_empty()), (3, false));
        assert_eq!(list.as_bytes(), content);
        for (content, expected) in [
            (&hex!("800141a1091a0454455354")[..], truncated(3)),
            (&hex!("8001411a0141"), error(tag, 3)),
            (&hex!("800141a1031a0141"), error(value, 3)),
        ] {
            assert_both(ObjectNames::from_encoded, content, &Err(expected));
        }

        // The views of a list with no item.
        let list = run(Identifiers::from_encoded, Mode::Strict, &LIMITS, &[]).0;
        let list = list.unwrap();
        assert_eq!((list.len(), list.is_empty()), (0, true));
        assert_eq!(list.iter().next(), None);
        let list = run(Oids::from_encoded, Mode::Strict, &LIMITS, &[]).0;
        let list = list.unwrap();
        assert_eq!((list.len(), list.is_empty()), (0, true));
        assert_eq!(list.iter().next(), None);
        let list = run(ObjectNames::from_encoded, Mode::Strict, &LIMITS, &[]).0;
        let list = list.unwrap();
        assert_eq!((list.len(), list.is_empty()), (0, true));
        assert_eq!(list.iter().next(), None);
    }

    #[test]
    fn a_view_from_encoded_items_follows_the_two_modes() {
        // The second item is the name `.`.
        let dot = Deviation::MmsIdentifierCharacter { octet: b'.' };
        let content = hex!("1a01411a012e");
        let list = Identifiers {
            content: &content,
            len: 2,
        };
        assert_deviations(Identifiers::from_encoded, &content, &[(dot, 3)], &Ok(list));
        let content = hex!("80014182012e");
        let list = ObjectNames {
            content: &content,
            len: 2,
        };
        assert_deviations(ObjectNames::from_encoded, &content, &[(dot, 3)], &Ok(list));
    }

    #[test]
    fn a_view_from_encoded_items_has_the_ber_limits_of_the_caller() {
        assert_ber_limits(Identifiers::from_encoded, &hex!("1a0141"), (1, 1), 0);
        assert_ber_limits(Oids::from_encoded, &hex!("06025101"), (1, 1), 0);
        // The two parts of a domain-specific name are at the second level.
        let limits = LIMITS.with_max_ber_elements(3).with_max_ber_depth(2);
        let name = hex!("a1061a01411a0142");
        let result = run(ObjectNames::from_encoded, Mode::Strict, &limits, &name).0;
        assert_eq!(result.map(|names| names.len()), Ok(1));
        for (limits, kind, offset) in [
            (
                limits.with_max_ber_elements(2),
                DecodeErrorKind::ElementLimit,
                5,
            ),
            (
                limits.with_max_ber_depth(1),
                DecodeErrorKind::DepthExceeded,
                2,
            ),
        ] {
            let result = run(ObjectNames::from_encoded, Mode::Strict, &limits, &name).0;
            assert_eq!(result, Err(ber_error(kind, offset)));
        }
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        for (_, pdu) in pdus() {
            assert_all_or_none(|w| pdu.encode(w));
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        let Some(pdu) = check_modes(decode, input) else {
            return;
        };
        let octets = written(|w| pdu.encode(w));
        assert_not_longer(&pdu, &octets, input);
        assert_eq!(run(decode, Mode::Tolerant, &LIMITS, &octets).0, Ok(pdu));
        // Each view gives as many items as its length says, and its items make the same list again.
        match pdu {
            Pdu::ConfirmedRequest(pdu) => {
                if let Request::DeleteNamedVariableList(delete) = pdu.service
                    && let Some(list) = delete.names
                {
                    let items: Vec<_> = list.iter().collect();
                    assert_eq!(items.len(), list.len());
                    assert!(object_names(&items).iter().eq(items));
                }
            }
            Pdu::ConfirmedResponse(pdu) => match pdu.service {
                Response::GetNameList(GetNameListResponse {
                    identifiers: list, ..
                }) => {
                    let items: Vec<_> = list.iter().map(|name| name.as_bytes()).collect();
                    assert_eq!(items.len(), list.len());
                    assert!(identifiers(&items).iter().eq(list.iter()));
                }
                Response::Identify(IdentifyResponse {
                    abstract_syntaxes: Some(list),
                    ..
                }) => {
                    let items: Vec<_> = list.iter().map(|oid| oid.as_bytes()).collect();
                    assert_eq!(items.len(), list.len());
                    let content = items.iter().map(|content| element(0x06, content));
                    let content = content.collect::<Vec<_>>().concat();
                    let again = run(Oids::from_encoded, Mode::Strict, &LIMITS, &content).0;
                    assert!(again.unwrap().iter().eq(list.iter()));
                }
                _ => {}
            },
            _ => {}
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        for (vector, _) in pdus() {
            for_each_change(&vector, check);
        }
        // Indefinite lengths, skipped fields, and unknown fields.
        for (tag, service) in [
            (
                0xA0,
                &hex!("a180a080800200020000a18081014100008201420000")[..],
            ),
            (0xA1, &hex!("a180a0801a01411a81014200008101800000")),
            (0xA0, &hex!("ad80a180800141000082014183000000")),
            (0xA1, &hex!("a60b800100a2028300830141")),
            (0xA1, &hex!("ac0a800100a100820141a300")),
            (0xA0, &hex!("ab09800141a000a0008100")),
            (
                0xA3,
                &hex!("a280a0808001410000a18081000000820140a480820000000000"),
            ),
        ] {
            for_each_change(&pdu(tag, service), check);
        }
    }

    /// Octets that look like a PDU with one of the services.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let known = vec![
            &hex!("800141")[..],
            &hex!("800100"),
            &hex!("810142"),
            &hex!("810100"),
            &hex!("820143"),
            &hex!("820140"),
            &hex!("830102"),
            &hex!("8601ff"),
            &hex!("870101"),
            &hex!("a003800141"),
            &hex!("a003800100"),
            &hex!("a0031a0141"),
            &hex!("a0073005a003800142"),
            &hex!("a1028000"),
            &hex!("a1028100"),
            &hex!("a103800142"),
            &hex!("a105a003800142"),
            &hex!("a1073005a003800142"),
            &hex!("a2028300"),
            &hex!("a30406025101"),
            &hex!("a403810105"),
            &hex!("a4028200"),
            &hex!("a802a100"),
        ];
        let field = prop_oneof![
            9 => select(known).prop_map(<[u8]>::to_vec),
            1 => (any::<u8>(), vec(any::<u8>(), 0..3))
                .prop_map(|(tag, octets)| element(tag, &octets)),
        ];
        let service = select(vec![
            (0xA0, 0xA1),
            (0xA0, 0x82),
            (0xA0, 0xA6),
            (0xA0, 0xAB),
            (0xA0, 0xAC),
            (0xA0, 0xAD),
            (0xA1, 0xA1),
            (0xA1, 0xA2),
            (0xA1, 0xA6),
            (0xA1, 0x8B),
            (0xA1, 0xAC),
            (0xA1, 0xAD),
            (0xA3, 0xA2),
        ]);
        (service, vec(field, 0..8), any::<bool>()).prop_map(|((tag, service), fields, sort)| {
            let mut fields = fields;
            // Most services need different fields in the order of their numbers.
            if sort {
                fields.sort_by_key(|field| field[0] & 0x1F);
                fields.dedup_by_key(|field| field[0] & 0x1F);
            }
            pdu(tag, &element(service, &fields.concat()))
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
            request in arb_object_request(),
            response in arb_object_response(),
            event in arb_event(),
        ) {
            let event = Pdu::Unconfirmed(Unconfirmed::new(event));
            for pdu in [request_pdu(request), response_pdu(response), event] {
                assert_decodes_again(&pdu);
            }
        }
    }
}
