// SPDX-License-Identifier: GPL-3.0-or-later

//! The access to variables: the variables that a service is about, and the result for each one.
//!
//! A client names each variable, or it names a list of variables that the server knows. To build a
//! list of variables, write its entries in reverse order:
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::mms::name::{Identifier, ObjectName};
//! use tase2::mms::variable::{VariableEntry, VariableList, VariableSpecification};
//!
//! let entries = [&b"A1"[..], b"A2"].map(|name| {
//!     let name = ObjectName::VmdSpecific(Identifier::from_bytes(name));
//!     VariableEntry::new(VariableSpecification::Name(name))
//! });
//! let mut buf = [0; 32];
//! let mut writer = Writer::new(&mut buf);
//! for entry in entries.iter().rev() {
//!     entry.encode(&mut writer)?;
//! }
//!
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! let list = VariableList::from_encoded(writer.as_bytes(), &mut ctx)?;
//! assert_eq!(list.len(), 2);
//! assert!(list.iter().eq(entries));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! The [module documentation of `mms`](super) has the rules of the decoder and the evidence.

use super::data::{Data, decode_data};
use super::name::{ObjectName, decode_explicit_name};
use super::{
    SEQUENCE, count_items, decode_null, decoded_items, error, only_element, read_next,
    skip_unknown_fields, undecoded,
};
use crate::ber::{Budget, Reader, Tag, Tlv, Writer, decode_integer, decode_unsigned};
use crate::dialect::DecodeCtx;
use crate::error::{DecodeError, DecodeErrorKind, EncodeError};

// The two forms of a variable access.
const VARIABLES: Tag = Tag::context(0).constructed();
const LIST_NAME: Tag = Tag::context(1).constructed();

// The five kinds of a variable.
const NAME: Tag = Tag::context(0).constructed();
const ADDRESS: Tag = Tag::context(1).constructed();
const DESCRIPTION: Tag = Tag::context(2).constructed();
const SCATTERED_ACCESS: Tag = Tag::context(3).constructed();
const INVALIDATED: Tag = Tag::context(4);

/// The second field of an entry of a list of variables.
const ALTERNATE_ACCESS: Tag = Tag::context(5).constructed();

// The three forms of an address.
const NUMERIC: Tag = Tag::context(0);
const SYMBOLIC: Tag = Tag::context(1);
const UNCONSTRAINED: Tag = Tag::context(2);

/// The tag of an access result with an error. Each other result is a data value.
const FAILURE: Tag = Tag::context(0);

/// The code of the error that a server gives for a variable.
///
/// Each code decodes, so a peer can send one that has no constant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataAccessError(pub i64);

impl DataAccessError {
    /// The code 0, `object-invalidated`.
    pub const OBJECT_INVALIDATED: Self = Self(0);
    /// The code 1, `hardware-fault`.
    pub const HARDWARE_FAULT: Self = Self(1);
    /// The code 2, `temporarily-unavailable`.
    pub const TEMPORARILY_UNAVAILABLE: Self = Self(2);
    /// The code 3, `object-access-denied`.
    pub const OBJECT_ACCESS_DENIED: Self = Self(3);
    /// The code 4, `object-undefined`.
    pub const OBJECT_UNDEFINED: Self = Self(4);
    /// The code 5, `invalid-address`.
    pub const INVALID_ADDRESS: Self = Self(5);
    /// The code 6, `type-unsupported`.
    pub const TYPE_UNSUPPORTED: Self = Self(6);
    /// The code 7, `type-inconsistent`.
    pub const TYPE_INCONSISTENT: Self = Self(7);
    /// The code 8, `object-attribute-inconsistent`.
    pub const OBJECT_ATTRIBUTE_INCONSISTENT: Self = Self(8);
    /// The code 9, `object-access-unsupported`.
    pub const OBJECT_ACCESS_UNSUPPORTED: Self = Self(9);
    /// The code 10, `object-non-existent`.
    pub const OBJECT_NON_EXISTENT: Self = Self(10);
    /// The code 11, `object-value-invalid`.
    pub const OBJECT_VALUE_INVALID: Self = Self(11);

    /// Returns the name of the code in MMS, or `None` if the code has no constant here.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::OBJECT_INVALIDATED => "object-invalidated",
            Self::HARDWARE_FAULT => "hardware-fault",
            Self::TEMPORARILY_UNAVAILABLE => "temporarily-unavailable",
            Self::OBJECT_ACCESS_DENIED => "object-access-denied",
            Self::OBJECT_UNDEFINED => "object-undefined",
            Self::INVALID_ADDRESS => "invalid-address",
            Self::TYPE_UNSUPPORTED => "type-unsupported",
            Self::TYPE_INCONSISTENT => "type-inconsistent",
            Self::OBJECT_ATTRIBUTE_INCONSISTENT => "object-attribute-inconsistent",
            Self::OBJECT_ACCESS_UNSUPPORTED => "object-access-unsupported",
            Self::OBJECT_NON_EXISTENT => "object-non-existent",
            Self::OBJECT_VALUE_INVALID => "object-value-invalid",
            _ => return None,
        })
    }
}

/// The address of a variable that has no name.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "MMS has exactly three forms of an address"
)]
pub enum Address<'a> {
    /// A number (`80`).
    Numeric(u64),
    /// A string of characters (`81`). The sources disagree on its form, and the decoder accepts the
    /// primitive form only.
    Symbolic(&'a [u8]),
    /// A series of octets (`82`).
    Unconstrained(&'a [u8]),
}

impl Address<'_> {
    /// Writes the address in front of the octets that the writer holds.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if the address has more than `u32::MAX` octets.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Numeric(number) => w.unsigned(NUMERIC, *number),
            Self::Symbolic(text) => w.octets(SYMBOLIC, text),
            Self::Unconstrained(octets) => w.octets(UNCONSTRAINED, octets),
        }
    }
}

/// A variable, by its name or in a different way.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "MMS has exactly five ways to specify a variable"
)]
pub enum VariableSpecification<'a> {
    /// The name of the variable (`A0`).
    Name(ObjectName<'a>),
    /// The address of the variable (`A1`).
    Address(Address<'a>),
    /// The address and the type of the variable (`A2`). The decoder does not decode this content.
    Description(&'a [u8]),
    /// The variables that together are one variable (`A3`). The decoder does not decode this
    /// content.
    ScatteredAccess(&'a [u8]),
    /// A variable that the sender marks as not valid (`84`).
    Invalidated,
}

impl VariableSpecification<'_> {
    /// Writes the variable. After an error, a part of it can remain.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Name(name) => name.encode_explicit(NAME, w),
            Self::Address(address) => {
                let start = w.mark();
                address.encode(w)?;
                w.wrap(ADDRESS, start)
            }
            Self::Description(content) => w.octets(DESCRIPTION, content),
            Self::ScatteredAccess(content) => w.octets(SCATTERED_ACCESS, content),
            Self::Invalidated => w.null(INVALIDATED),
        }
    }
}

/// An entry of a list of variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct VariableEntry<'a> {
    /// The variable.
    pub variable: VariableSpecification<'a>,
    /// The parts of the variable that the access is about, for example one element of an array. The
    /// decoder does not decode this content.
    ///
    /// In the tolerant mode, `None` can also mean that the decoder skipped an alternate access, for
    /// example because an unknown element comes before it. The decoder then reports
    /// [`Deviation::UnknownField`] with the tag number 5.
    ///
    /// [`Deviation::UnknownField`]: crate::dialect::Deviation::UnknownField
    pub alternate_access: Option<&'a [u8]>,
}

impl<'a> VariableEntry<'a> {
    /// Makes an entry for the whole variable, with no alternate access.
    #[must_use]
    pub const fn new(variable: VariableSpecification<'a>) -> Self {
        Self {
            variable,
            alternate_access: None,
        }
    }

    /// Writes the entry in front of the octets that the writer holds.
    ///
    /// The function does not examine the entry. A decoder can reject the result, for example if an
    /// alternate access is not a series of complete BER elements.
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
            if let Some(content) = self.alternate_access {
                w.octets(ALTERNATE_ACCESS, content)?;
            }
            self.variable.encode(w)?;
            w.wrap(SEQUENCE, start)
        })
    }
}

/// A list of variables.
///
/// The list borrows the encoded entries, and a decoder examined each one. Two lists are equal only
/// if they have the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VariableList<'a> {
    content: &'a [u8],
    len: usize,
}

impl<'a> VariableList<'a> {
    /// Makes a list from encoded entries, one after the other, and examines each one.
    ///
    /// [`VariableEntry::encode`] writes an entry.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `content`.
    pub fn from_encoded(content: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        let budget = Budget::new(ctx.limits);
        Self::examine(content, Reader::new(content, &budget), ctx)
    }

    /// Examines and counts the entries that `items` gives. `content` holds the same entries.
    fn examine(
        content: &'a [u8],
        items: Reader<'a, '_>,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<Self, DecodeError> {
        let len = count_items(items, ctx, decode_entry)?;
        Ok(Self { content, len })
    }

    /// Returns the entries, in the order of the PDU.
    pub fn iter(&self) -> impl Iterator<Item = VariableEntry<'a>> + use<'a> {
        decoded_items(self.content, decode_entry)
    }

    /// Returns the count of entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the list has no entry.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the encoded entries.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.content
    }
}

/// The variables that a service is about.
///
/// The number in each description is the octet of the tag, in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "MMS has exactly two forms of a variable access"
)]
pub enum VariableAccess<'a> {
    /// Each variable (`A0`).
    Variables(VariableList<'a>),
    /// The name of a list of variables that the server knows (`A1`). In TASE.2, a data set is such
    /// a list.
    ListName(ObjectName<'a>),
}

impl VariableAccess<'_> {
    /// Writes the variable access in front of the octets that the writer holds.
    ///
    /// The function does not change the octets of the entries of a list. It applies no rule to a
    /// name, and a decoder can reject the result.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    /// - [`EncodeError::ValueTooLarge`] if an element has more than `u32::MAX` octets.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Variables(list) => w.octets(VARIABLES, list.content),
            Self::ListName(name) => name.encode_explicit(LIST_NAME, w),
        }
    }
}

/// The result of the access to one variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "an access gives an error or a value, and there is no third result"
)]
pub enum AccessResult<'a> {
    /// The code of the error (`80`).
    Failure(DataAccessError),
    /// The value of the variable. It has one of the tags of [`Data`].
    Success(Data<'a>),
}

impl AccessResult<'_> {
    /// Writes the result in front of the octets that the writer holds.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets. The errors are those of [`Data::encode`].
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Failure(error) => w.integer(FAILURE, error.0),
            Self::Success(value) => value.encode(w),
        }
    }
}

/// The results of the access to a list of variables.
///
/// The list borrows the encoded results, and a decoder examined each one. Two lists are equal only
/// if they have the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccessResults<'a> {
    content: &'a [u8],
    len: usize,
}

impl<'a> AccessResults<'a> {
    /// Makes a list from encoded results, one after the other, and examines each one.
    ///
    /// [`AccessResult::encode`] writes a result. For [`Limits::max_mms_data_depth`], each value of
    /// the list has the depth 1.
    ///
    /// # Errors
    ///
    /// See the [module documentation of `mms`](super#errors-of-the-decoders). The offset is the
    /// position from the start of `content`.
    ///
    /// [`Limits::max_mms_data_depth`]: crate::limits::Limits::max_mms_data_depth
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
        let len = count_items(items, ctx, decode_access_result)?;
        Ok(Self { content, len })
    }

    /// Returns the results, in the order of the PDU.
    pub fn iter(&self) -> impl Iterator<Item = AccessResult<'a>> + use<'a> {
        decoded_items(self.content, decode_access_result)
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

/// Decodes a variable access. `parent` is the reader that returned `tlv`.
#[cfg_attr(not(test), expect(dead_code, reason = "Task 6 uses it"))]
pub(crate) fn decode_variable_access<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<VariableAccess<'a>, DecodeError> {
    match tlv.tag {
        VARIABLES => decode_variable_list(tlv, parent, ctx).map(VariableAccess::Variables),
        LIST_NAME => decode_explicit_name(tlv, parent, ctx).map(VariableAccess::ListName),
        _ => Err(error(DecodeErrorKind::InvalidTag, tlv.offset)),
    }
}

/// Decodes the content of a list of variables. The caller examines the tag, which depends on the
/// service. `parent` is the reader that returned `tlv`.
pub(crate) fn decode_variable_list<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<VariableList<'a>, DecodeError> {
    VariableList::examine(tlv.content, parent.enter(tlv)?, ctx)
}

/// Decodes the content of a list of results. The caller examines the tag, which depends on the
/// service. `parent` is the reader that returned `tlv`.
#[cfg_attr(not(test), expect(dead_code, reason = "Task 6 uses it"))]
pub(crate) fn decode_access_results<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<AccessResults<'a>, DecodeError> {
    AccessResults::examine(tlv.content, parent.enter(tlv)?, ctx)
}

fn decode_entry<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<VariableEntry<'a>, DecodeError> {
    if tlv.tag != SEQUENCE {
        return Err(error(DecodeErrorKind::InvalidTag, tlv.offset));
    }
    let mut fields = parent.enter(tlv)?;
    let variable = read_next(&mut fields, tlv)?;
    let variable = decode_variable(&variable, &fields, ctx)?;
    let alternate_access = if fields.peek_tag()? == Some(ALTERNATE_ACCESS) {
        let access = fields.read()?;
        Some(undecoded(&access, &fields)?)
    } else {
        None
    };
    skip_unknown_fields(&mut fields, ctx)?;
    Ok(VariableEntry {
        variable,
        alternate_access,
    })
}

fn decode_variable<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<VariableSpecification<'a>, DecodeError> {
    match tlv.tag {
        NAME => decode_explicit_name(tlv, parent, ctx).map(VariableSpecification::Name),
        ADDRESS => {
            let (address, _) = only_element(tlv, parent)?;
            decode_address(&address).map(VariableSpecification::Address)
        }
        DESCRIPTION => undecoded(tlv, parent).map(VariableSpecification::Description),
        SCATTERED_ACCESS => undecoded(tlv, parent).map(VariableSpecification::ScatteredAccess),
        INVALIDATED => decode_null(tlv.content)
            .map(|()| VariableSpecification::Invalidated)
            .map_err(|kind| error(kind, tlv.offset)),
        _ => Err(error(DecodeErrorKind::InvalidTag, tlv.offset)),
    }
}

fn decode_address<'a>(tlv: &Tlv<'a>) -> Result<Address<'a>, DecodeError> {
    match tlv.tag {
        NUMERIC => decode_unsigned(tlv.content)
            .map(Address::Numeric)
            .map_err(|kind| error(kind, tlv.offset)),
        SYMBOLIC => Ok(Address::Symbolic(tlv.content)),
        UNCONSTRAINED => Ok(Address::Unconstrained(tlv.content)),
        _ => Err(error(DecodeErrorKind::InvalidTag, tlv.offset)),
    }
}

fn decode_access_result<'a>(
    tlv: &Tlv<'a>,
    parent: &Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<AccessResult<'a>, DecodeError> {
    if tlv.tag == FAILURE {
        return decode_integer(tlv.content)
            .map(|code| AccessResult::Failure(DataAccessError(code)))
            .map_err(|kind| error(kind, tlv.offset));
    }
    decode_data(tlv, parent, ctx).map(AccessResult::Success)
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::dialect::{Deviation, Mode};
    use crate::mms::testutil::{
        LIMITS, MODES, arb_name, arb_static, assert_all_or_none, assert_ber_limits, assert_both,
        assert_deviations, ber_error, check_modes, decode_first, domain_specific, element,
        for_each_change, id, run, tags_except, unknown_field, written,
    };
    use crate::testdata::hex;

    type Outcome<T> = Result<T, DecodeError>;

    fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<VariableAccess<'a>> {
        decode_first(decode_variable_access, input, ctx)
    }

    fn decode_list<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<VariableList<'a>> {
        decode_first(decode_variable_list, input, ctx)
    }

    fn decode_results<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<AccessResults<'a>> {
        decode_first(decode_access_results, input, ctx)
    }

    fn decode_one<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Outcome<AccessResult<'a>> {
        decode_first(decode_access_result, input, ctx)
    }

    fn access(input: &[u8]) -> Outcome<VariableAccess<'_>> {
        let result = run(decode, Mode::Strict, &LIMITS, input).0;
        assert_both(decode, input, &result);
        result
    }

    fn result(input: &[u8]) -> Outcome<AccessResult<'_>> {
        let result = run(decode_one, Mode::Strict, &LIMITS, input).0;
        assert_both(decode_one, input, &result);
        result
    }

    /// Returns a list of variables from its entries.
    fn list_of(entries: &[u8]) -> Vec<u8> {
        element(0xA0, entries)
    }

    /// Returns one or more entries for each kind of variable, with the octets.
    fn entries() -> [(&'static [u8], VariableEntry<'static>); 9] {
        let plain = |variable| VariableEntry {
            variable,
            alternate_access: None,
        };
        let vmd_specific = VariableSpecification::Name(ObjectName::VmdSpecific(id(b"A")));
        [
            (&hex!("3005a003800141"), plain(vmd_specific)),
            (
                &hex!("300aa008a1061a01411a0142"),
                plain(VariableSpecification::Name(domain_specific(b"A", b"B"))),
            ),
            (
                &hex!("3006a10480020100"),
                plain(VariableSpecification::Address(Address::Numeric(256))),
            ),
            (
                &hex!("3006a10481024142"),
                plain(VariableSpecification::Address(Address::Symbolic(b"AB"))),
            ),
            (
                &hex!("3006a104820200ff"),
                plain(VariableSpecification::Address(Address::Unconstrained(&[
                    0x00, 0xFF,
                ]))),
            ),
            // An address, and then a type.
            (
                &hex!("3008a206800105850110"),
                plain(VariableSpecification::Description(&hex!("800105850110"))),
            ),
            // One entry, with a name for the component and a variable.
            (
                &hex!("300ea30c300a800141a105a003800142"),
                plain(VariableSpecification::ScatteredAccess(&hex!(
                    "300a800141a105a003800142"
                ))),
            ),
            (&hex!("30028400"), plain(VariableSpecification::Invalidated)),
            // An alternate access that selects one index.
            (
                &hex!("300aa003800141a503820105"),
                VariableEntry {
                    variable: vmd_specific,
                    alternate_access: Some(&hex!("820105")),
                },
            ),
        ]
    }

    /// Returns each form of a variable access, with the octets.
    fn accesses() -> [(Vec<u8>, VariableAccess<'static>); 5] {
        let content = entries().map(|(octets, _)| octets).concat();
        let variables = VariableList {
            content: content.clone().leak(),
            len: entries().len(),
        };
        let empty = VariableList {
            content: &[],
            len: 0,
        };
        [
            (list_of(&content), VariableAccess::Variables(variables)),
            (vec![0xA0, 0x00], VariableAccess::Variables(empty)),
            (
                hex!("a103800141").to_vec(),
                VariableAccess::ListName(ObjectName::VmdSpecific(id(b"A"))),
            ),
            (
                hex!("a10ba1091a04544553541a0141").to_vec(),
                VariableAccess::ListName(domain_specific(b"TEST", b"A")),
            ),
            (
                hex!("a103820141").to_vec(),
                VariableAccess::ListName(ObjectName::AaSpecific(id(b"A"))),
            ),
        ]
    }

    #[test]
    fn decodes_a_list_of_two_named_variables() {
        // Note 16: the list of variables of the report example.
        let list = hex!(
            "a046301fa01da11b1a04544553541a135472616e736665725f5265706f72745f41434b\
             3023a021a11f1a04544553541a175472616e736665725f5365745f54696d655f5374616d70"
        );
        let VariableAccess::Variables(variables) = access(&list).unwrap() else {
            panic!("not a list")
        };
        let names: Vec<_> = variables.iter().map(|entry| entry.variable).collect();
        assert_eq!(
            names,
            [
                VariableSpecification::Name(domain_specific(b"TEST", b"Transfer_Report_ACK")),
                VariableSpecification::Name(domain_specific(b"TEST", b"Transfer_Set_Time_Stamp")),
            ]
        );
    }

    #[test]
    fn an_access_result_is_a_failure_or_a_value() {
        assert_eq!(
            result(&hex!("80010a")),
            Ok(AccessResult::Failure(DataAccessError(10)))
        );
        assert_eq!(DataAccessError(10).name(), Some("object-non-existent"));
        assert_eq!(
            result(&hex!("850105")),
            Ok(AccessResult::Success(Data::Integer(5)))
        );
        // A code that has no name, and a structure.
        assert_eq!(
            result(&hex!("8002ff7f")),
            Ok(AccessResult::Failure(DataAccessError(-129)))
        );
        let Ok(AccessResult::Success(Data::Structure(members))) = result(&hex!("a203830100"))
        else {
            panic!("not a structure")
        };
        assert_eq!(members.iter().collect::<Vec<_>>(), [Data::Boolean(false)]);

        let invalid = |kind| Err(error(kind, 0));
        assert_eq!(
            result(&hex!("8000")),
            invalid(DecodeErrorKind::InvalidValue)
        );
        assert_eq!(result(&hex!("a000")), invalid(DecodeErrorKind::InvalidTag));
        assert_eq!(result(&hex!("8100")), invalid(DecodeErrorKind::InvalidTag));
    }

    #[test]
    fn access_results_follow_the_limits_of_data() {
        let limits = LIMITS.with_max_mms_data_depth(1).with_max_mms_value_len(2);
        for (input, kind, offset) in [
            (
                &hex!("a008800101a203830100")[..],
                DecodeErrorKind::DepthExceeded,
                7,
            ),
            (
                &hex!("a009890200008903000000"),
                DecodeErrorKind::SizeLimit,
                6,
            ),
        ] {
            for mode in MODES {
                let error = run(decode_results, mode, &limits, input).0.err().unwrap();
                assert_eq!((error.kind, error.offset), (kind, offset));
            }
        }
    }

    #[test]
    fn decodes_a_variable_list_name() {
        for (octets, name) in accesses() {
            if let VariableAccess::ListName(_) = name {
                assert_eq!(access(&octets), Ok(name));
                assert_eq!(written(|w| name.encode(w)), octets);
            }
        }
    }

    #[test]
    fn decodes_each_kind_of_variable() {
        for (octets, entry) in entries() {
            let list = list_of(octets);
            let Ok(VariableAccess::Variables(variables)) = access(&list) else {
                panic!("not a list: {list:02X?}")
            };
            assert_eq!(variables.iter().collect::<Vec<_>>(), [entry]);
            assert_eq!(written(|w| entry.encode(w)), octets);
        }
    }

    #[test]
    fn decodes_each_form_of_an_address() {
        let largest = [0xFF; 200];
        for (octets, address) in [
            (&hex!("800105")[..], Address::Numeric(5)),
            (&hex!("800900ffffffffffffffff"), Address::Numeric(u64::MAX)),
            (&hex!("81024142"), Address::Symbolic(b"AB")),
            (&hex!("8100"), Address::Symbolic(b"")),
            (&hex!("820200ff"), Address::Unconstrained(&[0x00, 0xFF])),
            (&element(0x82, &largest), Address::Unconstrained(&largest)),
        ] {
            let list = list_of(&element(0x30, &element(0xA1, octets)));
            let Ok(VariableAccess::Variables(variables)) = access(&list) else {
                panic!("not a list: {list:02X?}")
            };
            let variable = variables.iter().next().unwrap().variable;
            assert_eq!(variable, VariableSpecification::Address(address));
            assert_eq!(written(|w| address.encode(w)), octets);
        }
    }

    #[test]
    fn names_each_data_access_error() {
        // Note 01, section 4.2.
        let names = [
            (DataAccessError::OBJECT_INVALIDATED, "object-invalidated"),
            (DataAccessError::HARDWARE_FAULT, "hardware-fault"),
            (
                DataAccessError::TEMPORARILY_UNAVAILABLE,
                "temporarily-unavailable",
            ),
            (
                DataAccessError::OBJECT_ACCESS_DENIED,
                "object-access-denied",
            ),
            (DataAccessError::OBJECT_UNDEFINED, "object-undefined"),
            (DataAccessError::INVALID_ADDRESS, "invalid-address"),
            (DataAccessError::TYPE_UNSUPPORTED, "type-unsupported"),
            (DataAccessError::TYPE_INCONSISTENT, "type-inconsistent"),
            (
                DataAccessError::OBJECT_ATTRIBUTE_INCONSISTENT,
                "object-attribute-inconsistent",
            ),
            (
                DataAccessError::OBJECT_ACCESS_UNSUPPORTED,
                "object-access-unsupported",
            ),
            (DataAccessError::OBJECT_NON_EXISTENT, "object-non-existent"),
            (
                DataAccessError::OBJECT_VALUE_INVALID,
                "object-value-invalid",
            ),
        ];
        for (code, (error, name)) in (0..).zip(names) {
            assert_eq!(error, DataAccessError(code));
            assert_eq!(error.name(), Some(name));
        }
        for code in [-1, 12, i64::MIN, i64::MAX] {
            assert_eq!(DataAccessError(code).name(), None);
        }
    }

    #[test]
    fn a_part_that_is_not_decoded_must_be_complete() {
        // An alternate access after a name, a variable description, and a scattered access.
        let parts: [(&[u8], u8); 3] = [(&hex!("a003800141"), 0xA5), (&[], 0xA2), (&[], 0xA3)];
        for (before, tag) in parts {
            let input =
                |part: &[u8]| list_of(&element(0x30, &[before, &element(tag, part)].concat()));
            // Each header has two octets, so a part that ends before an element gives its offset.
            let offset_in = |part: &[u8], offset| input(&part[..offset]).len();
            for part in [
                &[][..],
                &hex!("800105"),
                &hex!("a1808001050000"),
                &hex!("a1058001058100a100"),
            ] {
                assert!(access(&input(part)).is_ok(), "{part:02X?}");
            }
            for (part, kind, offset) in [
                (&hex!("8001")[..], DecodeErrorKind::Truncated, 0),
                (&hex!("80010581"), DecodeErrorKind::Truncated, 3),
                (&hex!("a1808001050000")[..6], DecodeErrorKind::Truncated, 0),
                // A nested element ends too early, or has a wrong length or tag.
                (&hex!("a1028001"), DecodeErrorKind::Truncated, 2),
                (&hex!("a104a1028001"), DecodeErrorKind::Truncated, 4),
                (
                    &hex!("a103800105a1028080"),
                    DecodeErrorKind::InvalidLength,
                    7,
                ),
                (&hex!("a1020000"), DecodeErrorKind::InvalidTag, 2),
            ] {
                let expected = Err(ber_error(kind, offset_in(part, offset)));
                assert_eq!(access(&input(part)), expected, "{part:02X?}");
            }
            // The elements of the part count for the limits.
            let part = hex!("a104a102a100");
            let (list, deepest) = (input(&part), offset_in(&part, 4));
            let (elements, too_few) = if before.is_empty() { (6, 5) } else { (8, 7) };
            for mode in MODES {
                let limits = LIMITS.with_max_ber_elements(elements).with_max_ber_depth(6);
                assert!(run(decode, mode, &limits, &list).0.is_ok());
                let limits = LIMITS.with_max_ber_elements(too_few);
                let error = run(decode, mode, &limits, &list).0.err().unwrap();
                assert_eq!(error, ber_error(DecodeErrorKind::ElementLimit, deepest));
                let limits = LIMITS.with_max_ber_depth(5);
                let error = run(decode, mode, &limits, &list).0.err().unwrap();
                assert_eq!(error, ber_error(DecodeErrorKind::DepthExceeded, deepest));
            }
        }
    }

    #[test]
    fn nested_elements_in_a_part_that_is_not_decoded_have_the_depth_limit() {
        let limits = LIMITS.with_max_ber_depth(u8::MAX);
        let nested = [[0xA1, 0x80].repeat(10_000), [0x00; 2].repeat(10_000)].concat();
        let definite = written(|w| {
            let start = w.mark();
            (0..10_000).try_for_each(|_| w.wrap(Tag::context(1).constructed(), start))
        });
        for part in [nested, definite] {
            let list = list_of(&element(0x30, &element(0xA2, &part)));
            for mode in MODES {
                for limits in [LIMITS, limits] {
                    let error = run(decode, mode, &limits, &list).0.err().unwrap();
                    assert_eq!(error.kind, DecodeErrorKind::DepthExceeded);
                }
            }
        }
    }

    #[test]
    fn a_tag_that_is_not_permitted_is_an_error() {
        let wrong = |offset| Err(error(DecodeErrorKind::InvalidTag, offset));
        for tag in tags_except(&[0xA0, 0xA1]) {
            assert_eq!(access(&[tag, 0x00]), wrong(0));
        }
        // An entry of the list, a variable, and an address.
        for tag in tags_except(&[0x30]) {
            assert_eq!(access(&[0xA0, 0x02, tag, 0x00]), wrong(2));
        }
        for tag in tags_except(&[0xA0, 0xA1, 0xA2, 0xA3, 0x84]) {
            assert_eq!(access(&[0xA0, 0x04, 0x30, 0x02, tag, 0x00]), wrong(4));
        }
        for tag in tags_except(&[0x80, 0x81, 0x82]) {
            let input = [0xA0, 0x06, 0x30, 0x04, 0xA1, 0x02, tag, 0x00];
            assert_eq!(access(&input), wrong(6));
        }
    }

    #[test]
    fn rejects_wrong_lengths_and_values() {
        let length = DecodeErrorKind::InvalidLength;
        let value = DecodeErrorKind::InvalidValue;
        for (input, kind, offset) in [
            // An explicit tag has no element, or two elements.
            (&hex!("a100")[..], value, 0),
            (&hex!("a106800141800142"), value, 0),
            (&hex!("a0043002a000"), value, 4),
            (&hex!("a00a3008a006800141800142"), value, 4),
            (&hex!("a0043002a100"), value, 4),
            (&hex!("a00a3008a106800141800142"), value, 4),
            // An address that is negative, and one with no octet.
            (&hex!("a0073005a1038001ff"), value, 6),
            (&hex!("a0063004a1028000"), value, 6),
            // A variable that is not valid has no content.
            (&hex!("a0053003840100"), length, 4),
            // A name with no octet.
            (&hex!("a1028000"), value, 2),
            (&hex!("a0063004a0028000"), value, 6),
        ] {
            assert_eq!(access(input), Err(error(kind, offset)), "{input:02X?}");
        }
    }

    #[test]
    fn an_unknown_field_follows_the_two_modes() {
        // A list has one entry, whose variable has the name `A`. The elements after the name are
        // not known, except an alternate access that comes first.
        let name = VariableSpecification::Name(ObjectName::VmdSpecific(id(b"A")));
        for (rest, alternate_access, deviations) in [
            (&hex!("8400")[..], None, &[(4, 9)][..]),
            (&hex!("a603820105"), None, &[(6, 9)]),
            (&hex!("a50030038001ff"), Some(&[][..]), &[(16, 11)]),
            // A second alternate access, one that comes too late, and one in the other form.
            (&hex!("a500a50205008100"), Some(&[]), &[(5, 11), (1, 15)]),
            (&hex!("8400a500"), None, &[(4, 9), (5, 11)]),
            (&hex!("850105"), None, &[(5, 9)]),
        ] {
            let input = list_of(&element(0x30, &[&hex!("a003800141"), rest].concat()));
            let variables = VariableList {
                content: &input[2..],
                len: 1,
            };
            let entry = variables.iter().next().unwrap();
            assert_eq!(
                (entry.variable, entry.alternate_access),
                (name, alternate_access)
            );

            let deviations = deviations.iter();
            let deviations = deviations.map(|&(tag, offset)| (unknown_field(tag), offset));
            let expected = Ok(VariableAccess::Variables(variables));
            assert_deviations(decode, &input, &deviations.collect::<Vec<_>>(), &expected);
        }
    }

    #[test]
    fn a_missing_field_is_an_error() {
        for input in [&hex!("a0023000")[..], &hex!("a080308000000000")] {
            let expected = Err(error(DecodeErrorKind::InvalidValue, 2));
            assert_eq!(access(input), expected);
        }
    }

    #[test]
    fn the_names_follow_the_rule_of_an_identifier() {
        let dot = Deviation::MmsIdentifierCharacter { octet: b'.' };
        let name = ObjectName::VmdSpecific(id(b"A."));
        let expected = Ok(VariableAccess::ListName(name));
        assert_deviations(decode, &hex!("a1048002412e"), &[(dot, 2)], &expected);
        let input = hex!("a0083006a0048002412e");
        let variables = VariableList {
            content: &input[2..],
            len: 1,
        };
        let expected = Ok(VariableAccess::Variables(variables));
        assert_deviations(decode, &input, &[(dot, 6)], &expected);
    }

    #[test]
    fn accepts_indefinite_lengths() {
        // Each constructed element of a list with one variable and an alternate access.
        let input = hex!("a0803080a080a1801a01411a014200000000a580820105000000000000");
        let Ok(VariableAccess::Variables(variables)) = access(&input) else {
            panic!("not a list")
        };
        let entry = VariableEntry {
            variable: VariableSpecification::Name(domain_specific(b"A", b"B")),
            alternate_access: Some(&hex!("820105")),
        };
        assert_eq!(variables.iter().collect::<Vec<_>>(), [entry]);
    }

    #[test]
    fn a_view_from_encoded_items_examines_them() {
        let items = entries().map(|(_, entry)| entry);
        let content = entries().map(|(octets, _)| octets).concat();
        let variables = VariableList {
            content: &content,
            len: items.len(),
        };
        assert_both(VariableList::from_encoded, &content, &Ok(variables));
        // The tag of the element around a list depends on the service.
        for tag in [0xA0, 0xA1] {
            assert_both(decode_list, &element(tag, &content), &Ok(variables));
        }
        assert_eq!(variables.iter().collect::<Vec<_>>(), items);
        assert_eq!(
            (variables.len(), variables.is_empty()),
            (items.len(), false)
        );
        assert_eq!(variables.as_bytes(), content);
        // An item that ends too early, and an item that is not an entry.
        let truncated = Err(ber_error(DecodeErrorKind::Truncated, 4));
        let input = hex!("300284003005a0038001");
        assert_both(VariableList::from_encoded, &input, &truncated);
        let invalid = Err(error(DecodeErrorKind::InvalidTag, 4));
        assert_both(VariableList::from_encoded, &hex!("300284008400"), &invalid);

        let items = [
            AccessResult::Success(Data::VisibleString(b"AB")),
            AccessResult::Failure(DataAccessError(3)),
        ];
        let content = hex!("8a024142800103");
        let results = AccessResults {
            content: &content,
            len: 2,
        };
        assert_both(AccessResults::from_encoded, &content, &Ok(results));
        for tag in [0xA0, 0xA1] {
            assert_both(decode_results, &element(tag, &content), &Ok(results));
        }
        assert_eq!(results.iter().collect::<Vec<_>>(), items);
        assert_eq!((results.len(), results.is_empty()), (2, false));
        assert_eq!(results.as_bytes(), content);
        let truncated = Err(ber_error(DecodeErrorKind::Truncated, 4));
        assert_both(AccessResults::from_encoded, &content[..6], &truncated);
        let invalid = Err(error(DecodeErrorKind::InvalidTag, 4));
        assert_both(AccessResults::from_encoded, &hex!("8a0241428100"), &invalid);

        // The views of a list with no item.
        let variables = run(VariableList::from_encoded, Mode::Strict, &LIMITS, &[])
            .0
            .unwrap();
        assert_eq!((variables.len(), variables.is_empty()), (0, true));
        assert_eq!(variables.iter().next(), None);
        let results = run(AccessResults::from_encoded, Mode::Strict, &LIMITS, &[])
            .0
            .unwrap();
        assert_eq!((results.len(), results.is_empty()), (0, true));
        assert_eq!(results.iter().next(), None);
    }

    #[test]
    fn a_view_from_encoded_items_has_the_ber_limits_of_the_caller() {
        // An entry with a name.
        let content = hex!("3005a003800141");
        assert_ber_limits(VariableList::from_encoded, &content, (3, 3), 4);
        // An error, and a structure with a boolean.
        let content = hex!("800103a203830100");
        assert_ber_limits(AccessResults::from_encoded, &content, (3, 2), 5);
    }

    #[test]
    fn a_new_entry_has_no_alternate_access() {
        let [(_, entry), ..] = entries();
        assert_eq!(VariableEntry::new(entry.variable), entry);
    }

    #[test]
    fn an_encoder_writes_all_of_its_octets_or_none() {
        for (_, entry) in entries() {
            assert_all_or_none(|w| entry.encode(w));
            if let VariableSpecification::Address(address) = entry.variable {
                assert_all_or_none(|w| address.encode(w));
            }
        }
        for (_, access) in accesses() {
            assert_all_or_none(|w| access.encode(w));
        }
        assert_all_or_none(|w| AccessResult::Failure(DataAccessError(3)).encode(w));
        assert_all_or_none(|w| AccessResult::Success(Data::Integer(5)).encode(w));
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        if let Some(access) = check_modes(decode, input) {
            if let VariableAccess::Variables(variables) = access {
                let content = variables.as_bytes();
                let again = run(VariableList::from_encoded, Mode::Tolerant, &LIMITS, content).0;
                assert_eq!(again, Ok(variables));
                assert_eq!(variables.iter().count(), variables.len());
                for entry in variables.iter() {
                    let octets = written(|w| entry.encode(w));
                    let list = run(VariableList::from_encoded, Mode::Tolerant, &LIMITS, &octets).0;
                    assert!(list.unwrap().iter().eq([entry]));
                }
            }
            let octets = written(|w| access.encode(w));
            assert!(octets.len() <= input.len());
            assert_eq!(run(decode, Mode::Tolerant, &LIMITS, &octets).0, Ok(access));
        }
        if let Some(results) = check_modes(decode_results, input) {
            assert_eq!(results.iter().count(), results.len());
            for result in results.iter() {
                let octets = written(|w| result.encode(w));
                assert_eq!(
                    run(decode_one, Mode::Strict, &LIMITS, &octets).0,
                    Ok(result)
                );
            }
        }
    }

    #[test]
    fn no_change_to_a_test_vector_makes_the_decoder_panic() {
        for (vector, _) in accesses() {
            for_each_change(&vector, check);
        }
        for_each_change(&hex!("a00d80010aa2058601008a00850105"), check);
    }

    fn arb_address() -> impl Strategy<Value = Address<'static>> {
        prop_oneof![
            (any::<u64>(), 0..64_u32).prop_map(|(value, shift)| Address::Numeric(value >> shift)),
            arb_static(0..=300).prop_map(Address::Symbolic),
            arb_static(0..=300).prop_map(Address::Unconstrained),
        ]
    }

    /// Complete elements, for a part that is not decoded.
    fn arb_part() -> impl Strategy<Value = &'static [u8]> {
        let item = (0x80..=0x85_u8, vec(any::<u8>(), 0..5))
            .prop_map(|(tag, octets)| element(tag, &octets))
            .prop_recursive(3, 8, 3, |item| {
                (0xA0..=0xA5_u8, vec(item, 0..3))
                    .prop_map(|(tag, items)| element(tag, &items.concat()))
            });
        vec(item, 0..3).prop_map(|items| &*items.concat().leak())
    }

    fn arb_entry() -> impl Strategy<Value = VariableEntry<'static>> {
        let variable = prop_oneof![
            arb_name().prop_map(VariableSpecification::Name),
            arb_address().prop_map(VariableSpecification::Address),
            arb_part().prop_map(VariableSpecification::Description),
            arb_part().prop_map(VariableSpecification::ScatteredAccess),
            Just(VariableSpecification::Invalidated),
        ];
        (variable, option::of(arb_part())).prop_map(|(variable, alternate_access)| VariableEntry {
            variable,
            alternate_access,
        })
    }

    fn arb_result() -> impl Strategy<Value = AccessResult<'static>> {
        prop_oneof![
            any::<i64>().prop_map(|code| AccessResult::Failure(DataAccessError(code))),
            any::<i64>().prop_map(|value| AccessResult::Success(Data::Integer(value))),
            arb_static(0..=300).prop_map(|text| AccessResult::Success(Data::VisibleString(text))),
        ]
    }

    /// Octets that look like a list of variables or a list of results.
    fn arb_octets() -> impl Strategy<Value = Vec<u8>> {
        let tags = vec![
            0x1A, 0x30, 0x80, 0x81, 0x82, 0x84, 0xA0, 0xA1, 0xA2, 0xA3, 0xA5,
        ];
        let tag = move || prop_oneof![9 => select(tags.clone()), 1 => any::<u8>()];
        let leaf = (tag(), vec(any::<u8>(), 0..3)).prop_map(|(tag, octets)| element(tag, &octets));
        leaf.prop_recursive(5, 32, 3, move |inner| {
            (tag(), vec(inner, 0..=3)).prop_map(|(tag, items)| element(tag, &items.concat()))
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
        fn an_encoded_access_decodes_to_the_same_access(
            entries in vec(arb_entry(), 0..5),
            name in arb_name(),
        ) {
            let content = written(|w| entries.iter().rev().try_for_each(|entry| entry.encode(w)));
            let list = run(VariableList::from_encoded, Mode::Tolerant, &LIMITS, &content).0;
            let list = list.unwrap();
            prop_assert!(list.iter().eq(entries));
            for access in [VariableAccess::Variables(list), VariableAccess::ListName(name)] {
                let octets = written(|w| access.encode(w));
                let (result, deviations) = run(decode, Mode::Tolerant, &LIMITS, &octets);
                prop_assert_eq!(result, Ok(access));
                // Only the names can have a deviation.
                let result = run(decode, Mode::Strict, &LIMITS, &octets).0;
                prop_assert_eq!(result.is_ok(), deviations.is_empty());
            }
        }

        #[test]
        fn encoded_results_decode_to_the_same_results(items in vec(arb_result(), 0..5)) {
            let content = written(|w| items.iter().rev().try_for_each(|item| item.encode(w)));
            let input = element(0xA0, &content);
            let results = run(decode_results, Mode::Strict, &LIMITS, &input).0.unwrap();
            prop_assert_eq!(results.len(), items.len());
            prop_assert!(results.iter().eq(items));
        }
    }
}
