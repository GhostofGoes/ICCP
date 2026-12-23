// SPDX-License-Identifier: GPL-3.0-or-later

//! MMS (ISO 9506): the names of objects, the data values, the types, the access to variables, the
//! errors, and the initiate PDUs.
//!
//! This module does not decode a whole PDU yet. No public function decodes a name, a variable
//! access, a service error, a reject, or an initiate PDU on its own.
//!
//! | Module | Contents |
//! |---|---|
//! | [`name`] | An identifier, and the name of an object in one of three scopes |
//! | [`data`] | A data value, for example the value of a point |
//! | [`types`] | A type specification, which describes the type of a variable |
//! | [`variable`] | The variables that a service is about, and the result for each one |
//! | [`error`] | A service error, and a reject |
//! | [`initiate`] | The content of an initiate PDU, and the names of the services |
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
//! - An element has one accepted form. An element that holds other elements, for example a
//!   structure or a domain-specific name, is constructed. Each other element is primitive. X.690
//!   also permits a string in the constructed form, but a borrowed value cannot hold it. The
//!   decoders do not support that form.
//! - Both modes accept an indefinite length, and a definite length with at most four octets after
//!   the first one. They also accept a boolean with any octet that is not zero, and an integer that
//!   is not in its shortest form.
//! - A decoder examines each item of a list one time. A view, for example
//!   [`DataList`](data::DataList), then gives the items again, and it cannot fail. In the same way,
//!   [`TypeRef`](types::TypeRef) gives a type that is inside another type.
//! - A standard identifier has 1 to 32 octets. Each one is a letter, a digit, `$`, or `_`, and the
//!   first one is not a digit. An identifier with more octets is the deviation
//!   [`Deviation::MmsIdentifierTooLong`]. One with another octet, or with a digit at the start, is
//!   the deviation [`Deviation::MmsIdentifierCharacter`].
//! - The fields of a domain-specific name, a floating-point type, an entry of a list of variables,
//!   and a reject have fixed positions. After the last required field, each element that is not the
//!   next field is the deviation [`Deviation::UnknownField`], and the tolerant mode skips it. Each
//!   element after an unknown one is also unknown, for example an alternate access. A second reason
//!   in a reject is the one exception: it is always an error.
//! - In the type of an array, the type of a structure, a component, a service error, an initiate
//!   PDU, and its detail, each field has its own tag. A field with another tag is also the
//!   deviation [`Deviation::UnknownField`]. A field that comes after a later one, or after an equal
//!   one, is the deviation [`Deviation::FieldOrder`].
//! - The detail of an initiate PDU can have three later fields, with the tag numbers 3, 4, and 5.
//!   Only one source has them. The decoder skips them and reports nothing.
//! - The class of a service error has a context tag. A universal tag with a number from 1 to 12 is
//!   the deviation [`Deviation::MmsErrorClassNotContext`].
//! - The decoders do not decode an alternate access, a variable description, a scattered access, or
//!   the service-specific information of an error. They give the octets of such a part, which must
//!   be a series of complete BER elements at each level.
//! - The nesting of types has no limit of its own, and [`Limits::max_ber_depth`] bounds it. With
//!   the default limits, at most seven structures can be around a type that holds no other type.
//! - The decoders do not judge the other values, for example the characters of a string, the time
//!   of day in a binary time, the size in a type, or the version of MMS.
//!
//! The tolerant mode can report a deviation and then return an error.
//!
//! # Errors of the decoders
//!
//! An error of the BER reader has [`Layer::Ber`], and each other error has [`Layer::Mms`]. The
//! offset is the position of the element that is wrong, from the start of the input.
//!
//! - [`DecodeErrorKind::InvalidTag`] if an element has a tag or a form that is not permitted at its
//!   position.
//! - [`DecodeErrorKind::InvalidLength`] in these cases:
//!   - Octets follow the value.
//!   - A floating-point value or a time has a wrong number of octets.
//!   - An element that must be empty, for example the type of a boolean, has content.
//! - [`DecodeErrorKind::InvalidValue`] in these cases:
//!   - A value is not valid, for example an unsigned integer that is negative.
//!   - An identifier has no octet.
//!   - A required field is missing. The offset is the position of the element that must hold it.
//!   - A field with its own tag occurs more than one time. The strict mode rejects the deviation
//!     [`Deviation::FieldOrder`] instead.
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
//! - [`Deviation::FieldOrder`]: no source shows a peer that sends the fields of a type, a service
//!   error, or an initiate PDU in a different order.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

pub mod data;
pub mod error;
pub mod initiate;
pub mod name;
#[cfg(test)]
mod testutil;
pub mod types;
pub mod variable;

use core::iter;

use crate::ber::fields::{Layout, Unknown};
use crate::ber::{Budget, Reader, Tag, Tlv, decode_integer};
use crate::dialect::{DecodeCtx, Deviation, Discard, Mode};
use crate::error::{DecodeError, DecodeErrorKind, Layer};
use crate::limits::Limits;

/// The tag of a sequence with no context tag.
const SEQUENCE: Tag = Tag::universal(16).constructed();

/// Limits that each item passes if it passed the limits of a decoder.
const LARGEST_LIMITS: Limits = Limits::new()
    .with_max_ber_depth(u8::MAX)
    .with_max_ber_elements(u32::MAX)
    .with_max_mms_data_depth(u8::MAX)
    .with_max_mms_value_len(u32::MAX);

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

/// Decodes a field with a signed integer. The caller examines the tag.
fn integer_field(tlv: &Tlv<'_>) -> Result<i64, DecodeError> {
    decode_integer(tlv.content).map_err(|kind| mms_error(kind, tlv.offset))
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

/// Examines and counts the items of a view.
fn count_items<'a, T>(
    mut items: Reader<'a, '_>,
    ctx: &mut DecodeCtx<'_>,
    decode: DecodeItem<'a, T>,
) -> Result<usize, DecodeError> {
    let mut len = 0_usize;
    while !items.is_empty() {
        let item = items.read()?;
        decode(&item, &items, ctx)?;
        len = len.saturating_add(1);
    }
    Ok(len)
}

/// Decodes the items of a view, which a decoder already examined. `content` holds the items.
///
/// Each item has its own budget, with the largest limits. An item that passed the limits of the
/// first decoder therefore passes again.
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
        decode(&item, &items, &mut ctx).ok()
    })
}
