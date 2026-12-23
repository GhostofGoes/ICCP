// SPDX-License-Identifier: GPL-3.0-or-later

//! MMS (ISO 9506): the names of objects and the data values.
//!
//! The PDUs of MMS share these parts. This module does not decode a whole PDU yet, and no public
//! function decodes a name on its own.
//!
//! | Module | Contents |
//! |---|---|
//! | [`name`] | An identifier, and the name of an object in one of three scopes |
//! | [`data`] | A data value, for example the value of a point |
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
//! - A value has one accepted form. A structure, an array, and a domain-specific name are
//!   constructed, and each other value is primitive. X.690 also permits a string in the constructed
//!   form, but a borrowed value cannot hold it. The decoders do not support that form.
//! - Both modes accept an indefinite length, and a definite length with at most four octets after
//!   the first one. They also accept a boolean with any octet that is not zero, and an integer that
//!   is not in its shortest form.
//! - A decoder examines each member of a structure or an array one time.
//!   [`DataList`](data::DataList) then gives the members again, and it cannot fail.
//! - A standard identifier has 1 to 32 octets. Each one is a letter, a digit, `$`, or `_`, and the
//!   first one is not a digit. An identifier with more octets is the deviation
//!   [`Deviation::MmsIdentifierTooLong`]. One with another octet, or with a digit at the start, is
//!   the deviation [`Deviation::MmsIdentifierCharacter`].
//! - A domain-specific name holds two identifiers. Each element after them is the deviation
//!   [`Deviation::UnknownField`], and the tolerant mode skips it.
//! - The decoders do not judge the other values, for example the characters of a string or the time
//!   of day in a binary time.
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
//! - [`DecodeErrorKind::InvalidLength`] if octets follow the value, or if a floating-point value or
//!   a time has a wrong number of octets.
//! - [`DecodeErrorKind::InvalidValue`] in these cases:
//!   - A value is not valid, for example an unsigned integer that is negative.
//!   - An identifier has no octet.
//!   - A required field is missing. The offset is the position of the element that must hold it.
//! - [`DecodeErrorKind::DepthExceeded`] if data is nested deeper than
//!   [`Limits::max_mms_data_depth`].
//! - [`DecodeErrorKind::SizeLimit`] if the content of a value is longer than
//!   [`Limits::max_mms_value_len`]. The limit does not apply to a structure or an array.
//! - [`DecodeErrorKind::Rejected`] in the strict mode for each deviation.
//! - Each error of [`Reader::read`].
//!
//! # Evidence
//!
//! The tolerant mode accepts three deviations. The first two have a fact behind them, with a status
//! and the sources in the [evidence register][evidence]:
//!
//! - [`Deviation::MmsIdentifierTooLong`]: a peer can send an identifier with more than 32 octets.
//!   Status: Unverified.
//! - [`Deviation::MmsIdentifierCharacter`]: an identifier has only letters, digits, `$`, and `_`,
//!   and it does not start with a digit. Status: Conflicting, because some sources have the name
//!   `TASE.2_Version`, which has a dot.
//! - [`Deviation::UnknownField`]: no source shows a peer that sends an element after the two
//!   identifiers of a domain-specific name.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

pub mod data;
pub mod name;
#[cfg(test)]
mod testutil;

use core::iter;

use crate::ber::{Budget, Reader, Tag, Tlv};
use crate::dialect::{DecodeCtx, Deviation, Discard, Mode};
use crate::error::{DecodeError, DecodeErrorKind, Layer};
use crate::limits::Limits;

/// Limits that each item passes if it passed the limits of a decoder.
const LARGEST_LIMITS: Limits = Limits::new()
    .with_max_ber_depth(u8::MAX)
    .with_max_ber_elements(u32::MAX)
    .with_max_mms_data_depth(u8::MAX)
    .with_max_mms_value_len(u32::MAX);

const fn error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Mms,
        offset,
    }
}

/// Reads the next field of a positional sequence. The field must exist and have this tag. `parent`
/// is the element of the sequence.
fn read_required<'a>(
    fields: &mut Reader<'a, '_>,
    parent: &Tlv<'a>,
    tag: Tag,
) -> Result<Tlv<'a>, DecodeError> {
    if fields.is_empty() {
        return Err(error(DecodeErrorKind::InvalidValue, parent.offset));
    }
    let field = fields.read()?;
    if field.tag != tag {
        return Err(error(DecodeErrorKind::InvalidTag, field.offset));
    }
    Ok(field)
}

/// Handles each element after the last field of a positional sequence as an unknown field.
fn skip_unknown_fields(
    fields: &mut Reader<'_, '_>,
    ctx: &mut DecodeCtx<'_>,
) -> Result<(), DecodeError> {
    while !fields.is_empty() {
        let field = fields.read()?;
        let deviation = Deviation::UnknownField {
            layer: Layer::Mms,
            tag: field.tag.number,
        };
        ctx.tolerate(deviation, Layer::Mms, field.offset)?;
    }
    Ok(())
}

/// Decodes the items of a view, which a decoder already examined. `content` holds the items.
///
/// Each item has its own budget, with the largest limits. An item that passed the limits of the
/// first decoder therefore passes again.
fn decoded_items<'a, T>(
    content: &'a [u8],
    decode: fn(&Tlv<'a>, &Reader<'a, '_>, &mut DecodeCtx<'_>) -> Result<T, DecodeError>,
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
