// SPDX-License-Identifier: GPL-3.0-or-later

//! COTP, the transport layer (X.224, class 0).
//!
//! Each TPDU is the payload of one TPKT. A [`Reassembler`] joins the payloads of the data TPDUs.
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::cotp::{self, Connect, Tpdu, TpduSize};
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//!
//! let mut connect = Connect::new(0, 1);
//! connect.tpdu_size = TpduSize::from_exponent(10);
//! connect.called_tsel = Some(&[0x00, 0x02]);
//! let request = Tpdu::ConnectRequest(connect);
//!
//! let mut buf = [0; 32];
//! let mut writer = Writer::new(&mut buf);
//! request.encode(&mut writer)?;
//! assert_eq!(
//!     writer.as_bytes(),
//!     [0x0D, 0xE0, 0, 0, 0, 1, 0, 0xC0, 0x01, 0x0A, 0xC2, 0x02, 0x00, 0x02],
//! );
//!
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! assert_eq!(cotp::decode(writer.as_bytes(), &mut ctx)?, request);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Evidence
//!
//! The tolerant mode accepts six deviations. Each one has a fact behind it, with a status and the
//! sources in the [evidence register][evidence]:
//!
//! - [`Deviation::CotpTpduSizeNotClass0`]: stacks and one product use the size exponents 12 and 13,
//!   which class 0 does not permit. Status: Confirmed.
//! - [`Deviation::CotpUserDataInConnect`]: a real product sends a CR and a CC with no user data.
//!   Status: Confirmed.
//! - [`Deviation::CotpDataSequenceNonZero`]: a real product sends the sequence number zero in each
//!   DT. Status: Confirmed.
//! - [`Deviation::CotpDuplicateParameter`]: a receiver uses the last value of a repeated parameter.
//!   Status: Unverified.
//! - [`Deviation::CotpUnknownParameter`]: a receiver ignores an undefined parameter in a CR only.
//!   Status: Unverified.
//! - [`Deviation::CotpParameterNotClass0`]: a CC for class 0 has only parameters that X.224 uses in
//!   class 0. Status: Unverified.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::fmt;
use core::mem;

use crate::ber::Writer;
use crate::dialect::{DecodeCtx, Deviation};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};
use crate::limits::Limits;

const CODE_CR: u8 = 0xE0;
const CODE_CC: u8 = 0xD0;
pub(crate) const CODE_DT: u8 = 0xF0;
const CODE_DR: u8 = 0x80;

const PARAMETER_TPDU_SIZE: u8 = 0xC0;
const PARAMETER_CALLING_TSEL: u8 = 0xC1;
const PARAMETER_CALLED_TSEL: u8 = 0xC2;
const PARAMETER_PREFERRED_SIZE: u8 = 0xF0;

/// The largest length indicator. X.224 reserves the value 255.
const MAX_LI: u8 = 254;

/// The largest TPDU size of class 0, as a power of two.
const MAX_CLASS_0_EXPONENT: u8 = 11;

/// The unit of the preferred maximum TPDU size, in octets.
const PREFERRED_SIZE_UNIT: u32 = 128;

/// The bit of the third octet of a DT that marks the end of the data.
pub(crate) const EOT: u8 = 0x80;

/// A TPDU, the PDU of the transport layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Tpdu<'a> {
    /// A connection request (CR).
    ConnectRequest(Connect<'a>),
    /// A connection confirm (CC).
    ConnectConfirm(Connect<'a>),
    /// Data (DT).
    Data(Data<'a>),
    /// A disconnect request (DR), which refuses or ends a connection.
    DisconnectRequest(Disconnect),
}

/// The fields of a connection request or a connection confirm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Connect<'a> {
    /// The reference of the receiver. It is zero in a connection request.
    pub dst_ref: u16,
    /// The reference of the sender.
    pub src_ref: u16,
    /// The class in the upper four bits, and the options in the lower four bits.
    pub class_options: u8,
    /// The maximum TPDU size.
    pub tpdu_size: Option<TpduSize>,
    /// The preferred maximum TPDU size, in octets. It is a multiple of 128, and it is not zero.
    pub preferred_max_tpdu_size: Option<u32>,
    /// The transport selector of the caller.
    pub calling_tsel: Option<&'a [u8]>,
    /// The transport selector of the called side. In a connection confirm, it is the selector of
    /// the side that responds.
    pub called_tsel: Option<&'a [u8]>,
    /// The octets after the header. Class 0 does not permit user data.
    pub user_data: &'a [u8],
}

impl Connect<'_> {
    /// Makes a value for class 0 with no options, no parameters, and no user data.
    #[must_use]
    pub const fn new(dst_ref: u16, src_ref: u16) -> Self {
        Self {
            dst_ref,
            src_ref,
            class_options: 0,
            tpdu_size: None,
            preferred_max_tpdu_size: None,
            calling_tsel: None,
            called_tsel: None,
            user_data: &[],
        }
    }
}

/// A maximum TPDU size, which is a power of two from 128 to 8,192 octets.
///
/// Class 0 permits the sizes up to 2,048 octets. Real peers also use the two larger ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TpduSize(u8);

impl TpduSize {
    /// Makes a size of 2 to the power of `exponent` octets. Returns `None` if the exponent is below
    /// 7 or above 13.
    #[must_use]
    pub const fn from_exponent(exponent: u8) -> Option<Self> {
        match exponent {
            7..=13 => Some(Self(exponent)),
            _ => None,
        }
    }

    /// Returns the size as a power of two.
    #[must_use]
    pub const fn exponent(self) -> u8 {
        self.0
    }

    /// Returns the size in octets.
    #[must_use]
    pub fn octets(self) -> u32 {
        1_u32.wrapping_shl(u32::from(self.0))
    }
}

/// The fields of a data TPDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Data<'a> {
    /// `true` if this TPDU is the last one of a TSDU, which is one message of the session layer.
    pub eot: bool,
    /// The sequence number, from 0 to 127. It is zero in class 0.
    pub sequence: u8,
    /// The octets after the header.
    pub payload: &'a [u8],
}

impl<'a> Data<'a> {
    /// Makes a value with the sequence number zero.
    #[must_use]
    pub const fn new(eot: bool, payload: &'a [u8]) -> Self {
        Self {
            eot,
            sequence: 0,
            payload,
        }
    }
}

/// The fields of a disconnect request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Disconnect {
    /// The reference of the receiver.
    pub dst_ref: u16,
    /// The reference of the sender.
    pub src_ref: u16,
    /// The code of the reason.
    pub reason: u8,
}

impl Disconnect {
    /// Makes a value from its fields.
    #[must_use]
    pub const fn new(dst_ref: u16, src_ref: u16, reason: u8) -> Self {
        Self {
            dst_ref,
            src_ref,
            reason,
        }
    }
}

/// Decodes the payload of one TPKT, which is one TPDU.
///
/// The decoder reads the parameters of a CR and a CC that have a field in [`Connect`], and it skips
/// the others. In a CR, a skipped parameter is never a deviation, because X.224 tells a receiver to
/// ignore an unknown one. In a DR, the decoder ignores the octets after the reason.
///
/// The decoder does not examine the references, the options, or the reason. It examines the class
/// only for the parameters of a CC. It does not apply the limit of 128 octets that X.224 has for a
/// CR.
///
/// The tolerant mode reports these deviations:
///
/// - [`Deviation::CotpTpduSizeNotClass0`].
/// - [`Deviation::CotpDuplicateParameter`], for a parameter that the decoder reads. The last value
///   applies, but each value must be valid.
/// - [`Deviation::CotpUnknownParameter`], for a parameter of a CC that X.224 does not define for a
///   CC. The decoder skips the parameter.
/// - [`Deviation::CotpParameterNotClass0`], for a parameter that X.224 does not use in class 0, in
///   a CC with the class 0. The decoder skips the parameter. In a CC with another class, it skips
///   the parameter with no deviation.
/// - [`Deviation::CotpUserDataInConnect`].
/// - [`Deviation::CotpDataSequenceNonZero`].
///
/// It can report a deviation, and then return an error for a later octet.
///
/// # Errors
///
/// The offset of an error is the position of the octet that is wrong.
///
/// - [`DecodeErrorKind::Truncated`] at offset 0 if the input is empty, or if the length indicator
///   passes the end of the input.
/// - [`DecodeErrorKind::InvalidLength`] if the length indicator is 255 or is not permitted for the
///   TPDU. Also if a parameter passes the end of the header, or if a parameter that the decoder
///   reads has a length that is not permitted.
/// - [`DecodeErrorKind::UnknownPdu`] if the TPDU is not a CR, a CC, a DT, or a DR. The decoder does
///   not support the TPDU error (ER), which X.224 permits in class 0.
/// - [`DecodeErrorKind::InvalidValue`] if the exponent of the TPDU size is below 7 or above 13, or
///   if the preferred maximum size is zero or above `u32::MAX` octets.
/// - [`DecodeErrorKind::Rejected`] in the strict mode for each deviation of the list above.
pub fn decode<'a>(
    tpkt_payload: &'a [u8],
    ctx: &mut DecodeCtx<'_>,
) -> Result<Tpdu<'a>, DecodeError> {
    let (header, rest) = split_header(tpkt_payload)?;
    match *header {
        [
            _,
            code @ (CODE_CR | CODE_CC),
            dst_high,
            dst_low,
            src_high,
            src_low,
            class_options,
            ref parameters @ ..,
        ] => {
            let mut connect = Connect::new(
                u16::from_be_bytes([dst_high, dst_low]),
                u16::from_be_bytes([src_high, src_low]),
            );
            connect.class_options = class_options;
            connect.decode_parameters(code, parameters, header.len(), ctx)?;
            if !rest.is_empty() {
                ctx.tolerate(Deviation::CotpUserDataInConnect, Layer::Cotp, header.len())?;
                connect.user_data = rest;
            }
            Ok(if code == CODE_CR {
                Tpdu::ConnectRequest(connect)
            } else {
                Tpdu::ConnectConfirm(connect)
            })
        }
        [_, CODE_DT, mark] => {
            let sequence = mark & !EOT;
            if sequence != 0 {
                ctx.tolerate(Deviation::CotpDataSequenceNonZero, Layer::Cotp, 2)?;
            }
            Ok(Tpdu::Data(Data {
                eot: mark & EOT != 0,
                sequence,
                payload: rest,
            }))
        }
        [_, CODE_DR, dst_high, dst_low, src_high, src_low, reason, ..] => {
            Ok(Tpdu::DisconnectRequest(Disconnect {
                dst_ref: u16::from_be_bytes([dst_high, dst_low]),
                src_ref: u16::from_be_bytes([src_high, src_low]),
                reason,
            }))
        }
        [] | [_] | [_, CODE_CR | CODE_CC | CODE_DT | CODE_DR, ..] => {
            Err(error(DecodeErrorKind::InvalidLength, 0))
        }
        [_, _, ..] => Err(error(DecodeErrorKind::UnknownPdu, 1)),
    }
}

/// Splits the header from the octets that follow it. The header starts with its length indicator.
fn split_header(input: &[u8]) -> Result<(&[u8], &[u8]), DecodeError> {
    let truncated = error(DecodeErrorKind::Truncated, 0);
    let li = *input.first().ok_or(truncated)?;
    let parts = input
        .split_at_checked(usize::from(li).saturating_add(1))
        .ok_or(truncated)?;
    if li > MAX_LI {
        return Err(error(DecodeErrorKind::InvalidLength, 0));
    }
    Ok(parts)
}

const fn error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Cotp,
        offset,
    }
}

impl<'a> Connect<'a> {
    /// Reads the parameters, which are the last octets of a header of `header_len` octets.
    fn decode_parameters(
        &mut self,
        tpdu_code: u8,
        parameters: &'a [u8],
        header_len: usize,
        ctx: &mut DecodeCtx<'_>,
    ) -> Result<(), DecodeError> {
        let mut rest = parameters;
        while let &[code, ref after_code @ ..] = rest {
            let code_offset = header_len.saturating_sub(rest.len());
            let len_offset = code_offset.saturating_add(1);
            let value_offset = code_offset.saturating_add(2);
            let bad_length = error(DecodeErrorKind::InvalidLength, len_offset);
            let bad_value = error(DecodeErrorKind::InvalidValue, value_offset);

            let &[len, ref after_len @ ..] = after_code else {
                return Err(error(DecodeErrorKind::InvalidLength, code_offset));
            };
            let (value, next) = after_len
                .split_at_checked(usize::from(len))
                .ok_or(bad_length)?;
            if self.has_parameter(code) {
                let deviation = Deviation::CotpDuplicateParameter { code };
                ctx.tolerate(deviation, Layer::Cotp, code_offset)?;
            }
            match code {
                PARAMETER_TPDU_SIZE => {
                    let &[exponent] = value else {
                        return Err(bad_length);
                    };
                    self.tpdu_size = Some(TpduSize::from_exponent(exponent).ok_or(bad_value)?);
                    if exponent > MAX_CLASS_0_EXPONENT {
                        ctx.tolerate(
                            Deviation::CotpTpduSizeNotClass0 { exponent },
                            Layer::Cotp,
                            value_offset,
                        )?;
                    }
                }
                PARAMETER_CALLING_TSEL => self.calling_tsel = Some(value),
                PARAMETER_CALLED_TSEL => self.called_tsel = Some(value),
                PARAMETER_PREFERRED_SIZE => {
                    if !(1..=4).contains(&value.len()) {
                        return Err(bad_length);
                    }
                    let units = value
                        .iter()
                        .fold(0_u32, |units, &octet| units << 8 | u32::from(octet));
                    if units == 0 {
                        return Err(bad_value);
                    }
                    let octets = units.checked_mul(PREFERRED_SIZE_UNIT).ok_or(bad_value)?;
                    self.preferred_max_tpdu_size = Some(octets);
                }
                // The other parameters that X.224 defines for a CR and a CC. Class 0 uses none.
                0x85..=0x89 | 0x8B | 0xC3..=0xC7 | 0xF2 => {
                    let class = self.class_options >> 4;
                    if tpdu_code == CODE_CC && class == 0 {
                        let deviation = Deviation::CotpParameterNotClass0 { code };
                        ctx.tolerate(deviation, Layer::Cotp, code_offset)?;
                    }
                }
                _ if tpdu_code == CODE_CR => {}
                _ => {
                    let deviation = Deviation::CotpUnknownParameter { code };
                    ctx.tolerate(deviation, Layer::Cotp, code_offset)?;
                }
            }
            rest = next;
        }
        Ok(())
    }

    /// Returns `true` if the decoder reads the parameter and it already has a value.
    const fn has_parameter(&self, code: u8) -> bool {
        match code {
            PARAMETER_TPDU_SIZE => self.tpdu_size.is_some(),
            PARAMETER_CALLING_TSEL => self.calling_tsel.is_some(),
            PARAMETER_CALLED_TSEL => self.called_tsel.is_some(),
            PARAMETER_PREFERRED_SIZE => self.preferred_max_tpdu_size.is_some(),
            _ => false,
        }
    }

    fn encode(&self, code: u8, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        w.all_or_none(|w| {
            w.prepend(self.user_data)?;
            let after_header = w.len();
            if let Some(octets) = self.preferred_max_tpdu_size {
                if octets == 0 || !octets.is_multiple_of(PREFERRED_SIZE_UNIT) {
                    return Err(EncodeError::InvalidValue);
                }
                let units = (octets / PREFERRED_SIZE_UNIT).to_be_bytes();
                let mut value = units.as_slice();
                while let [0, shorter @ ..] = value {
                    value = shorter;
                }
                encode_parameter(w, PARAMETER_PREFERRED_SIZE, value)?;
            }
            if let Some(selector) = self.called_tsel {
                encode_parameter(w, PARAMETER_CALLED_TSEL, selector)?;
            }
            if let Some(selector) = self.calling_tsel {
                encode_parameter(w, PARAMETER_CALLING_TSEL, selector)?;
            }
            if let Some(size) = self.tpdu_size {
                encode_parameter(w, PARAMETER_TPDU_SIZE, &[size.exponent()])?;
            }
            let [dst_high, dst_low] = self.dst_ref.to_be_bytes();
            let [src_high, src_low] = self.src_ref.to_be_bytes();
            w.prepend(&[
                code,
                dst_high,
                dst_low,
                src_high,
                src_low,
                self.class_options,
            ])?;
            match u8::try_from(w.len().saturating_sub(after_header)) {
                Ok(li @ 0..=MAX_LI) => w.prepend(&[li]),
                _ => Err(EncodeError::ValueTooLarge),
            }
        })
    }
}

/// Writes one parameter. After an error, a part of it can remain.
fn encode_parameter(w: &mut Writer<'_>, code: u8, value: &[u8]) -> Result<(), EncodeError> {
    let len = u8::try_from(value.len()).map_err(|_| EncodeError::ValueTooLarge)?;
    w.prepend(value)?;
    w.prepend(&[code, len])
}

impl Tpdu<'_> {
    /// Writes the TPDU in front of the octets that the writer holds.
    ///
    /// Use an empty writer: the octets that it already holds become the end of the same TPDU. To
    /// send those octets as data, call [`wrap_data`].
    ///
    /// This function does not apply the rules that [`decode`] has only in the strict mode.
    ///
    /// # Errors
    ///
    /// A call that returns an error adds no octets.
    ///
    /// - [`EncodeError::ValueTooLarge`] if the header has more than 255 octets with its length
    ///   indicator, if a selector has more than 255 octets, or if a sequence number is above 127.
    /// - [`EncodeError::InvalidValue`] if the preferred maximum size is zero, or if it is not a
    ///   multiple of 128.
    /// - [`EncodeError::BufferFull`] if the buffer does not have sufficient space.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::ConnectRequest(connect) => connect.encode(CODE_CR, w),
            Self::ConnectConfirm(connect) => connect.encode(CODE_CC, w),
            Self::Data(data) => {
                if data.sequence & EOT != 0 {
                    return Err(EncodeError::ValueTooLarge);
                }
                w.all_or_none(|w| {
                    w.prepend(data.payload)?;
                    w.prepend(&data_header(data.eot, data.sequence))
                })
            }
            Self::DisconnectRequest(disconnect) => {
                let [dst_high, dst_low] = disconnect.dst_ref.to_be_bytes();
                let [src_high, src_low] = disconnect.src_ref.to_be_bytes();
                w.prepend(&[
                    6,
                    CODE_DR,
                    dst_high,
                    dst_low,
                    src_high,
                    src_low,
                    disconnect.reason,
                ])
            }
        }
    }
}

/// Prepends a DT header to the octets that the writer holds.
///
/// All octets of the writer become the payload of one TPDU, with the sequence number zero. The
/// caller keeps the payload within the TPDU size of the connection. This function does not check
/// it.
///
/// # Errors
///
/// [`EncodeError::BufferFull`] if the buffer does not have space for the header. The call then adds
/// no octets.
pub fn wrap_data(w: &mut Writer<'_>, eot: bool) -> Result<(), EncodeError> {
    w.prepend(&data_header(eot, 0))
}

/// Returns the header of a DT. The sequence number is below 128.
const fn data_header(eot: bool, sequence: u8) -> [u8; 3] {
    [2, CODE_DT, if eot { sequence | EOT } else { sequence }]
}

/// Joins the payloads of data TPDUs into TSDUs. A TSDU is one message of the session layer.
///
/// Use one reassembler for each direction of a connection.
///
/// The buffer grows only for octets that arrived. It keeps its capacity, so that the next TSDU can
/// use the same memory. The capacity is at most the largest [`max_tsdu_len`](Limits::max_tsdu_len)
/// of the calls so far. To release the memory, drop the reassembler.
///
/// An error drops the full TSDU. If the TPDU that fails has no EOT mark, the reassembler goes into
/// a discard state: it drops each TPDU up to and including the next one with the EOT mark. In that
/// state, it is not idle. A caller that continues after an error therefore never gets octets of a
/// dropped TSDU, unless it calls [`reset`](Self::reset), which ends the state.
///
/// If a data TPDU does not get to the reassembler, call [`tpdu_lost`](Self::tpdu_lost) in its
/// place.
///
/// ```
/// use tase2::cotp::{Data, Reassembler};
/// use tase2::limits::Limits;
///
/// let limits = Limits::default();
/// let mut reassembler = Reassembler::new();
/// assert_eq!(reassembler.push(&Data::new(false, &[1, 2]), &limits)?, None);
/// assert_eq!(reassembler.push(&Data::new(true, &[3]), &limits)?, Some(&[1, 2, 3][..]));
/// # Ok::<(), tase2::error::DecodeError>(())
/// ```
#[derive(Default)]
pub struct Reassembler {
    /// The payloads of the TPDUs in the state `Joining`. In the other states, the octets are left
    /// from an earlier TSDU.
    buffer: Vec<u8>,
    state: State,
}

#[derive(Debug, Default, Clone, Copy)]
enum State {
    /// The next TPDU starts a TSDU.
    #[default]
    Idle,
    /// The buffer holds the start of a TSDU, from this number of TPDUs.
    Joining { fragments: u16 },
    /// The start of a TSDU was dropped. Its last TPDU did not arrive yet.
    Discarding,
}

impl Reassembler {
    /// Makes an idle reassembler. It allocates no memory.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buffer: Vec::new(),
            state: State::Idle,
        }
    }

    /// Adds one data TPDU. Returns the complete TSDU after a TPDU with the EOT mark, and `None`
    /// after each other TPDU.
    ///
    /// A TSDU in one TPDU is returned with no copy. A TPDU can have no payload, and a TSDU can have
    /// a length of zero. The function ignores [`Data::sequence`].
    ///
    /// In the discard state, the function drops the TPDU and returns `None`. It applies no limit. A
    /// TPDU with the EOT mark ends the state, and the reassembler is then idle.
    ///
    /// # Errors
    ///
    /// An error drops this TPDU and the ones before it. If this TPDU has the EOT mark, the
    /// reassembler is then idle. If not, it is in the discard state.
    ///
    /// The offset of an error is 0. If both errors of this list are possible, the first one
    /// applies.
    ///
    /// - [`DecodeErrorKind::FragmentLimit`] if the TSDU has more TPDUs than
    ///   [`Limits::max_tsdu_fragments`]. A TPDU with no payload counts.
    /// - [`DecodeErrorKind::SizeLimit`] if the TSDU is longer than [`Limits::max_tsdu_len`], or if
    ///   there is no memory for it.
    pub fn push<'s>(
        &'s mut self,
        data: &Data<'s>,
        limits: &Limits,
    ) -> Result<Option<&'s [u8]>, DecodeError> {
        // This state applies after each return except the last one.
        let next = if data.eot {
            State::Idle
        } else {
            State::Discarding
        };
        let fragments = match mem::replace(&mut self.state, next) {
            State::Idle => {
                self.buffer.clear();
                0
            }
            State::Joining { fragments } => fragments,
            State::Discarding => return Ok(None),
        };
        if fragments >= limits.max_tsdu_fragments {
            return Err(error(DecodeErrorKind::FragmentLimit, 0));
        }
        let over_size = error(DecodeErrorKind::SizeLimit, 0);
        let max_len = usize::try_from(limits.max_tsdu_len).unwrap_or(usize::MAX);
        let len = self.buffer.len().saturating_add(data.payload.len());
        if len > max_len {
            return Err(over_size);
        }
        if data.eot && fragments == 0 {
            return Ok(Some(data.payload));
        }
        append(&mut self.buffer, data.payload, max_len).map_err(|_| over_size)?;
        if data.eot {
            return Ok(Some(&self.buffer));
        }
        self.state = State::Joining {
            fragments: fragments.saturating_add(1),
        };
        Ok(None)
    }

    /// Tells the reassembler that a data TPDU is lost, or that its decoder rejected it.
    ///
    /// The function drops the TSDU in progress, because one of its parts is missing. `eot` is the
    /// EOT mark of the lost TPDU. With the mark, the reassembler is then idle. Without it, the
    /// reassembler is in the discard state. If the mark is not known, `false` is the safe value: it
    /// can drop one more TSDU, but the end of a dropped TSDU never comes out as a full one.
    pub fn tpdu_lost(&mut self, eot: bool) {
        self.state = if eot { State::Idle } else { State::Discarding };
    }

    /// Returns `true` if the next TPDU starts a new TSDU. It is `false` in the discard state.
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        matches!(self.state, State::Idle)
    }

    /// Returns the count of octets of the TSDU in progress, which can be zero. It is `None` if the
    /// next TPDU starts a new TSDU, and also in the discard state.
    #[cfg(feature = "cli")]
    pub(crate) const fn partial_len(&self) -> Option<usize> {
        match self.state {
            State::Joining { .. } => Some(self.buffer.len()),
            State::Idle | State::Discarding => None,
        }
    }

    /// Drops the TPDUs of a TSDU that is not complete, and ends the discard state. The buffer keeps
    /// its capacity.
    ///
    /// The next TPDU then starts a new TSDU, even if the peer sent it as a part of the dropped one.
    pub fn reset(&mut self) {
        self.state = State::Idle;
    }
}

/// Adds octets to a buffer. The capacity grows only for octets that arrived.
///
/// If the octets fit in `max_len`, the function does not make the capacity larger than `max_len`.
/// The caller examines that limit. An error adds no octets.
pub(crate) fn append(
    buffer: &mut Vec<u8>,
    octets: &[u8],
    max_len: usize,
) -> Result<(), TryReserveError> {
    let len = buffer.len().saturating_add(octets.len());
    let capacity = buffer.capacity();
    if len > capacity {
        // `try_reserve` can double the capacity past the limit.
        let target = capacity.saturating_mul(2).min(max_len).max(len);
        buffer.try_reserve_exact(target.saturating_sub(buffer.len()))?;
    }
    buffer.extend_from_slice(octets);
    Ok(())
}

/// Shows the state without the octets of the buffer.
impl fmt::Debug for Reassembler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reassembler")
            .field("state", &self.state)
            .field("capacity", &self.buffer.capacity())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use proptest::bool::weighted;
    use proptest::collection::vec;
    use proptest::option;
    use proptest::prelude::*;
    use proptest::sample::{Index, select};

    use super::*;
    use crate::dialect::Mode;
    use crate::testdata::{ACCEPT, CC, CONNECT, CR, DATA};

    type Decoder = fn(&[u8]) -> (Result<Tpdu<'_>, DecodeError>, Vec<Deviation>);

    fn decode_with(mode: Mode, input: &[u8]) -> (Result<Tpdu<'_>, DecodeError>, Vec<Deviation>) {
        let limits = Limits::default();
        let mut deviations = Vec::new();
        let result = decode(input, &mut DecodeCtx::new(mode, &limits, &mut deviations));
        (result, deviations)
    }

    fn strict(input: &[u8]) -> (Result<Tpdu<'_>, DecodeError>, Vec<Deviation>) {
        decode_with(Mode::Strict, input)
    }

    fn tolerant(input: &[u8]) -> (Result<Tpdu<'_>, DecodeError>, Vec<Deviation>) {
        decode_with(Mode::Tolerant, input)
    }

    fn cotp_error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
        DecodeError {
            kind,
            layer: Layer::Cotp,
            offset,
        }
    }

    /// Returns a CR or a CC with these parameters. The first parameter is at offset 7.
    fn connection(code: u8, parameters: &[u8]) -> Vec<u8> {
        let li = u8::try_from(parameters.len().checked_add(6).unwrap()).unwrap();
        [&[li, code, 0, 1, 0, 2, 0], parameters].concat()
    }

    fn confirm(parameters: &[u8]) -> Vec<u8> {
        connection(0xD0, parameters)
    }

    /// Returns the DT header plus the payload.
    fn data(payload: &[u8]) -> Vec<u8> {
        [&[0x02, 0xF0, 0x80], payload].concat()
    }

    /// Returns the octets that `encode` writes to an empty writer.
    fn encoded(tpdu: &Tpdu<'_>) -> Result<Vec<u8>, EncodeError> {
        let mut buf = [0xEE; 1024];
        let mut w = Writer::new(&mut buf);
        tpdu.encode(&mut w)?;
        Ok(w.as_bytes().to_vec())
    }

    #[test]
    fn decodes_the_connect_exchange_of_the_capture() {
        let Tpdu::ConnectRequest(cr) = strict(CR).0.unwrap() else {
            panic!("not a CR")
        };
        assert_eq!((cr.dst_ref, cr.src_ref, cr.class_options), (0, 0xB001, 0));
        assert_eq!(cr.tpdu_size.map(TpduSize::octets), Some(1024));
        assert_eq!(
            (cr.calling_tsel, cr.called_tsel),
            (Some(&[0x00, 0x01][..]), Some(&[0x00, 0x02][..]))
        );
        let Tpdu::ConnectConfirm(cc) = strict(CC).0.unwrap() else {
            panic!("not a CC")
        };
        assert_eq!(
            (cc.dst_ref, cc.src_ref, cc.tpdu_size.map(TpduSize::exponent)),
            (0xB001, 0x1802, Some(0x0A))
        );
        assert_eq!((cc.calling_tsel, cc.called_tsel), (None, None));
    }

    #[test]
    fn decodes_data_and_disconnect() {
        assert_eq!(
            strict(&[0x02, 0xF0, 0x80, 0xAA, 0xBB]).0.unwrap(),
            Tpdu::Data(Data {
                eot: true,
                sequence: 0,
                payload: &[0xAA, 0xBB]
            })
        );
        assert_eq!(
            strict(&[0x02, 0xF0, 0x00, 0xAA]).0.unwrap(),
            Tpdu::Data(Data {
                eot: false,
                sequence: 0,
                payload: &[0xAA]
            })
        );
        assert_eq!(
            strict(&[0x06, 0x80, 0x00, 0x01, 0x00, 0x02, 0x03])
                .0
                .unwrap(),
            Tpdu::DisconnectRequest(Disconnect {
                dst_ref: 1,
                src_ref: 2,
                reason: 3
            })
        );
    }

    #[test]
    fn applies_the_two_modes() {
        let with_user_data = [0x06, 0xD0, 0, 1, 0, 2, 0, 0xAA]; // one octet after the header
        assert_eq!(
            strict(&with_user_data).0.unwrap_err().kind,
            DecodeErrorKind::Rejected(Deviation::CotpUserDataInConnect)
        );
        assert_eq!(
            strict(&[0x09, 0xD0, 0, 1, 0, 2, 0, 0xC0, 0x01])
                .0
                .unwrap_err()
                .kind,
            DecodeErrorKind::Truncated
        ); // LI passes the end
        let cc_8192 = [0x09, 0xD0, 0, 1, 0, 2, 0, 0xC0, 0x01, 0x0D];
        assert_eq!(
            strict(&cc_8192).0.unwrap_err().kind,
            DecodeErrorKind::Rejected(Deviation::CotpTpduSizeNotClass0 { exponent: 13 })
        );
        let (result, deviations) = tolerant(&cc_8192);
        assert!(result.is_ok());
        assert_eq!(
            deviations,
            vec![Deviation::CotpTpduSizeNotClass0 { exponent: 13 }]
        );
        assert_eq!(
            strict(&[0x09, 0xD0, 0, 1, 0, 2, 0, 0xC0, 0x01, 0x0E])
                .0
                .unwrap_err()
                .kind,
            DecodeErrorKind::InvalidValue
        );
        assert!(
            strict(&[0x09, 0xE0, 0, 1, 0, 2, 0, 0x99, 0x01, 0x00])
                .0
                .is_ok()
        ); // unknown parameter, skipped
        assert_eq!(
            strict(&[0x02, 0x70, 0x80]).0.unwrap_err().kind,
            DecodeErrorKind::UnknownPdu
        );
        assert_eq!(
            strict(&[0xFF, 0xE0, 0x00]).0.unwrap_err().kind,
            DecodeErrorKind::Truncated
        );
        assert_eq!(strict(&[]).0.unwrap_err().kind, DecodeErrorKind::Truncated);
    }

    #[test]
    fn encoding_gives_the_bytes_of_the_capture() {
        for vector in [CR, CC] {
            let tpdu = strict(vector).0.unwrap();
            let mut buf = [0u8; 64];
            let mut w = Writer::new(&mut buf);
            tpdu.encode(&mut w).unwrap();
            assert_eq!(w.as_bytes(), vector);
        }
    }

    #[test]
    fn a_header_that_is_not_complete_is_truncated() {
        let disconnect = &[0x06, 0x80, 0, 1, 0, 2, 3][..];
        for input in [CR, CC, &data(&[]), disconnect] {
            for cut in 0..input.len() {
                for decoder in [strict, tolerant] {
                    assert_eq!(
                        decoder(&input[..cut]),
                        (Err(cotp_error(DecodeErrorKind::Truncated, 0)), vec![]),
                        "{input:02X?}, {cut}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_length_indicator_out_of_its_range_is_an_error() {
        let truncated = cotp_error(DecodeErrorKind::Truncated, 0);
        let length = cotp_error(DecodeErrorKind::InvalidLength, 0);
        let li_255 = [vec![0xFF, 0xE0], vec![0; 254]].concat();
        let cases: [(&[u8], _); 11] = [
            (&li_255[..255], truncated),
            (&li_255, length),
            (&[0x00], length),
            (&[0x00, 0xF0, 0x80], length),
            (&[0x05, 0xE0, 0, 0, 0, 1, 0], length),
            (&[0x05, 0xD0, 0, 1, 0, 2, 0], length),
            (&[0x05, 0x80, 0, 1, 0, 2, 0], length),
            (&[0x01, 0xE0, 0, 0, 0, 1, 0], length),
            (&[0x01, 0xF0, 0x80], length),
            (&[0x03, 0xF0, 0x80, 0xAA], length),
            (&[0x06, 0xF0, 0x80, 0, 0, 0, 0], length),
        ];
        for (input, error) in cases {
            for decoder in [strict, tolerant] {
                assert_eq!(decoder(input), (Err(error), vec![]), "{input:02X?}");
            }
        }
    }

    #[test]
    fn the_longest_header_has_a_length_indicator_of_254() {
        let input = confirm(&[vec![0xC2, 246], vec![0; 246]].concat());
        assert_eq!(input[0], 254);
        let mut expected = Connect::new(1, 2);
        expected.called_tsel = Some(&[0; 246]);
        for decoder in [strict, tolerant] {
            assert_eq!(
                decoder(&input),
                (Ok(Tpdu::ConnectConfirm(expected)), vec![])
            );
        }
    }

    #[test]
    fn the_code_is_the_full_octet() {
        for code in 0..=u8::MAX {
            if matches!(code, 0xE0 | 0xD0 | 0xF0 | 0x80) {
                continue;
            }
            for input in [&[0x01, code][..], &[0x06, code, 0, 1, 0, 2, 0]] {
                for decoder in [strict, tolerant] {
                    assert_eq!(
                        decoder(input),
                        (Err(cotp_error(DecodeErrorKind::UnknownPdu, 1)), vec![]),
                        "{input:02X?}"
                    );
                }
            }
        }
    }

    #[test]
    fn each_parameter_error_comes_with_the_octet_that_causes_it() {
        let length = |offset| cotp_error(DecodeErrorKind::InvalidLength, offset);
        let value = |offset| cotp_error(DecodeErrorKind::InvalidValue, offset);
        let cases: [(&[u8], _); 21] = [
            // No length octet.
            (&[0xC1], length(7)),
            (&[0x99], length(7)),
            (&[0xC2, 0x00, 0xC1], length(9)),
            // The value passes the end of the header.
            (&[0xC1, 0x03, 0x00, 0x01], length(8)),
            (&[0x99, 0x01], length(8)),
            (&[0xC1, 0x01, 0x00, 0xC2, 0xFF, 0x00], length(11)),
            // The length does not agree with the code.
            (&[0xC0, 0x00], length(8)),
            (&[0xC0, 0x02, 0x0A, 0x0A], length(8)),
            (&[0xF0, 0x00], length(8)),
            (&[0xF0, 0x05, 0, 0, 0, 0, 1], length(8)),
            // The value is out of its range.
            (&[0xC0, 0x01, 0x06], value(9)),
            (&[0xC0, 0x01, 0x0E], value(9)),
            (&[0xF0, 0x04, 0x02, 0x00, 0x00, 0x00], value(9)),
            (&[0xF0, 0x04, 0xFF, 0xFF, 0xFF, 0xFF], value(9)),
            (&[0xF0, 0x01, 0x00], value(9)),
            (&[0xF0, 0x04, 0x00, 0x00, 0x00, 0x00], value(9)),
            // The first one of two equal codes.
            (&[0xC0, 0x01, 0x0E, 0xC0, 0x01, 0x0A], value(9)),
            (&[0xC0, 0x00, 0xC0, 0x01, 0x0A], length(8)),
            (&[0xF0, 0x01, 0x00, 0xF0, 0x01, 0x08], value(9)),
            // The second one of two equal codes. The error comes before a report of the repeat.
            (&[0xC1, 0x00, 0xC1, 0x05], length(10)),
            (&[0xC1, 0x00, 0xC1], length(9)),
        ];
        for (parameters, error) in cases {
            for (code, decoder) in [
                (0xE0, strict as Decoder),
                (0xE0, tolerant),
                (0xD0, strict),
                (0xD0, tolerant),
            ] {
                let input = connection(code, parameters);
                assert_eq!(decoder(&input), (Err(error), vec![]), "{input:02X?}");
                // The octets after the header are not a part of the last parameter.
                let input = [input, vec![0; 300]].concat();
                assert_eq!(decoder(&input), (Err(error), vec![]), "{input:02X?}");
            }
        }
    }

    #[test]
    fn a_repeated_parameter_is_a_deviation_and_the_last_value_applies() {
        let duplicate = |code| Deviation::CotpDuplicateParameter { code };
        let rejected =
            |code, offset| cotp_error(DecodeErrorKind::Rejected(duplicate(code)), offset);

        let input = [
            0x0C, 0xE0, 0, 0, 0, 1, 0, 0xC0, 0x01, 0x0A, 0xC0, 0x01, 0x0B,
        ];
        assert_eq!(strict(&input), (Err(rejected(0xC0, 10)), vec![]));
        let mut expected = Connect::new(0, 1);
        expected.tpdu_size = TpduSize::from_exponent(11);
        assert_eq!(
            tolerant(&input),
            (Ok(Tpdu::ConnectRequest(expected)), vec![duplicate(0xC0)])
        );

        let empty = Connect::new(1, 2);
        let cases: [(&[u8], usize, Connect<'_>); 5] = [
            (
                &[0xC0, 0x01, 0x0B, 0xC0, 0x01, 0x07],
                10,
                Connect {
                    tpdu_size: TpduSize::from_exponent(7),
                    ..empty
                },
            ),
            (
                &[0xC1, 0x02, 0xAA, 0xAB, 0xC1, 0x01, 0xBB],
                11,
                Connect {
                    calling_tsel: Some(&[0xBB]),
                    ..empty
                },
            ),
            (
                &[0xC2, 0x01, 0xAA, 0xC1, 0x00, 0xC2, 0x00],
                12,
                Connect {
                    calling_tsel: Some(&[]),
                    called_tsel: Some(&[]),
                    ..empty
                },
            ),
            (
                &[0xF0, 0x01, 0x08, 0xF0, 0x02, 0x00, 0x01],
                10,
                Connect {
                    preferred_max_tpdu_size: Some(128),
                    ..empty
                },
            ),
            // The second value is equal to the first one.
            (
                &[0xC1, 0x01, 0xAA, 0xC1, 0x01, 0xAA],
                10,
                Connect {
                    calling_tsel: Some(&[0xAA]),
                    ..empty
                },
            ),
        ];
        for (parameters, offset, connect) in cases {
            for (code, expected) in [
                (0xE0, Tpdu::ConnectRequest(connect)),
                (0xD0, Tpdu::ConnectConfirm(connect)),
            ] {
                let input = connection(code, parameters);
                let parameter = parameters[0];
                assert_eq!(
                    strict(&input),
                    (Err(rejected(parameter, offset)), vec![]),
                    "{input:02X?}"
                );
                assert_eq!(
                    tolerant(&input),
                    (Ok(expected), vec![duplicate(parameter)]),
                    "{input:02X?}"
                );
            }
        }
    }

    #[test]
    fn each_later_value_of_a_repeated_parameter_is_examined() {
        let duplicate = Deviation::CotpDuplicateParameter { code: 0xC0 };
        assert_eq!(
            tolerant(&confirm(&[0xC0, 0x01, 0x0A, 0xC0, 0x01, 0x0E])),
            (
                Err(cotp_error(DecodeErrorKind::InvalidValue, 12)),
                vec![duplicate]
            )
        );
        let mut expected = Connect::new(1, 2);
        expected.tpdu_size = TpduSize::from_exponent(12);
        assert_eq!(
            tolerant(&confirm(&[
                0xC0, 0x01, 0x0A, 0xC0, 0x01, 0x0B, 0xC0, 0x01, 0x0C
            ])),
            (
                Ok(Tpdu::ConnectConfirm(expected)),
                vec![
                    duplicate,
                    duplicate,
                    Deviation::CotpTpduSizeNotClass0 { exponent: 12 }
                ]
            )
        );
    }

    #[test]
    fn an_unknown_parameter_is_a_deviation_only_in_a_connect_confirm() {
        // X.224 defines these parameters, and it does not use them in class 0.
        let not_class_0 = [
            0x85, 0x86, 0x87, 0x88, 0x89, 0x8B, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xF2,
        ];
        let mut connect = Connect::new(1, 2);
        connect.calling_tsel = Some(&[0x07]);
        connect.called_tsel = Some(&[]);
        for code in 0..=u8::MAX {
            if matches!(code, 0xC0 | 0xC1 | 0xC2 | 0xF0) {
                continue;
            }
            // The parameter occurs between two known ones. Its offset is 9.
            let parameters = [0xC2, 0x00, code, 0x02, 0xC1, 0x05, 0xC1, 0x01, 0x07];
            let request = connection(0xE0, &parameters);
            for decoder in [strict, tolerant] {
                assert_eq!(
                    decoder(&request),
                    (Ok(Tpdu::ConnectRequest(connect)), vec![]),
                    "{code:02X}"
                );
            }
            let confirm = connection(0xD0, &parameters);
            let expected = Ok(Tpdu::ConnectConfirm(connect));
            let deviation = if not_class_0.contains(&code) {
                Deviation::CotpParameterNotClass0 { code }
            } else {
                Deviation::CotpUnknownParameter { code }
            };
            let error = cotp_error(DecodeErrorKind::Rejected(deviation), 9);
            assert_eq!(strict(&confirm), (Err(error), vec![]), "{code:02X}");
            assert_eq!(
                tolerant(&confirm),
                (expected, vec![deviation]),
                "{code:02X}"
            );
        }
    }

    #[test]
    fn a_parameter_that_class_0_does_not_use_is_a_deviation_only_in_class_0() {
        let deviation = Deviation::CotpParameterNotClass0 { code: 0x87 };
        // The parameter occurs two times, and the decoder reports each one.
        let mut input = confirm(&[0x87, 0x02, 0x00, 0x01, 0x87, 0x00]);
        for class_options in 0..=u8::MAX {
            input[6] = class_options;
            let mut connect = Connect::new(1, 2);
            connect.class_options = class_options;
            let expected = Ok(Tpdu::ConnectConfirm(connect));
            // The class is in the upper four bits, and the options are in the lower four.
            if class_options < 0x10 {
                let error = cotp_error(DecodeErrorKind::Rejected(deviation), 7);
                assert_eq!(strict(&input), (Err(error), vec![]), "{class_options:02X}");
                assert_eq!(
                    tolerant(&input),
                    (expected, vec![deviation, deviation]),
                    "{class_options:02X}"
                );
            } else {
                assert_eq!(strict(&input), (expected, vec![]), "{class_options:02X}");
                assert_eq!(tolerant(&input), (expected, vec![]), "{class_options:02X}");
            }
        }
        // A parameter that passes the end of the header is an error, and not a deviation.
        let error = cotp_error(DecodeErrorKind::InvalidLength, 8);
        for decoder in [strict, tolerant] {
            assert_eq!(decoder(&confirm(&[0x87, 0x01])), (Err(error), vec![]));
        }
    }

    #[test]
    fn decodes_each_known_parameter_and_skips_the_others() {
        let input = [
            0x1B, 0xE0, 0x00, 0x00, 0xB0, 0x01,
            0x40, // LI, code, references, class and options
            0xC2, 0x03, 0x01, 0x02, 0x03, // called selector
            0xF0, 0x02, 0x01, 0xFF, // preferred maximum size
            0x99, 0x03, 0xC1, 0x01, 0x07, // unknown, with a value that looks like a parameter
            0xC1, 0x00, // calling selector
            0x99, 0x00, // unknown
            0xC0, 0x01, 0x0B, // size
        ];
        let expected = Tpdu::ConnectRequest(Connect {
            dst_ref: 0,
            src_ref: 0xB001,
            class_options: 0x40,
            tpdu_size: TpduSize::from_exponent(11),
            preferred_max_tpdu_size: Some(65_408),
            calling_tsel: Some(&[]),
            called_tsel: Some(&[1, 2, 3]),
            user_data: &[],
        });
        for decoder in [strict, tolerant] {
            assert_eq!(decoder(&input), (Ok(expected), vec![]));
        }
    }

    #[test]
    fn the_preferred_size_counts_units_of_128_octets() {
        let cases: [(&[u8], u32); 6] = [
            (&[0x01], 128),
            (&[0x08], 1_024),
            (&[0x01, 0x00], 32_768),
            (&[0x01, 0x00, 0x00], 8_388_608),
            (&[0x00, 0x00, 0x00, 0x08], 1_024),
            (&[0x01, 0xFF, 0xFF, 0xFF], 4_294_967_168),
        ];
        for (value, octets) in cases {
            let len = u8::try_from(value.len()).unwrap();
            let input = confirm(&[&[0xF0, len], value].concat());
            let mut expected = Connect::new(1, 2);
            expected.preferred_max_tpdu_size = Some(octets);
            for decoder in [strict, tolerant] {
                assert_eq!(
                    decoder(&input),
                    (Ok(Tpdu::ConnectConfirm(expected)), vec![]),
                    "{value:02X?}"
                );
            }
        }
    }

    #[test]
    fn a_size_above_2048_is_a_deviation() {
        for (exponent, octets) in (7..=13).zip([128, 256, 512, 1_024, 2_048, 4_096, 8_192]) {
            let input = confirm(&[0xC0, 0x01, exponent]);
            let size = TpduSize::from_exponent(exponent).unwrap();
            assert_eq!((size.exponent(), size.octets()), (exponent, octets));

            let mut expected = Connect::new(1, 2);
            expected.tpdu_size = Some(size);
            let expected = Tpdu::ConnectConfirm(expected);
            if exponent <= 11 {
                assert_eq!(strict(&input), (Ok(expected), vec![]));
                assert_eq!(tolerant(&input), (Ok(expected), vec![]));
            } else {
                let deviation = Deviation::CotpTpduSizeNotClass0 { exponent };
                let error = cotp_error(DecodeErrorKind::Rejected(deviation), 9);
                assert_eq!(strict(&input), (Err(error), vec![]));
                assert_eq!(tolerant(&input), (Ok(expected), vec![deviation]));
            }
        }
        for exponent in [0, 6, 14, u8::MAX] {
            assert_eq!(TpduSize::from_exponent(exponent), None);
        }
        let sizes = [7, 10, 13].map(|exponent| TpduSize::from_exponent(exponent).unwrap());
        assert_eq!(sizes.into_iter().min(), Some(sizes[0]));
    }

    #[test]
    fn user_data_in_a_connection_pdu_is_a_deviation() {
        let parameters = [0xC1, 0x01, 0x07];
        let deviation = Deviation::CotpUserDataInConnect;
        let mut expected = Connect::new(1, 2);
        expected.calling_tsel = Some(&[0x07]);
        expected.user_data = &[0xAA, 0xBB];
        for (code, expected) in [
            (0xD0, Tpdu::ConnectConfirm(expected)),
            (0xE0, Tpdu::ConnectRequest(expected)),
        ] {
            let mut input = [confirm(&parameters), vec![0xAA, 0xBB]].concat();
            input[1] = code;
            let error = cotp_error(DecodeErrorKind::Rejected(deviation), 10);
            assert_eq!(strict(&input), (Err(error), vec![]));
            assert_eq!(tolerant(&input), (Ok(expected), vec![deviation]));
            assert_eq!(encoded(&expected), Ok(input));
        }
    }

    #[test]
    fn a_sequence_number_in_a_data_pdu_is_a_deviation() {
        let deviation = Deviation::CotpDataSequenceNonZero;
        let error = cotp_error(DecodeErrorKind::Rejected(deviation), 2);
        for (octet, eot, sequence) in [
            (0x01, false, 1),
            (0x7F, false, 127),
            (0x81, true, 1),
            (0xC0, true, 64),
            (0xFF, true, 127),
        ] {
            let input = [0x02, 0xF0, octet, 0xAA];
            let expected = Tpdu::Data(Data {
                eot,
                sequence,
                payload: &[0xAA],
            });
            assert_eq!(strict(&input), (Err(error), vec![]), "{octet:02X}");
            assert_eq!(
                tolerant(&input),
                (Ok(expected), vec![deviation]),
                "{octet:02X}"
            );
            assert_eq!(encoded(&expected).unwrap(), input);
        }
    }

    #[test]
    fn a_data_pdu_can_have_no_payload() {
        for decoder in [strict, tolerant] {
            assert_eq!(
                decoder(&[0x02, 0xF0, 0x80]),
                (Ok(Tpdu::Data(Data::new(true, &[]))), vec![])
            );
        }
    }

    #[test]
    fn a_disconnect_request_ignores_the_octets_after_the_reason() {
        let expected = Tpdu::DisconnectRequest(Disconnect::new(0x0102, 0x0304, 0x85));
        let cases: [&[u8]; 4] = [
            &[0x06, 0x80, 1, 2, 3, 4, 0x85],
            &[0x06, 0x80, 1, 2, 3, 4, 0x85, 0xAA, 0xBB],
            &[0x09, 0x80, 1, 2, 3, 4, 0x85, 0xE0, 0x01, 0xCC],
            // The variable part is not a series of parameters.
            &[0x08, 0x80, 1, 2, 3, 4, 0x85, 0xE0, 0xFF, 0xAA],
        ];
        for input in cases {
            for decoder in [strict, tolerant] {
                assert_eq!(decoder(input), (Ok(expected), vec![]), "{input:02X?}");
            }
        }
        assert_eq!(encoded(&expected).unwrap(), cases[0]);
    }

    #[test]
    fn encode_writes_the_parameters_in_their_order() {
        let mut connect = Connect::new(0x0102, 0x0304);
        connect.class_options = 0x05;
        connect.preferred_max_tpdu_size = Some(65_408);
        connect.called_tsel = Some(&[0xBB, 0xBC]);
        connect.calling_tsel = Some(&[]);
        connect.tpdu_size = TpduSize::from_exponent(7);
        let parameters = [
            0xC0, 0x01, 0x07, 0xC1, 0x00, 0xC2, 0x02, 0xBB, 0xBC, 0xF0, 0x02, 0x01, 0xFF,
        ];
        for (code, tpdu) in [
            (0xE0, Tpdu::ConnectRequest(connect)),
            (0xD0, Tpdu::ConnectConfirm(connect)),
        ] {
            let header = [0x13, code, 0x01, 0x02, 0x03, 0x04, 0x05];
            assert_eq!(encoded(&tpdu).unwrap(), [&header[..], &parameters].concat());
        }
    }

    #[test]
    fn encode_writes_the_preferred_size_in_its_shortest_form() {
        let mut connect = Connect::new(1, 2);
        let cases: [(u32, &[u8]); 7] = [
            (128, &[0x01]),
            (32_640, &[0xFF]),
            (32_768, &[0x01, 0x00]),
            (8_388_480, &[0xFF, 0xFF]),
            (8_388_608, &[0x01, 0x00, 0x00]),
            (2_147_483_648, &[0x01, 0x00, 0x00, 0x00]),
            (4_294_967_168, &[0x01, 0xFF, 0xFF, 0xFF]),
        ];
        for (octets, value) in cases {
            connect.preferred_max_tpdu_size = Some(octets);
            let len = u8::try_from(value.len()).unwrap();
            assert_eq!(
                encoded(&Tpdu::ConnectConfirm(connect)).unwrap(),
                confirm(&[&[0xF0, len], value].concat()),
                "{octets}"
            );
        }
        for octets in [0, 1, 64, 127, 129, u32::MAX] {
            connect.preferred_max_tpdu_size = Some(octets);
            assert_eq!(
                encoded(&Tpdu::ConnectConfirm(connect)),
                Err(EncodeError::InvalidValue),
                "{octets}"
            );
        }
    }

    #[test]
    fn a_header_that_does_not_fit_in_the_length_indicator_is_too_large() {
        let octets = [0xAA; 300];
        // Each row has the lengths of the two selectors. The LI counts 10 more octets.
        for (calling, called, fits) in [
            (244, 0, true),
            (0, 244, true),
            (122, 122, true),
            (245, 0, false),
            (0, 245, false),
            (122, 123, false),
            (246, 0, false),
            (255, 0, false),
            (256, 0, false),
            (0, 256, false),
            (300, 300, false),
        ] {
            let mut connect = Connect::new(1, 2);
            connect.calling_tsel = Some(&octets[..calling]);
            connect.called_tsel = Some(&octets[..called]);
            // The user data is not a part of the header.
            connect.user_data = &octets;
            for tpdu in [Tpdu::ConnectRequest(connect), Tpdu::ConnectConfirm(connect)] {
                let result = encoded(&tpdu);
                if fits {
                    let input = result.unwrap();
                    assert_eq!(input[0], 254);
                    assert_eq!(tolerant(&input).0, Ok(tpdu));
                } else {
                    assert_eq!(
                        result,
                        Err(EncodeError::ValueTooLarge),
                        "{calling}, {called}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_sequence_number_above_127_is_too_large() {
        for sequence in [128, u8::MAX] {
            for eot in [false, true] {
                let mut data = Data::new(eot, &[0xAA]);
                data.sequence = sequence;
                assert_eq!(
                    encoded(&Tpdu::Data(data)),
                    Err(EncodeError::ValueTooLarge),
                    "{sequence}"
                );
            }
        }
    }

    #[test]
    fn encode_writes_all_octets_or_none() {
        let mut connect = Connect::new(1, 2);
        connect.tpdu_size = TpduSize::from_exponent(10);
        connect.calling_tsel = Some(&[1, 2]);
        connect.called_tsel = Some(&[3, 4]);
        connect.preferred_max_tpdu_size = Some(65_408);
        connect.user_data = &[5, 6];
        let before = [0xAA, 0xBB];
        for tpdu in [
            Tpdu::ConnectRequest(connect),
            Tpdu::ConnectConfirm(connect),
            Tpdu::Data(Data::new(true, &[7, 8])),
            Tpdu::DisconnectRequest(Disconnect::new(1, 2, 3)),
        ] {
            let octets = encoded(&tpdu).unwrap();
            for free in 0..=octets.len() {
                let mut buf = vec![0; before.len() + free];
                let mut w = Writer::new(&mut buf);
                w.prepend(&before).unwrap();
                let result = tpdu.encode(&mut w);
                if free < octets.len() {
                    assert_eq!(result, Err(EncodeError::BufferFull), "{tpdu:?}, {free}");
                    assert_eq!((w.as_bytes(), w.len()), (&before[..], 2));
                } else {
                    assert_eq!(result, Ok(()));
                    assert_eq!(w.as_bytes(), [&octets[..], &before].concat());
                }
            }
        }
    }

    #[test]
    fn a_value_that_encode_rejects_adds_no_octets() {
        let long = [0; 256];
        let mut size = Connect::new(1, 2);
        size.preferred_max_tpdu_size = Some(129);
        size.user_data = &[5, 6];
        let mut selector = Connect::new(1, 2);
        selector.calling_tsel = Some(&long);
        selector.called_tsel = Some(&[1]);
        let mut header = Connect::new(1, 2);
        header.called_tsel = Some(&long[..250]);
        let mut sequence = Data::new(true, &[1]);
        sequence.sequence = 128;
        for (tpdu, error) in [
            (Tpdu::ConnectRequest(size), EncodeError::InvalidValue),
            (Tpdu::ConnectRequest(selector), EncodeError::ValueTooLarge),
            (Tpdu::ConnectRequest(header), EncodeError::ValueTooLarge),
            (Tpdu::Data(sequence), EncodeError::ValueTooLarge),
        ] {
            let mut buf = [0; 600];
            let mut w = Writer::new(&mut buf);
            w.prepend(&[0xAA, 0xBB]).unwrap();
            assert_eq!(tpdu.encode(&mut w), Err(error), "{tpdu:?}");
            assert_eq!((w.as_bytes(), w.len()), (&[0xAA, 0xBB][..], 2));
        }
    }

    #[test]
    fn wrap_data_prepends_the_header() {
        for (eot, header) in [(true, [0x02, 0xF0, 0x80]), (false, [0x02, 0xF0, 0x00])] {
            for free in 0..=header.len() {
                let mut buf = vec![0; DATA.len() + free];
                let mut w = Writer::new(&mut buf);
                w.prepend(DATA).unwrap();
                let result = wrap_data(&mut w, eot);
                if free < header.len() {
                    assert_eq!(result, Err(EncodeError::BufferFull), "{free}");
                    assert_eq!((w.as_bytes(), w.len()), (DATA, DATA.len()));
                } else {
                    assert_eq!(result, Ok(()));
                    assert_eq!(w.as_bytes(), [&header, DATA].concat());
                }
            }
        }
    }

    /// The payloads of the TPDUs of one TSDU.
    type Parts<'a> = &'a [&'a [u8]];

    fn tsdu_limits(max_tsdu_len: u32, max_tsdu_fragments: u16) -> Limits {
        Limits {
            max_tsdu_len,
            max_tsdu_fragments,
            ..Limits::default()
        }
    }

    /// Pushes the parts as the TPDUs of one TSDU within the default limits, and returns the TSDU.
    fn join(r: &mut Reassembler, parts: Parts<'_>) -> Vec<u8> {
        let limits = Limits::default();
        let (last, first) = parts.split_last().unwrap();
        for part in first {
            assert_eq!(r.push(&Data::new(false, part), &limits), Ok(None));
            assert!(!r.is_idle());
        }
        let tsdu = r.push(&Data::new(true, last), &limits);
        let tsdu = tsdu.unwrap().unwrap().to_vec();
        assert!(r.is_idle());
        tsdu
    }

    #[test]
    fn a_single_tpdu_is_returned_with_no_copy() {
        let mut r = Reassembler::new();
        let payload = [1u8, 2, 3];
        let out = r
            .push(
                &Data {
                    eot: true,
                    sequence: 0,
                    payload: &payload,
                },
                &Limits::default(),
            )
            .unwrap()
            .unwrap();
        assert!(core::ptr::eq(out.as_ptr(), payload.as_ptr()));
        assert!(r.is_idle());
        assert_eq!(r.buffer.capacity(), 0);
    }

    #[test]
    fn joins_an_accept_that_is_split_at_24_octets() {
        let accept = ACCEPT;
        let (first, second) = (&accept[..24], &accept[24..]);
        let mut r = Reassembler::new();
        assert_eq!(
            r.push(
                &Data {
                    eot: false,
                    sequence: 0,
                    payload: first
                },
                &Limits::default()
            )
            .unwrap(),
            None
        );
        assert!(!r.is_idle());
        assert_eq!(
            r.push(
                &Data {
                    eot: true,
                    sequence: 0,
                    payload: second
                },
                &Limits::default()
            )
            .unwrap(),
            Some(accept)
        );
        assert!(r.is_idle());
    }

    #[test]
    fn enforces_the_two_limits() {
        let limits = Limits {
            max_tsdu_len: 4,
            max_tsdu_fragments: 2,
            ..Limits::default()
        };
        let mut r = Reassembler::new();
        let part = Data {
            eot: false,
            sequence: 0,
            payload: &[0u8; 3],
        };
        assert!(r.push(&part, &limits).is_ok());
        assert_eq!(
            r.push(&part, &limits).unwrap_err().kind,
            DecodeErrorKind::SizeLimit
        );
        r.reset();
        let small = Data {
            eot: false,
            sequence: 0,
            payload: &[0u8; 1],
        };
        assert!(r.push(&small, &limits).is_ok());
        assert!(r.push(&small, &limits).is_ok());
        assert_eq!(
            r.push(&small, &limits).unwrap_err().kind,
            DecodeErrorKind::FragmentLimit
        );
    }

    #[test]
    fn a_tsdu_can_reach_each_limit_and_not_pass_it() {
        let size = Some(DecodeErrorKind::SizeLimit);
        let count = Some(DecodeErrorKind::FragmentLimit);
        // Each row has the two limits, the parts, and the error of the last part.
        let cases: [(u32, u16, Parts<'_>, _); 12] = [
            // One TPDU.
            (6, 3, &[&[1, 2, 3, 4, 5, 6]], None),
            (6, 3, &[&[1, 2, 3, 4, 5, 6, 7]], size),
            (6, 1, &[&[1]], None),
            (6, 0, &[&[1]], count),
            (0, 1, &[&[]], None),
            (0, 1, &[&[1]], size),
            // More than one TPDU.
            (6, 3, &[&[1, 2, 3], &[4, 5, 6]], None),
            (6, 3, &[&[1, 2, 3], &[4, 5, 6, 7]], size),
            (6, 3, &[&[1], &[2], &[3]], None),
            (6, 3, &[&[1], &[2], &[3], &[4]], count),
            // A TPDU with no payload is a fragment.
            (6, 3, &[&[], &[], &[]], None),
            (6, 3, &[&[], &[], &[], &[]], count),
        ];
        for (max_len, max_fragments, parts, error) in cases {
            let limits = tsdu_limits(max_len, max_fragments);
            let (last, first) = parts.split_last().unwrap();
            let tsdu = parts.concat();
            for eot in [false, true] {
                let mut r = Reassembler::new();
                for part in first {
                    assert_eq!(r.push(&Data::new(false, part), &limits), Ok(None));
                }
                let expected = match error {
                    Some(kind) => Err(cotp_error(kind, 0)),
                    None => Ok(eot.then_some(&tsdu[..])),
                };
                assert_eq!(
                    r.push(&Data::new(eot, last), &limits),
                    expected,
                    "{parts:?}, {eot}"
                );
                assert_eq!(r.is_idle(), eot, "{parts:?}, {eot}");
            }
        }
    }

    #[test]
    fn the_largest_fragment_limit_applies() {
        let limits = tsdu_limits(1, u16::MAX);
        let mut r = Reassembler::new();
        for _ in 0..u16::MAX {
            assert_eq!(r.push(&Data::new(false, &[]), &limits), Ok(None));
        }
        assert_eq!(
            r.push(&Data::new(false, &[]), &limits),
            Err(cotp_error(DecodeErrorKind::FragmentLimit, 0))
        );
    }

    #[test]
    fn a_tpdu_with_no_payload_is_a_part_of_a_tsdu() {
        let mut r = Reassembler::new();
        let cases: [(Parts<'_>, &[u8]); 6] = [
            (&[&[1, 2], &[], &[3]], &[1, 2, 3]),
            (&[&[], &[1, 2]], &[1, 2]),
            (&[&[1, 2], &[]], &[1, 2]),
            (&[&[]], &[]),
            (&[&[], &[]], &[]),
            (&[&[], &[], &[]], &[]),
        ];
        for (parts, tsdu) in cases {
            assert_eq!(join(&mut r, parts), tsdu, "{parts:?}");
        }
    }

    #[test]
    fn an_error_drops_the_tsdu_and_keeps_the_capacity() {
        let limits = tsdu_limits(100, 3);
        let too_long = [0xEE; 101];
        let next_tsdus: [Parts<'_>; 2] = [&[&[1, 2], &[3]], &[&[1, 2, 3]]];
        // A number of TPDUs with 30 octets each come before the TPDU that fails.
        for (stored, payload, kind) in [
            (0, &too_long[..], DecodeErrorKind::SizeLimit),
            (1, &too_long[..71], DecodeErrorKind::SizeLimit),
            (2, &too_long[..41], DecodeErrorKind::SizeLimit),
            (3, &too_long[..1], DecodeErrorKind::FragmentLimit),
        ] {
            for eot in [false, true] {
                for next in next_tsdus {
                    let mut r = Reassembler::new();
                    for _ in 0..stored {
                        let part = Data::new(false, &[0xEE; 30]);
                        assert_eq!(r.push(&part, &limits), Ok(None));
                    }
                    let capacity = r.buffer.capacity();
                    assert!(capacity >= stored * 30);
                    assert_eq!(
                        r.push(&Data::new(eot, payload), &limits),
                        Err(cotp_error(kind, 0)),
                        "{stored}, {eot}"
                    );
                    if !eot {
                        let last = Data::new(true, &[0xEE; 5]);
                        assert_eq!(r.push(&last, &limits), Ok(None), "{stored}");
                    }
                    assert!(r.is_idle());
                    assert_eq!(r.buffer.capacity(), capacity);
                    assert_eq!(join(&mut r, next), [1, 2, 3], "{stored}, {eot}");
                }
            }
        }
    }

    #[test]
    fn the_end_of_a_tsdu_over_the_fragment_limit_is_not_a_tsdu() {
        let limits = Limits::default();
        let mut r = Reassembler::new();
        let part = Data::new(false, &[0xEE]);
        for _ in 0..256 {
            assert_eq!(r.push(&part, &limits), Ok(None));
        }
        assert_eq!(
            r.push(&part, &limits),
            Err(cotp_error(DecodeErrorKind::FragmentLimit, 0))
        );
        let last = Data::new(true, DATA);
        assert_eq!(r.push(&last, &limits), Ok(None));
        assert_eq!(r.push(&last, &limits), Ok(Some(DATA)));
    }

    #[test]
    fn the_rest_of_a_tsdu_over_the_size_limit_is_discarded() {
        let limits = tsdu_limits(10, 3);
        let size = Err(cotp_error(DecodeErrorKind::SizeLimit, 0));
        for (first, results) in [
            (&[0xEE; 8][..], &[Ok(None), size][..]),
            (&[0xEE; 11], &[size]),
        ] {
            let mut r = Reassembler::new();
            for &result in results {
                assert_eq!(r.push(&Data::new(false, first), &limits), result);
            }
            let capacity = r.buffer.capacity();
            // These TPDUs are over both limits.
            for _ in 0..5 {
                assert_eq!(r.push(&Data::new(false, &[0xEE; 11]), &limits), Ok(None));
                assert!(!r.is_idle());
            }
            assert_eq!(r.push(&Data::new(true, DATA), &limits), Ok(None));
            assert!(r.is_idle());
            assert_eq!(r.buffer.capacity(), capacity);
            assert_eq!(join(&mut r, &[&[1, 2], &[3]]), [1, 2, 3]);
        }
    }

    #[test]
    fn after_an_error_on_the_last_tpdu_the_next_one_starts_a_tsdu() {
        let limits = tsdu_limits(10, 2);
        for (stored, payload, kind) in [
            (1, &[0xEE; 9][..], DecodeErrorKind::SizeLimit),
            (2, &[0xEE], DecodeErrorKind::FragmentLimit),
        ] {
            let mut r = Reassembler::new();
            for _ in 0..stored {
                assert_eq!(r.push(&Data::new(false, &[0xEE; 2]), &limits), Ok(None));
            }
            assert_eq!(
                r.push(&Data::new(true, payload), &limits),
                Err(cotp_error(kind, 0))
            );
            assert!(r.is_idle());
            assert_eq!(
                r.push(&Data::new(true, DATA), &limits.with_max_tsdu_len(100)),
                Ok(Some(DATA))
            );
        }
    }

    #[test]
    fn reset_ends_the_discard_state() {
        let limits = tsdu_limits(10, 2);
        let mut r = Reassembler::new();
        assert!(r.push(&Data::new(false, &[0xEE; 11]), &limits).is_err());
        assert!(!r.is_idle());
        r.reset();
        assert!(r.is_idle());
        assert_eq!(join(&mut r, &[&[1, 2], &[3]]), [1, 2, 3]);
    }

    #[test]
    fn a_second_tsdu_uses_the_same_buffer() {
        let mut r = Reassembler::default();
        assert!(r.is_idle());
        assert_eq!(join(&mut r, &[&ACCEPT[..24], &ACCEPT[24..]]), ACCEPT);
        let capacity = r.buffer.capacity();
        assert_eq!(join(&mut r, &[&[1, 2], &[3], &[4]]), [1, 2, 3, 4]);
        assert_eq!(join(&mut r, &[&[5, 6]]), [5, 6]);
        assert_eq!(join(&mut r, &[&[7], &[8]]), [7, 8]);
        assert_eq!(r.buffer.capacity(), capacity);
    }

    #[test]
    fn the_buffer_grows_only_for_octets_that_arrived() {
        let mut r = Reassembler::new();
        let mut capacities = vec![];
        for count in 1..=256 {
            let part = Data::new(false, &[0; 100]);
            assert_eq!(r.push(&part, &Limits::default()), Ok(None));
            let (len, capacity) = (count * 100, r.buffer.capacity());
            assert!((len..=len * 2).contains(&capacity), "{len}, {capacity}");
            capacities.push(capacity);
        }
        // The buffer doubles, so it grows one time for 100 octets and 8 times up to 25,600.
        capacities.dedup();
        assert!(capacities.len() <= 9, "{capacities:?}");
    }

    #[test]
    fn a_tsdu_at_the_size_limit_keeps_the_capacity_within_it() {
        let limits = tsdu_limits(1_000, 100);
        let mut r = Reassembler::new();
        for _ in 1..100 {
            assert_eq!(r.push(&Data::new(false, &[7; 10]), &limits), Ok(None));
        }
        let tsdu = r.push(&Data::new(true, &[7; 10]), &limits);
        assert_eq!(tsdu, Ok(Some(&[7; 1_000][..])));
        assert!(r.buffer.capacity() <= 1_000, "{}", r.buffer.capacity());
    }

    #[test]
    fn a_tsdu_over_the_size_limit_keeps_the_capacity_within_it() {
        let limits = tsdu_limits(1_000, 100);
        for eot in [false, true] {
            let mut r = Reassembler::new();
            for _ in 1..100 {
                assert_eq!(r.push(&Data::new(false, &[7; 10]), &limits), Ok(None));
            }
            assert_eq!(
                r.push(&Data::new(eot, &[7; 11]), &limits),
                Err(cotp_error(DecodeErrorKind::SizeLimit, 0))
            );
            assert!(r.buffer.capacity() <= 1_000, "{}", r.buffer.capacity());
        }
    }

    #[test]
    fn a_smaller_size_limit_keeps_the_capacity() {
        let mut r = Reassembler::new();
        let part = Data::new(false, &[7; 100]);
        assert_eq!(r.push(&part, &tsdu_limits(100, 2)), Ok(None));
        r.reset();
        let capacity = r.buffer.capacity();
        let smaller = tsdu_limits(20, 2);
        assert_eq!(r.push(&Data::new(false, &[1; 10]), &smaller), Ok(None));
        let tsdu = r.push(&Data::new(true, &[1; 10]), &smaller);
        assert_eq!(tsdu, Ok(Some(&[1; 20][..])));
        assert_eq!(r.buffer.capacity(), capacity);
    }

    #[test]
    fn reset_drops_the_tpdus_of_a_tsdu() {
        let mut r = Reassembler::new();
        let part = Data::new(false, &[0xEE; 30]);
        assert_eq!(r.push(&part, &Limits::default()), Ok(None));
        let capacity = r.buffer.capacity();
        assert!(!r.is_idle());
        r.reset();
        assert!(r.is_idle());
        assert_eq!(r.buffer.capacity(), capacity);
        assert_eq!(join(&mut r, &[&[1, 2], &[3]]), [1, 2, 3]);
    }

    #[test]
    fn a_lost_tpdu_with_the_eot_mark_leaves_the_reassembler_idle() {
        let limits = tsdu_limits(100, 3);
        // The number of TPDUs before the lost one. With zero, the reassembler is idle.
        for stored in 0..=2 {
            let mut r = Reassembler::new();
            for _ in 0..stored {
                assert_eq!(r.push(&Data::new(false, &[0xEE; 30]), &limits), Ok(None));
            }
            let capacity = r.buffer.capacity();
            r.tpdu_lost(true);
            assert!(r.is_idle(), "{stored}");
            assert_eq!(r.buffer.capacity(), capacity);
            assert_eq!(join(&mut r, &[&[1, 2], &[3]]), [1, 2, 3], "{stored}");
            assert_eq!(join(&mut r, &[&[4]]), [4], "{stored}");
        }
    }

    #[test]
    fn a_lost_tpdu_without_the_eot_mark_starts_the_discard_state() {
        let limits = tsdu_limits(100, 3);
        for stored in 0..=2 {
            let mut r = Reassembler::new();
            for _ in 0..stored {
                assert_eq!(r.push(&Data::new(false, &[0xEE; 30]), &limits), Ok(None));
            }
            r.tpdu_lost(false);
            // These TPDUs are over the fragment limit.
            for _ in 0..5 {
                assert!(!r.is_idle(), "{stored}");
                assert_eq!(r.push(&Data::new(false, &[0xEE]), &limits), Ok(None));
            }
            assert_eq!(r.push(&Data::new(true, DATA), &limits), Ok(None));
            assert!(r.is_idle(), "{stored}");
            assert_eq!(join(&mut r, &[&[1, 2], &[3]]), [1, 2, 3], "{stored}");
        }
    }

    #[test]
    fn a_lost_tpdu_in_the_discard_state_ends_it_only_with_the_eot_mark() {
        let limits = Limits::default();
        let mut r = Reassembler::new();
        r.tpdu_lost(false);
        r.tpdu_lost(false);
        assert!(!r.is_idle());
        assert_eq!(r.push(&Data::new(false, &[0xEE]), &limits), Ok(None));
        r.tpdu_lost(true);
        assert!(r.is_idle());
        assert_eq!(join(&mut r, &[DATA]), DATA);
    }

    #[test]
    fn the_reassembler_ignores_the_sequence_number() {
        let limits = Limits::default();
        let mut r = Reassembler::new();
        for (sequence, payload) in [(5, &[1]), (127, &[2]), (5, &[3])] {
            let part = Data {
                eot: false,
                sequence,
                payload,
            };
            assert_eq!(r.push(&part, &limits), Ok(None));
        }
        let last = Data {
            eot: true,
            sequence: 1,
            payload: &[4],
        };
        assert_eq!(r.push(&last, &limits), Ok(Some(&[1, 2, 3, 4][..])));
    }

    #[test]
    fn the_debug_output_of_a_reassembler_has_no_octets() {
        let [first, second] = [[1; 5], [2; 5]].map(|payload| {
            let (mut r, limits) = (Reassembler::new(), tsdu_limits(5, 2));
            let part = Data::new(false, &payload);
            assert_eq!(r.push(&part, &limits), Ok(None));
            let joining = format!("{r:?}");
            assert!(r.push(&part, &limits).is_err());
            [joining, format!("{r:?}")]
        });
        assert_eq!(first, second);
        let [joining, discarding] = first;
        assert!(
            joining.contains("state: Joining { fragments: 1 }"),
            "{joining}"
        );
        assert!(discarding.contains("state: Discarding"), "{discarding}");
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        let (in_strict, in_tolerant) = (strict(input), tolerant(input));
        assert_eq!(in_strict.1, []);
        match in_strict.0 {
            Err(DecodeError {
                kind: DecodeErrorKind::Rejected(deviation),
                ..
            }) => assert_eq!(in_tolerant.1.first(), Some(&deviation)),
            _ => assert_eq!(in_strict, in_tolerant),
        }
        for (result, _) in [in_strict, in_tolerant] {
            match result {
                Ok(tpdu) => {
                    let again = encoded(&tpdu).unwrap();
                    assert!(again.len() <= input.len());
                    assert_eq!(tolerant(&again).0, Ok(tpdu));
                }
                Err(error) => {
                    assert_eq!(error.layer, Layer::Cotp);
                    assert!(error.offset < input.len().max(1));
                }
            }
        }
    }

    #[test]
    fn no_change_to_a_capture_vector_makes_the_decoder_panic() {
        for mut input in [
            CR.to_vec(),
            CC.to_vec(),
            data(CONNECT),
            data(ACCEPT),
            data(DATA),
        ] {
            for cut in 0..=input.len() {
                check(&input[..cut]);
            }
            for position in 0..input.len() {
                let original = input[position];
                for change in 1..=u8::MAX {
                    input[position] = original ^ change;
                    check(&input);
                }
                input[position] = original;
            }
        }
    }

    /// Octets that start with a header that the decoder often accepts.
    fn arb_header() -> impl Strategy<Value = Vec<u8>> {
        let parameter = (
            select(vec![0xC0, 0xC1, 0xC2, 0xF0, 0x85, 0x99]),
            prop_oneof![vec(0_u8..16, 1), vec(any::<u8>(), 0..6)],
        )
            .prop_map(|(code, value)| {
                let len = u8::try_from(value.len()).unwrap();
                [vec![code, len], value].concat()
            });
        let header = (
            select(vec![0xE0, 0xD0, 0xF0, 0x80]),
            vec(any::<u8>(), 5),
            vec(parameter, 0..5),
        )
            .prop_map(|(code, fixed, parameters)| {
                let variable = if code == 0xF0 {
                    fixed[..1].to_vec()
                } else {
                    [fixed, parameters.concat()].concat()
                };
                let li = u8::try_from(variable.len().checked_add(1).unwrap()).unwrap();
                [vec![li, code], variable].concat()
            });
        let rest = prop_oneof![Just(vec![]), vec(any::<u8>(), 0..400)];
        (header, rest).prop_map(|(header, rest)| [header, rest].concat())
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_header()],
        ) {
            check(&input);
        }

        #[test]
        fn an_encoded_tpdu_decodes_to_the_same_tpdu(
            variant in 0..4,
            (dst_ref, src_ref, octet, eot) in any::<(u16, u16, u8, bool)>(),
            exponent in option::of(7_u8..=11),
            units in option::of((1_u32..=0x1FF_FFFF, 0_u32..=24)),
            // The largest header with two selectors of 117 octets has an LI of 253.
            calling_tsel in option::of(vec(any::<u8>(), 0..=117)),
            called_tsel in option::of(vec(any::<u8>(), 0..=117)),
            payload in vec(any::<u8>(), 0..300),
        ) {
            let connect = Connect {
                dst_ref,
                src_ref,
                class_options: octet,
                tpdu_size: exponent.and_then(TpduSize::from_exponent),
                preferred_max_tpdu_size: units
                    .map(|(units, shift)| (units >> shift).max(1).checked_mul(128).unwrap()),
                calling_tsel: calling_tsel.as_deref(),
                called_tsel: called_tsel.as_deref(),
                user_data: &[],
            };
            let tpdu = match variant {
                0 => Tpdu::ConnectRequest(connect),
                1 => Tpdu::ConnectConfirm(connect),
                2 => Tpdu::Data(Data::new(eot, &payload)),
                _ => Tpdu::DisconnectRequest(Disconnect::new(dst_ref, src_ref, octet)),
            };
            let input = encoded(&tpdu).unwrap();
            prop_assert_eq!(strict(&input), (Ok(tpdu), vec![]));
        }

        #[test]
        fn a_tsdu_that_is_cut_into_fragments_is_joined_again(
            tsdus in vec((vec(any::<u8>(), 0..=2_000), vec(any::<Index>(), 0..=20)), 1..=3),
        ) {
            let mut r = Reassembler::new();
            for (tsdu, cuts) in &tsdus {
                let positions = tsdu.len().checked_add(1).unwrap();
                let mut cuts: Vec<_> = cuts.iter().map(|cut| cut.index(positions)).collect();
                cuts.sort_unstable();
                let limits = tsdu_limits(
                    u32::try_from(tsdu.len()).unwrap(),
                    u16::try_from(cuts.len()).unwrap().checked_add(1).unwrap(),
                );
                let mut start = 0;
                for cut in cuts {
                    let part = Data::new(false, &tsdu[start..cut]);
                    prop_assert_eq!(r.push(&part, &limits), Ok(None));
                    start = cut;
                }
                let last = Data::new(true, &tsdu[start..]);
                prop_assert_eq!(r.push(&last, &limits), Ok(Some(&tsdu[..])));
            }
        }

        #[test]
        fn no_series_of_tpdus_passes_the_limits(
            (max_len, max_fragments) in (0_u8..=32, 0_u8..=5),
            tpdus in vec((weighted(0.3), 0_u8..=127, vec(any::<u8>(), 0..=12)), 0..=60),
        ) {
            let limits = tsdu_limits(max_len.into(), max_fragments.into());
            let mut r = Reassembler::new();
            let mut parts: Vec<&[u8]> = vec![];
            let mut discarding = false;
            for &(eot, sequence, ref payload) in &tpdus {
                if !discarding {
                    parts.push(payload);
                }
                let tsdu = parts.concat();
                let expected = if discarding {
                    Ok(None)
                } else if parts.len() > usize::from(max_fragments) {
                    Err(cotp_error(DecodeErrorKind::FragmentLimit, 0))
                } else if tsdu.len() > usize::from(max_len) {
                    Err(cotp_error(DecodeErrorKind::SizeLimit, 0))
                } else {
                    Ok(eot.then_some(&tsdu[..]))
                };

                let result = r.push(&Data { eot, sequence, payload }, &limits);
                if let Ok(Some(tsdu)) = result {
                    prop_assert!(tsdu.len() <= usize::from(max_len));
                }
                prop_assert_eq!(result, expected);
                if eot || expected.is_err() {
                    parts.clear();
                    discarding = !eot;
                }
                prop_assert_eq!(r.is_idle(), parts.is_empty() && !discarding);
                prop_assert!(r.buffer.capacity() <= usize::from(max_len));
            }
        }
    }
}
