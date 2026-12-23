// SPDX-License-Identifier: GPL-3.0-or-later

//! The dissector, which joins the layers of one TCP connection, up to the MMS PDUs.
//!
//! A [`Dissector`] takes the octets that each side of the connection sends, in order. It gives an
//! [`Event`] with each decoded PDU from COTP to MMS, except the presentation PDU of a data
//! transfer.
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::dialect::{Deviation, Mode};
//! use tase2::dissect::{Dissector, Event, Side};
//! use tase2::limits::Limits;
//! use tase2::mms::Pdu;
//! use tase2::{cotp, presentation, session, tpkt};
//!
//! // One MMS PDU in the presentation context 3, with the headers of the four layers that carry it.
//! let mut buf = [0; 64];
//! let mut writer = Writer::new(&mut buf);
//! Pdu::CancelRequest(5).encode(&mut writer)?;
//! presentation::wrap_user_data(&mut writer, 3)?;
//! session::wrap_data(&mut writer)?;
//! cotp::wrap_data(&mut writer, true)?;
//! tpkt::wrap(&mut writer)?;
//!
//! let mut dissector = Dissector::new(Mode::Tolerant, Limits::default());
//! let (mut deviations, mut errors, mut cancelled) = (Vec::new(), Vec::new(), Vec::new());
//! let mut bytes = writer.as_bytes();
//! while !bytes.is_empty() {
//!     let result = dissector.push(Side::Caller, &mut bytes, &mut deviations, &mut |event| {
//!         if let Event::Mms(Pdu::CancelRequest(invoke_id)) = event {
//!             cancelled.push(invoke_id);
//!         }
//!     });
//!     errors.extend(result.err());
//! }
//! assert_eq!(cancelled, [5]);
//! assert_eq!(errors, []);
//! // The dissector did not see the CP of this connection.
//! assert_eq!(deviations, [Deviation::PresentationContextAssumed { id: 3 }]);
//! # Ok::<(), tase2::error::EncodeError>(())
//! ```
//!
//! # The main rule
//!
//! The dissector reports no PDU that the connection did not have. The one exception is a value with
//! an assumed context identifier, which the tolerant mode reports and the strict mode rejects. The
//! rule has four conditions:
//!
//! - The octets of each side start at the first octet of that side on the transport connection. A
//!   program that starts later calls [`Dissector::resync`] for that side before its first
//!   [`Dissector::push`], and the octets that follow must start a frame. The dissector then gives
//!   only the [`Event::Tpdu`] for each data TPDU up to and including the next one with the EOT
//!   mark. If the side is the caller, no CP gives the identifiers of the presentation contexts, and
//!   the usual ones apply.
//! - Each other call of [`Dissector::resync`] is also at the start of a frame. The dissector cannot
//!   examine that position.
//! - The calls for the two sides have the order of the octets on the connection. The dissector
//!   reads a value of the called side with the context identifiers that are in use at the time of
//!   the call.
//! - No call of `each` or of the sink panics.
//!
//! One general limit stays. The dissector reads the octets that it gets as a peer with the same
//! mode and the same limits reads them, with the same exception. A peer with other limits, or with
//! more tolerance, can accept a PDU that the dissector rejects, or reject one that it accepts. A
//! hostile side can use such a difference, and no passive reader can exclude that. For example, the
//! dissector uses the EOT mark of a rejected TPDU with the header `02 F0`, but a peer that ignores
//! this TPDU sees another TSDU.
//!
//! The dissector does not judge which side sends a PDU, but only the caller can set the context
//! identifiers of the connection. For a CONNECT of the called side, the dissector gives the events
//! of that TSDU. It reads the user data with the identifiers of the connection, and not with the
//! ones of the CP in that CONNECT.
//!
//! # Errors and gaps
//!
//! After a gap that it cannot place, the dissector stops for that side and does not guess.
//!
//! An error drops one frame, and the dissector continues with the frame after it. If the frame has
//! a part of a TSDU, the dissector drops the full TSDU. A TPKT header that does not show where the
//! next frame starts is different: the side then loses its framing. See
//! [`Dissector::framing_lost`].
//!
//! To find the end of a dropped TSDU, the dissector uses the EOT mark of the dropped frame. It
//! cannot use the mark if the call with the error, or the octets before a gap, end before the mark.
//! The same applies to a data TPDU with a wrong header. The dissector then gives only the
//! [`Event::Tpdu`] for each data TPDU up to and including the next one with the EOT mark. One
//! complete TSDU can thus be lost with no error. This is on purpose, so that the end of a dropped
//! TSDU never comes out as a full one.
//!
//! # From a TSDU to events
//!
//! The session SPDU selects the decoder of the presentation layer, as the table of the
//! [`presentation`] module shows. An SPDU with no user data gives no event above [`Event::Spdu`].
//! The events of one TSDU have the order of the layers, and the lowest layer is first.
//!
//! The dissector is not a state machine of the protocol. It does not judge the order of the PDUs,
//! or which side sends a PDU.
//!
//! - A REFUSE has a CPR only with the reason 2. With each other reason, the dissector gives no
//!   event above the SPDU, and it does not look into the data of the reason.
//! - Only the first TSDU of the caller can give the identifiers of the presentation contexts of
//!   ACSE and MMS, for both sides. It must be a CONNECT with a CP that decodes. If this CP has more
//!   than one context for the same abstract syntax, the first one counts. The dissector does not
//!   read the results of a CPA.
//! - A CP gives no identifiers if it has no context for ACSE or no context for MMS. The same
//!   applies if it gives one identifier to two contexts.
//! - The two sides can use the transport connection again for a new session connection, with other
//!   identifiers. These events therefore end the use of the identifiers from the CP, and no later
//!   CP gives new ones:
//!   - A REFUSE, a DISCONNECT, an ABORT, or an ABORT ACCEPT of either side, after the events of its
//!     own TSDU. This also applies before the first TSDU of the caller.
//!   - A later CONNECT of the caller, before the events of its own CP.
//!   - The loss of a TSDU of the caller, because it can be a CONNECT. Examples are a TSDU whose
//!     SPDU does not decode, a dropped frame that can hold data, a gap, a lost framing, and a call
//!     of [`Dissector::resync`]. An error above the session layer is not such a loss.
//! - After such an event, a correct CONNECT does not count, for example the second CONNECT after a
//!   REFUSE. The event also has a cost for an association in progress. If the association uses the
//!   identifiers 1 and 3, the tolerant mode continues and reports that. If it uses other
//!   identifiers, each later value of both sides with one of them gives
//!   [`DecodeErrorKind::InvalidValue`] in both modes.
//! - A CP of the called side has no effect on the identifiers. In a capture with no SYN, the two
//!   sides can be exchanged. The CP of the real caller then does not count.
//! - Without identifiers from a CP, the dissector assumes that 1 is ACSE and that 3 is MMS. This is
//!   the deviation [`Deviation::PresentationContextAssumed`]. The strict mode rejects each of these
//!   values. The tolerant mode reports each of the two identifiers one time before the first TSDU
//!   of the caller. It reports each one again, one time, after the first TSDU of the caller gave no
//!   identifiers, or after one of the events above.
//! - The indirect reference in the user information of an APDU must name the context of MMS, or be
//!   absent. The rule for an assumed identifier applies to it too.
//! - A presentation data value must be a single ASN.1 value. After an error in one value, the later
//!   values of the same TSDU give no events.
//! - X.226 8.4.1.4 permits session data that has only the value, with no element `61` around it, if
//!   the connection has one presentation context. ICCP has two of them, and the dissector does not
//!   support that form.
//!
//! # Evidence
//!
//! The dissector adds one tolerant rule to the ones of the layers, for the deviation
//! [`Deviation::PresentationContextAssumed`]. The fact behind it is that peers use the context
//! identifiers 1 for ACSE and 3 for MMS. Its status in the [evidence register][evidence] is
//! Confirmed.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

use alloc::vec::Vec;
use core::fmt;
use core::mem;

use crate::acse::{self, Apdu};
use crate::cotp::{self, Data, Reassembler, Tpdu};
use crate::dialect::{DecodeCtx, Deviation, DeviationSink, Discard, Mode};
use crate::error::{DecodeError, DecodeErrorKind, Layer};
use crate::limits::Limits;
use crate::mms::{self, Pdu};
use crate::presentation::{self, Pdv, PdvValue};
use crate::session::{self, ConnectAccept, Refuse, Spdu};
use crate::tpkt::{self, Frame};

/// The arcs of the abstract syntax of ACSE.
const ACSE_SYNTAX: [u64; 5] = [2, 2, 1, 0, 1];

/// The arcs of the abstract syntax of MMS.
const MMS_SYNTAX: [u64; 5] = [1, 0, 9506, 2, 1];

// The identifiers that peers usually give to the two contexts.
const USUAL_ACSE_ID: i64 = 1;
const USUAL_MMS_ID: i64 = 3;

/// The reason of a REFUSE that has a CPR.
const REASON_WITH_CPR: u8 = 2;

/// The length indicator of the header of a data TPDU in class 0.
const DT_LI: u8 = 2;

/// A side of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a connection has exactly two sides"
)]
pub enum Side {
    /// The side that opens the TCP connection. It sends the first octets, and only its first TSDU
    /// can give the identifiers of the presentation contexts.
    Caller,
    /// The side that accepts the TCP connection.
    Called,
}

/// One PDU of one layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Event<'a> {
    /// A PDU of the transport layer.
    Tpdu(Tpdu<'a>),
    /// A PDU of the session layer.
    Spdu(Spdu<'a>),
    /// A CP, the user data of a CONNECT.
    Cp(presentation::Cp<'a>),
    /// A CPA, the user data of an ACCEPT.
    Cpa(presentation::Cpa<'a>),
    /// A CPR, the user data of a REFUSE.
    Cpr(presentation::Cpr<'a>),
    /// An abort of the presentation layer, the user data of a session ABORT.
    PresentationAbort(presentation::Abort<'a>),
    /// An APDU of ACSE.
    Acse(Apdu<'a>),
    /// An MMS PDU, which is the value of a presentation data value in the context of MMS, or the
    /// user information of an APDU of ACSE.
    Mms(Pdu<'a>),
}

/// Decodes the octets of one TCP connection.
///
/// The dissector allocates memory only for a frame that is not complete and for a TSDU in more than
/// one TPDU. For each side, the frame has at most [`Limits::max_tpkt_len`] octets, and the TSDU has
/// at most [`Limits::max_tsdu_len`]. The dissector keeps this memory for later frames.
pub struct Dissector {
    mode: Mode,
    limits: Limits,
    caller: Stream,
    called: Stream,
    contexts: Contexts,
}

impl Dissector {
    /// Makes a dissector for a connection. It allocates no memory.
    ///
    /// The octets of each side start at the first octet of that side on the transport connection. A
    /// program that starts later calls [`resync`](Self::resync) for that side before its first
    /// [`push`](Self::push), and the octets that follow must start a frame. The dissector then
    /// gives only the [`Event::Tpdu`] for each data TPDU up to and including the next one with the
    /// EOT mark. If the side is the caller, no CP gives the identifiers of the presentation
    /// contexts, and the usual ones apply.
    ///
    /// Without that call, the rest of a TSDU can come out as a full one. A CONNECT in the middle of
    /// an association can then also give wrong identifiers.
    #[must_use]
    pub const fn new(mode: Mode, limits: Limits) -> Self {
        Self {
            mode,
            limits,
            caller: Stream::new(Side::Caller),
            called: Stream::new(Side::Called),
            contexts: Contexts {
                map: ContextMap::Pending,
                is_acse_reported: false,
                is_mms_reported: false,
            },
        }
    }

    /// Adds octets from one side, in order, and moves `bytes` past the octets that it used. The
    /// calls for the two sides have the order of the octets on the connection.
    ///
    /// The function calls `each` for each event. An event borrows from `bytes` or from the
    /// dissector, so `each` can use it only during the call.
    ///
    /// After `Ok`, `bytes` is empty. The dissector then holds the octets of the last frame, if that
    /// frame is not complete. After an error, `bytes` starts at the first octet after the frame
    /// that failed, and you call again with it. A call that returns an error uses one octet
    /// or more, so a loop that runs until `bytes` is empty comes to an end.
    ///
    /// After a TPKT with a wrong version or with a length below 7, `bytes` is empty, also if more
    /// octets followed, because the side lost its framing. Later calls for that side then drop the
    /// octets, give no events, and return `Ok`. See [`framing_lost`](Self::framing_lost).
    ///
    /// If `each` or `sink` panics, the state of the dissector is not specified. Do not use the
    /// dissector again after that.
    ///
    /// # Errors
    ///
    /// An error drops the frame that caused it, also the part of the frame that arrives in later
    /// calls. The events that `each` got before the error stay valid: an error of one layer comes
    /// after the events of the layers below it. The next complete TSDU of the side can be lost too,
    /// with no error of its own. See the [module documentation](self#errors-and-gaps).
    ///
    /// The errors are the ones of the decoder of each layer and of [`Reassembler::push`]. The
    /// offset is the position in the input of that decoder. The dissector adds these errors, with
    /// the offset 0:
    ///
    /// - [`DecodeErrorKind::SizeLimit`] with [`Layer::Tpkt`] if there is no memory for a partial
    ///   frame.
    /// - [`DecodeErrorKind::InvalidValue`] with [`Layer::Presentation`] if the context identifier
    ///   of a presentation data value is not the one of ACSE or MMS, or if the value is not a
    ///   single ASN.1 value.
    /// - [`DecodeErrorKind::InvalidValue`] with [`Layer::Acse`] if the user information of an APDU
    ///   names a context that is not the one of MMS.
    /// - [`DecodeErrorKind::Rejected`] with [`Deviation::PresentationContextAssumed`], in the
    ///   strict mode, for each presentation data value with an assumed context identifier.
    ///
    /// For a TPKT with a reserved octet that is not zero, the strict mode returns the error when
    /// the header is complete.
    pub fn push(
        &mut self,
        side: Side,
        bytes: &mut &[u8],
        sink: &mut dyn DeviationSink,
        each: &mut dyn FnMut(Event<'_>),
    ) -> Result<(), DecodeError> {
        let (mode, limits) = (self.mode, self.limits);
        let (stream, contexts) = self.parts_mut(side);
        let mut layers = Layers {
            contexts,
            ctx: DecodeCtx::new(mode, &limits, sink),
            each,
        };
        stream.push(bytes, &mut layers)
    }

    /// Tells the dissector that `missing` octets of the stream of one side are lost at this point.
    ///
    /// Give the exact count, for example from the TCP sequence numbers. If the gap ends in the
    /// frame that is in progress, or at its end, the dissector drops that frame and continues with
    /// the next one. In each other case, it cannot know where the next frame starts, and the side
    /// loses its framing. This includes a gap at the start of a frame and a gap in a TPKT header.
    ///
    /// The octets before the gap can end before the type of the TPDU, or before the EOT mark of a
    /// data TPDU. The next octets can then be in the middle of a TSDU. The dissector therefore
    /// gives only the [`Event::Tpdu`] for each data TPDU up to and including the next one with the
    /// EOT mark. The cost is that one complete TSDU can be lost, with no error.
    ///
    /// For the caller, a gap that can hide data also ends the use of the identifiers that a CP gave
    /// to the presentation contexts.
    ///
    /// A gap of zero octets changes nothing.
    pub fn gap(&mut self, side: Side, missing: u64) {
        if missing > 0 {
            let (stream, contexts) = self.parts_mut(side);
            stream.gap(missing, contexts);
        }
    }

    /// States that the next octets of one side start a frame.
    ///
    /// The dissector cannot examine this statement. If the next octets do not start a frame, the
    /// content of a frame can come out as a PDU, and a hostile peer can select that content. The
    /// dissector itself never calls this function.
    ///
    /// The function ends the state of [`framing_lost`](Self::framing_lost), and it drops the
    /// partial frame. The next octets can be in the middle of a TSDU. The dissector therefore gives
    /// only the [`Event::Tpdu`] for each data TPDU up to and including the next one with the EOT
    /// mark. The cost is that one complete TSDU can be lost.
    ///
    /// For the caller, the function also ends the use of the identifiers that a CP gave to the
    /// presentation contexts, because the lost TSDU can be a CONNECT.
    ///
    /// The octets of each side start at the first octet of that side on the transport connection. A
    /// program that starts later calls this function for that side before its first
    /// [`push`](Self::push), and the octets that follow must start a frame. If the side is the
    /// caller, no CP gives the identifiers of the presentation contexts, and the usual ones apply.
    pub fn resync(&mut self, side: Side) {
        let (stream, contexts) = self.parts_mut(side);
        stream.restart(contexts);
    }

    /// Returns `true` if the dissector lost the framing of one side, so that it does not know where
    /// the next frame starts. It then drops the octets of that side.
    ///
    /// The cause is a TPKT with a wrong version or with a length below 7, or a [`gap`](Self::gap)
    /// that does not end in the frame that is in progress. A side also loses its framing if there
    /// is no memory for a part of a TPKT header. Only [`resync`](Self::resync) ends this state.
    #[must_use]
    pub const fn framing_lost(&self, side: Side) -> bool {
        self.stream(side).is_lost
    }

    /// Returns the count of octets that the dissector holds for one side: the octets of a frame
    /// that is not complete, plus the payload of the TPDUs of a TSDU that is not complete. It is
    /// `None` if there is no such frame and no such TSDU.
    ///
    /// The dissector does not hold the octets of a frame or a TSDU that it drops after an error or
    /// a gap.
    #[cfg(feature = "cli")]
    pub(crate) fn partial_len(&self, side: Side) -> Option<usize> {
        let stream = self.stream(side);
        let frame = Some(stream.partial.len()).filter(|&len| len > 0);
        let tsdu = stream.tsdus.reassembler.partial_len();
        match (frame, tsdu) {
            (Some(frame), Some(tsdu)) => Some(frame.saturating_add(tsdu)),
            _ => frame.or(tsdu),
        }
    }

    const fn stream(&self, side: Side) -> &Stream {
        match side {
            Side::Caller => &self.caller,
            Side::Called => &self.called,
        }
    }

    /// Returns the stream of one side, and the contexts of both sides.
    const fn parts_mut(&mut self, side: Side) -> (&mut Stream, &mut Contexts) {
        let stream = match side {
            Side::Caller => &mut self.caller,
            Side::Called => &mut self.called,
        };
        (stream, &mut self.contexts)
    }
}

/// Shows the state without the stored octets.
impl fmt::Debug for Dissector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dissector")
            .field("mode", &self.mode)
            .field("limits", &self.limits)
            .field("caller", &self.caller)
            .field("called", &self.called)
            .field("contexts", &self.contexts)
            .finish()
    }
}

/// The octets of one side. At most one of the first three fields is in use at a time.
struct Stream {
    /// The start of a frame that is not complete.
    partial: Vec<u8>,
    /// The count of octets that are left of a frame that the dissector drops.
    to_drop: usize,
    /// `true` if the next octet has no known position in a frame.
    is_lost: bool,
    tsdus: Tsdus,
}

impl Stream {
    const fn new(side: Side) -> Self {
        Self {
            partial: Vec::new(),
            to_drop: 0,
            is_lost: false,
            tsdus: Tsdus {
                side,
                reassembler: Reassembler::new(),
            },
        }
    }

    fn push(&mut self, bytes: &mut &[u8], layers: &mut Layers<'_>) -> Result<(), DecodeError> {
        loop {
            self.drop_octets(bytes);
            if bytes.is_empty() {
                return Ok(());
            }
            if self.partial.is_empty() {
                self.start_frame(bytes, layers)?;
            } else {
                self.continue_frame(bytes, layers)?;
            }
        }
    }

    /// Decodes the frame at the start of `bytes`, or stores the octets if it is not complete.
    fn start_frame(
        &mut self,
        bytes: &mut &[u8],
        layers: &mut Layers<'_>,
    ) -> Result<(), DecodeError> {
        match decode_frame(bytes, &mut layers.ctx) {
            Ok(Frame::Complete { payload, consumed }) => {
                *bytes = bytes.get(consumed..).unwrap_or_default();
                decode_tpdu(payload, &mut self.tsdus, layers)
            }
            Ok(Frame::Incomplete { needed }) => {
                self.store(bytes, bytes.len(), needed, layers.contexts)
            }
            Err(error) => {
                self.drop_frame(bytes, layers.contexts);
                Err(error)
            }
        }
    }

    /// Adds the octets that the header of the partial frame needs, or the ones that the frame needs
    /// after its header. Decodes the frame if it is then complete.
    fn continue_frame(
        &mut self,
        bytes: &mut &[u8],
        layers: &mut Layers<'_>,
    ) -> Result<(), DecodeError> {
        let len = tpkt::frame_len(&self.partial).unwrap_or(tpkt::HEADER_LEN);
        let missing = len.saturating_sub(self.partial.len());
        let count = missing.min(bytes.len());
        self.store(bytes, count, missing.saturating_sub(count), layers.contexts)?;
        match decode_frame(&self.partial, &mut layers.ctx) {
            Ok(Frame::Complete { .. }) => {
                // The store is empty during the calls of `each`, so no later call decodes this
                // frame again if one of them panics.
                let mut frame = mem::take(&mut self.partial);
                let payload = frame.get(tpkt::HEADER_LEN..).unwrap_or_default();
                let result = decode_tpdu(payload, &mut self.tsdus, layers);
                frame.clear();
                self.partial = frame;
                result
            }
            Ok(Frame::Incomplete { .. }) => Ok(()),
            Err(error) => {
                self.drop_frame(bytes, layers.contexts);
                Err(error)
            }
        }
    }

    /// Moves `count` octets from `bytes` to the partial frame. The header or the frame then needs
    /// `needed` more octets.
    fn store(
        &mut self,
        bytes: &mut &[u8],
        count: usize,
        needed: usize,
        contexts: &mut Contexts,
    ) -> Result<(), DecodeError> {
        let input = *bytes;
        let (octets, rest) = input.split_at_checked(count).unwrap_or((input, &[]));
        let len = self.partial.len().saturating_add(octets.len());
        if cotp::append(&mut self.partial, octets, len.saturating_add(needed)).is_err() {
            self.drop_frame(bytes, contexts);
            return Err(error(DecodeErrorKind::SizeLimit, Layer::Tpkt));
        }
        *bytes = rest;
        Ok(())
    }

    /// Drops the frame that starts with the partial frame, or with `bytes` if there is none. The
    /// frame continues in `bytes`. Without its length, the framing is lost.
    fn drop_frame(&mut self, bytes: &mut &[u8], contexts: &mut Contexts) {
        let stored = self.partial.len();
        let start: &[u8] = if stored == 0 { bytes } else { &self.partial };
        if let Some(len) = tpkt::frame_len(start) {
            // The first three octets after the header are in this frame, not in the next one.
            let known = self.partial.iter().chain(*bytes);
            self.tsdus.lose_tpdu(known.skip(tpkt::HEADER_LEN), contexts);
            self.partial.clear();
            self.to_drop = len.saturating_sub(stored);
        } else {
            self.lose_framing(contexts);
        }
        self.drop_octets(bytes);
    }

    /// Moves `bytes` past the octets of a dropped frame, or past all octets if the framing is lost.
    fn drop_octets(&mut self, bytes: &mut &[u8]) {
        if self.is_lost {
            *bytes = &[];
        }
        let count = self.to_drop.min(bytes.len());
        self.to_drop = self.to_drop.saturating_sub(count);
        *bytes = bytes.get(count..).unwrap_or_default();
    }

    /// Applies a gap of one octet or more.
    fn gap(&mut self, missing: u64, contexts: &mut Contexts) {
        if !self.partial.is_empty() {
            self.drop_frame(&mut &[][..], contexts);
        }
        let left = usize::try_from(missing).map(|missing| self.to_drop.checked_sub(missing));
        match left {
            Ok(Some(left)) => self.to_drop = left,
            _ => self.lose_framing(contexts),
        }
    }

    fn lose_framing(&mut self, contexts: &mut Contexts) {
        self.restart(contexts);
        self.is_lost = true;
    }

    /// Drops all that the stream holds. The next octet starts a frame, but it can be in the middle
    /// of a TSDU.
    fn restart(&mut self, contexts: &mut Contexts) {
        self.partial.clear();
        self.to_drop = 0;
        self.is_lost = false;
        self.tsdus.lose(false, contexts);
    }
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("stored", &self.partial.len())
            .field("to_drop", &self.to_drop)
            .field("framing_lost", &self.is_lost)
            .field("tsdus", &self.tsdus)
            .finish()
    }
}

/// Decodes the frame at the start of the input. Like [`tpkt::decode`], but an error always comes
/// with the length of the frame, if the frame has one: the strict mode can reject the reserved
/// octet before the length arrives.
fn decode_frame<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Frame<'a>, DecodeError> {
    let result = tpkt::decode(input, ctx);
    let needed = tpkt::HEADER_LEN.saturating_sub(input.len());
    match result {
        Err(DecodeError {
            kind: DecodeErrorKind::Rejected(_),
            ..
        }) if needed > 0 => Ok(Frame::Incomplete { needed }),
        _ => result,
    }
}

/// Decodes the payload of a frame, and the TSDU that it completes. An error drops the full TSDU.
fn decode_tpdu(
    payload: &[u8],
    tsdus: &mut Tsdus,
    layers: &mut Layers<'_>,
) -> Result<(), DecodeError> {
    let tpdu = match cotp::decode(payload, &mut layers.ctx) {
        Ok(tpdu) => tpdu,
        Err(error) => {
            tsdus.lose_tpdu(payload.iter(), layers.contexts);
            return Err(error);
        }
    };
    let side = tsdus.side;
    // The reassembler gets the TPDU before `each` does, so it is complete if `each` panics. After
    // an error of its own or of a layer above it, it already has the state that `lose_tpdu` gives.
    let joined = match tpdu {
        Tpdu::Data(data) => tsdus.push(&data, layers.ctx.limits, layers.contexts),
        _ => Ok(None),
    };
    (layers.each)(Event::Tpdu(tpdu));
    joined?.map_or(Ok(()), |tsdu| layers.decode_tsdu(side, tsdu))
}

/// The TSDUs of one side.
#[derive(Debug)]
struct Tsdus {
    side: Side,
    reassembler: Reassembler,
}

impl Tsdus {
    fn push<'s>(
        &'s mut self,
        data: &Data<'s>,
        limits: &Limits,
        contexts: &mut Contexts,
    ) -> Result<Option<&'s [u8]>, DecodeError> {
        let joined = self.reassembler.push(data, limits);
        if joined.is_err() {
            contexts.tsdu_lost(self.side);
        }
        joined
    }

    /// Drops the TSDU of a TPDU that is lost. `octets` are the first octets of the TPDU, as far as
    /// they are known.
    ///
    /// The peer can read a TPDU in a different way than the decoder. It can accept a data TPDU with
    /// one of the codes `F1` to `FF`, and it can ignore one with a wrong length indicator. The EOT
    /// mark therefore counts only in a header that is correct.
    fn lose_tpdu<'a>(&mut self, mut octets: impl Iterator<Item = &'a u8>, contexts: &mut Contexts) {
        match (octets.next(), octets.next(), octets.next()) {
            (Some(&DT_LI), Some(&cotp::CODE_DT), Some(mark)) => {
                self.lose(mark & cotp::EOT != 0, contexts);
            }
            (_, Some(..cotp::CODE_DT), _) => {}
            _ => self.lose(false, contexts),
        }
    }

    /// Drops the TSDU in progress, as [`Reassembler::tpdu_lost`] does.
    fn lose(&mut self, eot: bool, contexts: &mut Contexts) {
        self.reassembler.tpdu_lost(eot);
        contexts.tsdu_lost(self.side);
    }
}

/// The state of the presentation layer, for both sides.
#[derive(Debug)]
struct Contexts {
    map: ContextMap,
    /// `true` if the sink got the deviation for the assumed identifier of ACSE, since the last
    /// change of the map to `Assumed`.
    is_acse_reported: bool,
    /// The same for the assumed identifier of MMS.
    is_mms_reported: bool,
}

impl Contexts {
    /// Applies the loss of a TSDU. If it is one of the caller, it can be a CONNECT, which starts a
    /// new session connection with other contexts.
    fn tsdu_lost(&mut self, side: Side) {
        if side == Side::Caller {
            self.assume();
        }
    }

    /// Changes the map to `Assumed`. The next use of each assumed identifier gives a new report.
    fn assume(&mut self) {
        if self.map != ContextMap::Assumed {
            *self = Self {
                map: ContextMap::Assumed,
                is_acse_reported: false,
                is_mms_reported: false,
            };
        }
    }
}

/// The meaning of the identifiers of the presentation contexts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContextMap {
    /// The first TSDU of the caller did not arrive yet. The usual identifiers apply.
    Pending,
    /// The CP in the first TSDU of the caller gave these identifiers.
    Negotiated { acse: i64, mms: i64 },
    /// The usual identifiers apply, and no later CP changes that.
    Assumed,
}

impl ContextMap {
    /// Returns `Assumed` if the CP does not have both contexts, or if two of its contexts have the
    /// same identifier.
    fn of(cp: &presentation::Cp<'_>) -> Self {
        // `Limits::max_presentation_contexts` is a `u8`, so a CP does not have more contexts.
        let mut ids = [0; u8::MAX as usize];
        let mut count = 0_usize;
        let (mut acse, mut mms) = (None, None);
        for (slot, context) in ids.iter_mut().zip(cp.contexts()) {
            *slot = context.id;
            count = count.saturating_add(1);
            if context.abstract_syntax.arcs().eq(ACSE_SYNTAX) {
                acse = acse.or(Some(context.id));
            } else if context.abstract_syntax.arcs().eq(MMS_SYNTAX) {
                mms = mms.or(Some(context.id));
            }
        }
        let ids = ids.get_mut(..count).unwrap_or_default();
        ids.sort_unstable();
        match (acse, mms) {
            (Some(acse), Some(mms)) if ids.is_sorted_by(|id, next| id < next) => {
                Self::Negotiated { acse, mms }
            }
            _ => Self::Assumed,
        }
    }
}

/// The abstract syntax of a presentation context.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Syntax {
    Acse,
    Mms,
}

/// The layers above the transport layer, for one call of [`Dissector::push`].
struct Layers<'p> {
    contexts: &'p mut Contexts,
    ctx: DecodeCtx<'p>,
    each: &'p mut dyn FnMut(Event<'_>),
}

impl Layers<'_> {
    fn decode_tsdu(&mut self, side: Side, tsdu: &[u8]) -> Result<(), DecodeError> {
        let spdu = match session::decode(tsdu, &mut self.ctx) {
            Ok(spdu) => spdu,
            Err(error) => {
                self.contexts.tsdu_lost(side);
                return Err(error);
            }
        };
        (self.each)(Event::Spdu(spdu));
        let is_caller = side == Side::Caller;
        let is_first = is_caller && self.contexts.map == ContextMap::Pending;
        // A later CONNECT starts a new session connection, so the old map does not apply to it.
        if is_first || (is_caller && matches!(spdu, Spdu::Connect(_))) {
            self.contexts.assume();
        }
        let result = self.decode_ppdu(&spdu, is_first);
        // The next session connection on this transport connection can have other contexts.
        if matches!(
            spdu,
            Spdu::Refuse(_) | Spdu::Disconnect(_) | Spdu::Abort(_) | Spdu::AbortAccept
        ) {
            self.contexts.assume();
        }
        result
    }

    /// Decodes the PPDU of an SPDU, if there is one, and its user data. `is_first` is `true` for
    /// the first TSDU of the caller.
    fn decode_ppdu(&mut self, spdu: &Spdu<'_>, is_first: bool) -> Result<(), DecodeError> {
        let ppdu = match *spdu {
            Spdu::Connect(ConnectAccept { user_data, .. })
            | Spdu::Accept(ConnectAccept { user_data, .. })
            | Spdu::Refuse(Refuse {
                reason: Some(REASON_WITH_CPR),
                reason_data: user_data,
                ..
            })
            | Spdu::Finish(session::Release { user_data, .. })
            | Spdu::Disconnect(session::Release { user_data, .. })
            | Spdu::NotFinished(session::Release { user_data, .. })
            | Spdu::Abort(session::Release { user_data, .. })
            | Spdu::Data(user_data) => user_data,
            Spdu::Refuse(_) | Spdu::AbortAccept => return Ok(()),
        };
        if ppdu.is_empty() {
            return Ok(());
        }
        let user_data = match spdu {
            Spdu::Connect(_) => {
                let cp = presentation::decode_cp(ppdu, &mut self.ctx)?;
                if is_first {
                    self.contexts.map = ContextMap::of(&cp);
                }
                (self.each)(Event::Cp(cp));
                cp.user_data
            }
            Spdu::Accept(_) => {
                let cpa = presentation::decode_cpa(ppdu, &mut self.ctx)?;
                (self.each)(Event::Cpa(cpa));
                cpa.user_data
            }
            Spdu::Refuse(_) => {
                let cpr = presentation::decode_cpr(ppdu, &mut self.ctx)?;
                (self.each)(Event::Cpr(cpr));
                cpr.user_data
            }
            Spdu::Abort(_) => {
                let abort = presentation::decode_abort(ppdu, &mut self.ctx)?;
                (self.each)(Event::PresentationAbort(abort));
                match abort {
                    presentation::Abort::User { user_data } => user_data,
                    presentation::Abort::Provider { .. } => None,
                }
            }
            // The user data of the other SPDUs has no PPDU around it.
            _ => Some(ppdu),
        };
        user_data.map_or(Ok(()), |user_data| self.decode_user_data(user_data))
    }

    fn decode_user_data(&mut self, user_data: &[u8]) -> Result<(), DecodeError> {
        // The decoder reports no deviations, and the closure needs the sink.
        let mut no_sink = Discard;
        let mut ctx = DecodeCtx::new(self.ctx.mode, self.ctx.limits, &mut no_sink);
        let mut result = Ok(());
        presentation::decode_user_data(user_data, &mut ctx, &mut |pdv| {
            if result.is_ok() {
                result = self.decode_pdv(&pdv);
            }
        })?;
        result
    }

    fn decode_pdv(&mut self, pdv: &Pdv<'_>) -> Result<(), DecodeError> {
        let syntax = self.syntax_of(pdv.context_id, Layer::Presentation)?;
        let PdvValue::SingleAsn1(value) = pdv.value else {
            return Err(error(DecodeErrorKind::InvalidValue, Layer::Presentation));
        };
        if syntax == Syntax::Mms {
            return self.decode_mms(value);
        }
        let apdu = acse::decode(value, &mut self.ctx)?;
        (self.each)(Event::Acse(apdu));
        let information = match apdu {
            Apdu::Aarq(aarq) => aarq.user_information,
            Apdu::Aare(aare) => aare.user_information,
            Apdu::Rlrq(release) | Apdu::Rlre(release) => release.user_information,
            Apdu::Abrt(abort) => abort.user_information,
        };
        let Some(information) = information else {
            return Ok(());
        };
        if let Some(id) = information.indirect_reference
            && self.syntax_of(id, Layer::Acse)? != Syntax::Mms
        {
            return Err(error(DecodeErrorKind::InvalidValue, Layer::Acse));
        }
        self.decode_mms(information.single_asn1)
    }

    fn decode_mms(&mut self, value: &[u8]) -> Result<(), DecodeError> {
        let pdu = mms::decode(value, &mut self.ctx)?;
        (self.each)(Event::Mms(pdu));
        Ok(())
    }

    /// Returns the abstract syntax of a context. `layer` is the layer that names the context.
    fn syntax_of(&mut self, id: i64, layer: Layer) -> Result<Syntax, DecodeError> {
        let unknown = error(DecodeErrorKind::InvalidValue, layer);
        if let ContextMap::Negotiated { acse, mms } = self.contexts.map {
            return match id {
                id if id == acse => Ok(Syntax::Acse),
                id if id == mms => Ok(Syntax::Mms),
                _ => Err(unknown),
            };
        }
        let (syntax, is_reported) = match id {
            USUAL_ACSE_ID => (Syntax::Acse, &mut self.contexts.is_acse_reported),
            USUAL_MMS_ID => (Syntax::Mms, &mut self.contexts.is_mms_reported),
            _ => return Err(unknown),
        };
        if !*is_reported {
            let deviation = Deviation::PresentationContextAssumed { id };
            self.ctx.tolerate(deviation, Layer::Presentation, 0)?;
            *is_reported = true;
        }
        Ok(syntax)
    }
}

/// Makes an error of the dissector itself. It has no offset, because the decoded values do not have
/// their positions.
const fn error(kind: DecodeErrorKind, layer: Layer) -> DecodeError {
    DecodeError {
        kind,
        layer,
        offset: 0,
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::{Index, select};

    use super::*;
    use crate::acse::{Aare, Aarq, External};
    use crate::ber::{Oid, Tag, Writer};
    use crate::dialect::Discard;
    use crate::error::EncodeError;
    use crate::mms::service::Request;
    use crate::presentation::{CpParams, CpaParams};
    use crate::testdata::{ACCEPT, CC, CONNECT, CR, DATA, DATA_MMS, hex};

    const MODES: [Mode; 2] = [Mode::Strict, Mode::Tolerant];

    /// The arcs of the two abstract syntaxes.
    const ACSE: &[u64] = &[2, 2, 1, 0, 1];
    const MMS: &[u64] = &[1, 0, 9506, 2, 1];

    /// The events of a data TSDU with one MMS PDU, in one TPDU.
    const DATA_EVENTS: [&str; 3] = ["dt", "data", "mms"];

    /// Returns the octets that `write` writes to an empty writer.
    fn encoded(write: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
        let mut buf = vec![0; 70_000];
        let mut w = Writer::new(&mut buf);
        write(&mut w).unwrap();
        w.as_bytes().to_vec()
    }

    /// Returns a TPKT frame.
    fn frame(payload: &[u8]) -> Vec<u8> {
        encoded(|w| {
            w.prepend(payload)?;
            tpkt::wrap(w)
        })
    }

    /// Returns a TPKT frame with a data TPDU.
    fn dt(eot: bool, payload: &[u8]) -> Vec<u8> {
        encoded(|w| {
            w.prepend(payload)?;
            cotp::wrap_data(w, eot)?;
            tpkt::wrap(w)
        })
    }

    fn tpkt_dt(tsdu: &[u8]) -> Vec<u8> {
        dt(true, tsdu)
    }

    /// Returns one TPKT frame for each part of a TSDU. Only the last one has the EOT mark.
    fn tpkt_dt_parts(parts: &[&[u8]]) -> Vec<u8> {
        let (last, first) = parts.split_last().unwrap();
        let first = first.iter().flat_map(|part| dt(false, part));
        first.chain(dt(true, last)).collect()
    }

    /// Returns a frame with an RLRQ that has this MMS PDU in its user information.
    fn rlrq_with(pdu: &[u8]) -> Vec<u8> {
        let release = Apdu::Rlrq(acse::Release {
            user_information: Some(External::new(pdu)),
            ..acse::Release::default()
        });
        data(1, &apdu(&release))
    }

    /// Returns user data with one PDV that holds one element.
    fn user_data(context_id: i64, value: &[u8]) -> Vec<u8> {
        encoded(|w| {
            w.prepend(value)?;
            presentation::wrap_user_data(w, context_id)
        })
    }

    fn apdu(apdu: &Apdu<'_>) -> Vec<u8> {
        encoded(|w| apdu.encode(w))
    }

    /// Returns a frame with one TSDU that holds this SPDU.
    fn spdu(spdu: &Spdu<'_>) -> Vec<u8> {
        tpkt_dt(&encoded(|w| spdu.encode(w)))
    }

    /// Returns a frame with a data TSDU that has one PDV.
    fn data(context_id: i64, value: &[u8]) -> Vec<u8> {
        spdu(&Spdu::Data(&user_data(context_id, value)))
    }

    /// Returns a frame with a CONNECT that has a CP with these contexts.
    fn connect(contexts: &[(i64, &[u64])]) -> Vec<u8> {
        let params = CpParams {
            contexts,
            ..CpParams::default()
        };
        connect_with(&encoded(|w| presentation::wrap_cp(w, &params)))
    }

    /// Returns a frame with a CONNECT that has this user data.
    fn connect_with(user_data: &[u8]) -> Vec<u8> {
        spdu(&Spdu::Connect(ConnectAccept {
            user_data,
            ..ConnectAccept::default()
        }))
    }

    fn release(user_data: &[u8]) -> session::Release<'_> {
        session::Release {
            user_data,
            ..session::Release::default()
        }
    }

    /// The context name 1.0.9506.2.3.
    fn context_name() -> Oid<'static> {
        Oid::from_content(&[0x28, 0xCA, 0x22, 0x02, 0x03]).unwrap()
    }

    /// Returns an AARQ with user information that has this indirect reference.
    fn aarq(indirect_reference: Option<i64>) -> Vec<u8> {
        apdu(&Apdu::Aarq(Aarq {
            user_information: Some(External {
                indirect_reference,
                ..External::new(DATA_MMS)
            }),
            ..Aarq::new(context_name())
        }))
    }

    fn error(kind: DecodeErrorKind, layer: Layer, offset: usize) -> DecodeError {
        DecodeError {
            kind,
            layer,
            offset,
        }
    }

    fn assumed(id: i64) -> Deviation {
        Deviation::PresentationContextAssumed { id }
    }

    /// The error of the strict mode for a PDV with no negotiation.
    fn assumed_error(id: i64) -> DecodeError {
        let kind = DecodeErrorKind::Rejected(assumed(id));
        error(kind, Layer::Presentation, 0)
    }

    fn invalid(layer: Layer) -> DecodeError {
        error(DecodeErrorKind::InvalidValue, layer, 0)
    }

    fn name(event: &Event<'_>) -> &'static str {
        match event {
            Event::Tpdu(Tpdu::ConnectRequest(_)) => "cr",
            Event::Tpdu(Tpdu::ConnectConfirm(_)) => "cc",
            Event::Tpdu(Tpdu::Data(_)) => "dt",
            Event::Tpdu(Tpdu::DisconnectRequest(_)) => "dr",
            Event::Spdu(Spdu::Connect(_)) => "connect",
            Event::Spdu(Spdu::Accept(_)) => "accept",
            Event::Spdu(Spdu::Refuse(_)) => "refuse",
            Event::Spdu(Spdu::Finish(_)) => "finish",
            Event::Spdu(Spdu::Disconnect(_)) => "disconnect",
            Event::Spdu(Spdu::NotFinished(_)) => "not-finished",
            Event::Spdu(Spdu::Abort(_)) => "abort",
            Event::Spdu(Spdu::AbortAccept) => "abort-accept",
            Event::Spdu(Spdu::Data(_)) => "data",
            Event::Cp(_) => "cp",
            Event::Cpa(_) => "cpa",
            Event::Cpr(_) => "cpr",
            Event::PresentationAbort(presentation::Abort::User { .. }) => "aru",
            Event::PresentationAbort(presentation::Abort::Provider { .. }) => "arp",
            Event::Acse(Apdu::Aarq(_)) => "aarq",
            Event::Acse(Apdu::Aare(_)) => "aare",
            Event::Acse(Apdu::Rlrq(_)) => "rlrq",
            Event::Acse(Apdu::Rlre(_)) => "rlre",
            Event::Acse(Apdu::Abrt(_)) => "abrt",
            Event::Mms(_) => "mms",
        }
    }

    /// Returns the record of an event with this MMS PDU, as [`drain`] writes it.
    fn mms_record(octets: &[u8]) -> String {
        let (limits, mut sink) = (Limits::default(), Discard);
        let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
        let pdu = mms::decode(octets, &mut ctx).unwrap();
        format!("mms {:?}", Event::Mms(pdu))
    }

    /// Returns the name of each event. An event is recorded as its name, a space, and its content.
    fn names(events: &[String]) -> Vec<&str> {
        let parts = events.iter().map(|event| event.split_once(' ').unwrap());
        parts.map(|(name, _)| name).collect()
    }

    /// Returns the count of octets that the dissector stores for a side.
    fn stored(d: &Dissector, side: Side) -> usize {
        d.stream(side).partial.len()
    }

    /// Calls `push` until it used all octets, and collects each error.
    fn drain(
        d: &mut Dissector,
        side: Side,
        mut bytes: &[u8],
        sink: &mut dyn DeviationSink,
        seen: &mut Vec<String>,
    ) -> Vec<DecodeError> {
        let mut errors = vec![];
        while !bytes.is_empty() {
            let before = bytes.len();
            let mut each = |event: Event<'_>| seen.push(format!("{} {event:?}", name(&event)));
            match d.push(side, &mut bytes, sink, &mut each) {
                Ok(()) => assert_eq!(bytes, []),
                Err(error) => errors.push(error),
            }
            assert!(bytes.len() < before);
            assert!(stored(d, side) <= usize::from(d.limits.max_tpkt_len));
        }
        errors
    }

    fn feed_with(
        d: &mut Dissector,
        side: Side,
        bytes: &[u8],
        deviations: &mut Vec<Deviation>,
        seen: &mut Vec<String>,
    ) {
        assert_eq!(drain(d, side, bytes, deviations, seen), []);
    }

    fn feed(d: &mut Dissector, side: Side, bytes: &[u8], seen: &mut Vec<String>) {
        assert_eq!(drain(d, side, bytes, &mut Discard, seen), []);
    }

    /// Returns the events of these octets of the caller, with one call for each part.
    fn events_of(parts: &[&[u8]]) -> Vec<String> {
        let mut d = Dissector::new(Mode::Strict, Limits::default());
        let mut seen = Vec::new();
        for part in parts {
            feed(&mut d, Side::Caller, part, &mut seen);
        }
        seen
    }

    /// A dissector with all of its results since the last look at them.
    struct Run {
        d: Dissector,
        /// The side of `push`, `gap`, `resync`, and `is_lost`.
        side: Side,
        seen: Vec<String>,
        errors: Vec<DecodeError>,
        deviations: Vec<Deviation>,
    }

    impl Run {
        fn new(mode: Mode) -> Self {
            Self::with_limits(mode, Limits::default())
        }

        fn with_limits(mode: Mode, limits: Limits) -> Self {
            Self {
                d: Dissector::new(mode, limits),
                side: Side::Caller,
                seen: vec![],
                errors: vec![],
                deviations: vec![],
            }
        }

        /// Makes a dissector that already has the context map of the capture. It uses the called
        /// side, because a loss on the side of the caller clears the map.
        fn connected(mode: Mode, limits: Limits) -> Self {
            let mut run = Self::with_limits(mode, limits);
            run.d.contexts.map = ContextMap::Negotiated { acse: 1, mms: 3 };
            run.side = Side::Called;
            run
        }

        fn push(&mut self, bytes: &[u8]) -> &mut Self {
            self.push_from(self.side, bytes)
        }

        fn push_from(&mut self, side: Side, bytes: &[u8]) -> &mut Self {
            let (sink, seen) = (&mut self.deviations, &mut self.seen);
            let errors = drain(&mut self.d, side, bytes, sink, seen);
            self.errors.extend(errors);
            self
        }

        fn gap(&mut self, missing: usize) -> &mut Self {
            self.d.gap(self.side, u64::try_from(missing).unwrap());
            self
        }

        fn resync(&mut self) -> &mut Self {
            self.d.resync(self.side);
            self
        }

        fn is_lost(&self) -> bool {
            self.d.framing_lost(self.side)
        }

        fn stream(&self) -> &Stream {
            self.d.stream(self.side)
        }

        /// Asserts the events and the errors since the last call of this function.
        #[track_caller]
        fn gives(&mut self, events: &[&str], errors: &[DecodeError]) -> &mut Self {
            assert_eq!(names(&self.seen), events);
            assert_eq!(self.errors, errors);
            self.seen.clear();
            self.errors.clear();
            self
        }
    }

    #[test]
    fn decodes_the_handshake_and_the_first_request() {
        let mut d = Dissector::new(Mode::Strict, Limits::default());
        let mut seen = Vec::new();
        feed(&mut d, Side::Caller, &frame(CR), &mut seen);
        feed(&mut d, Side::Called, &frame(CC), &mut seen);
        feed(&mut d, Side::Caller, &tpkt_dt(CONNECT), &mut seen);
        feed(&mut d, Side::Called, &tpkt_dt(ACCEPT), &mut seen);
        feed(&mut d, Side::Caller, &tpkt_dt(DATA), &mut seen);
        assert_eq!(
            names(&seen),
            [
                "cr", "cc", "dt", "connect", "cp", "aarq", "mms", "dt", "accept", "cpa", "aare",
                "mms", "dt", "data", "mms"
            ]
        );
        assert_eq!(seen[14], mms_record(DATA_MMS));
    }

    #[test]
    fn gives_a_decoded_mms_pdu() {
        for mode in MODES {
            let mut run = Run::connected(mode, Limits::default());
            let mut requests = vec![];
            let mut each = |event: Event<'_>| {
                if let Event::Mms(Pdu::ConfirmedRequest(request)) = event {
                    requests.push((request.invoke_id, request.service == Request::Identify));
                }
            };
            let frame = tpkt_dt(DATA);
            let result = run
                .d
                .push(run.side, &mut &frame[..], &mut Discard, &mut each);
            assert_eq!((result, requests), (Ok(()), vec![(4431, true)]));
        }
    }

    #[test]
    fn one_octet_at_a_time_gives_the_same_events() {
        let stream: Vec<u8> = [frame(CR), tpkt_dt(CONNECT), tpkt_dt(DATA)].concat();
        let whole = events_of(&[&stream[..]]);
        let single: Vec<&[u8]> = stream.iter().map(core::slice::from_ref).collect();
        assert_eq!(events_of(&single), whole);
        assert_eq!(whole.len(), 9);
    }

    #[test]
    fn a_tsdu_that_is_split_inside_a_length_decodes() {
        // ACCEPT in two DT TPDUs. Octet 18 is the second length octet of the CPA, so the split is
        // inside a length.
        let (first, second) = (&ACCEPT[..18], &ACCEPT[18..]);
        let mut d = Dissector::new(Mode::Strict, Limits::default());
        let mut seen = Vec::new();
        feed(&mut d, Side::Caller, &tpkt_dt(CONNECT), &mut seen);
        seen.clear();
        // The first DT has no EOT mark.
        let parts = tpkt_dt_parts(&[first, second]);
        feed(&mut d, Side::Called, &parts, &mut seen);
        assert_eq!(names(&seen), ["dt", "dt", "accept", "cpa", "aare", "mms"]);
    }

    #[test]
    fn a_stream_that_starts_after_the_handshake() {
        let mut d = Dissector::new(Mode::Tolerant, Limits::default());
        let (mut seen, mut deviations) = (Vec::new(), Vec::new());
        let stream = tpkt_dt(DATA);
        feed_with(&mut d, Side::Caller, &stream, &mut deviations, &mut seen);
        assert_eq!(names(&seen), ["dt", "data", "mms"]);
        assert_eq!(
            deviations,
            vec![Deviation::PresentationContextAssumed { id: 3 }]
        );
        let mut strict = Dissector::new(Mode::Strict, Limits::default());
        let mut bytes = &stream[..];
        let err = strict
            .push(Side::Caller, &mut bytes, &mut Discard, &mut |_| {})
            .unwrap_err();
        assert_eq!(
            err.kind,
            DecodeErrorKind::Rejected(Deviation::PresentationContextAssumed { id: 3 })
        );
        assert_eq!(bytes, []);
    }

    #[test]
    fn the_state_types_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<Dissector>();
        assert_send_sync::<Reassembler>();
        assert_send_sync::<DecodeError>();
        assert_send_sync::<EncodeError>();
    }

    #[test]
    fn an_error_does_not_block_the_next_frame() {
        let mut d = Dissector::new(Mode::Tolerant, Limits::default());
        let bad = frame(&[0x02, 0x70, 0x80]);
        let mut bytes = &bad[..];
        assert!(
            d.push(Side::Caller, &mut bytes, &mut Discard, &mut |_| {})
                .is_err()
        );
        let mut seen = Vec::new();
        feed(&mut d, Side::Caller, &frame(CR), &mut seen);
        assert_eq!(names(&seen), ["cr"]);
    }

    #[test]
    fn each_side_has_its_own_state() {
        for [side, other] in [[Side::Caller, Side::Called], [Side::Called, Side::Caller]] {
            // The assumed identifiers are the ones of `DATA`, so a loss has no effect on the
            // events.
            let mut run = Run::new(Mode::Tolerant);
            let request = tpkt_dt_parts(&[&DATA[..8], &DATA[8..]]);
            // One side stops in the middle of a frame, in the middle of a TSDU.
            run.push_from(side, &request[..20]).gives(&["dt"], &[]);
            run.push_from(other, &tpkt_dt(DATA))
                .gives(&DATA_EVENTS, &[]);
            assert_eq!([side, other].map(|side| stored(&run.d, side)), [5, 0]);
            run.push_from(side, &request[20..]).gives(&DATA_EVENTS, &[]);

            run.push_from(other, &[0x02]);
            run.errors.clear();
            assert_eq!(
                [side, other].map(|side| run.d.framing_lost(side)),
                [false, true]
            );
            run.push_from(side, &tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
            run.push_from(other, &tpkt_dt(DATA)).gives(&[], &[]);
            run.d.gap(side, 1);
            run.d.resync(other);
            assert_eq!(
                [side, other].map(|side| run.d.framing_lost(side)),
                [true, false]
            );
        }
    }

    // The store.

    #[test]
    fn complete_frames_leave_no_stored_octets() {
        let mut run = Run::connected(Mode::Strict, Limits::default());
        run.push(&tpkt_dt(DATA).repeat(100));
        run.gives(&DATA_EVENTS.repeat(100), &[]);
        assert_eq!(stored(&run.d, run.side), 0);
        assert_eq!(run.stream().partial.capacity(), 0);
    }

    #[test]
    fn a_frame_in_two_parts_stores_only_its_first_part() {
        let data = tpkt_dt(DATA);
        for cut in 0..data.len() {
            let mut run = Run::connected(Mode::Strict, Limits::default());
            run.push(&[&data, &data, &data[..cut]].concat());
            run.gives(&DATA_EVENTS.repeat(2), &[]);
            assert_eq!(stored(&run.d, run.side), cut);
            run.push(&[&data[cut..], &data].concat());
            run.gives(&DATA_EVENTS.repeat(2), &[]);
            assert_eq!(stored(&run.d, run.side), 0);
            assert!(run.stream().partial.capacity() <= data.len());
        }
    }

    #[test]
    fn the_store_grows_only_for_octets_that_arrived() {
        let mut run = Run::new(Mode::Strict);
        let mut capacities = vec![];
        let long = [&[0x03, 0x00, 0xFF, 0xFF], &vec![0xEE; 65_531][..]].concat();
        for (index, part) in long[..65_534].as_chunks::<7>().0.iter().enumerate() {
            run.push(part);
            let (len, capacity) = ((index + 1) * 7, run.stream().partial.capacity());
            assert_eq!(stored(&run.d, run.side), len);
            assert!((len..=len * 2).contains(&capacity), "{len}, {capacity}");
            capacities.push(capacity);
        }
        run.gives(&[], &[]);
        assert_eq!(stored(&run.d, run.side), 65_534);
        // The store doubles, so it grows 15 times for the 9,362 parts.
        capacities.dedup();
        assert!(capacities.len() <= 15, "{capacities:?}");
        assert_eq!(run.stream().partial.capacity(), 65_535);
        run.push(&long[65_534..]);
        run.gives(&[], &[error(DecodeErrorKind::UnknownPdu, Layer::Cotp, 1)]);
        assert_eq!(stored(&run.d, run.side), 0);
    }

    #[test]
    fn the_store_keeps_its_memory_within_the_limit() {
        let limits = Limits::default().with_max_tpkt_len(100);
        let mut run = Run::connected(Mode::Strict, limits);
        let capacity = |run: &Run| run.stream().partial.capacity();
        // Frames of 61 octets and of 100 octets, each one with an unknown code.
        let [short, long] = [57, 96].map(|len| frame(&[&[2, 0x70], &vec![0; len][2..]].concat()));
        let unknown = [error(DecodeErrorKind::UnknownPdu, Layer::Cotp, 1)];

        run.push(&short[..60]).gives(&[], &[]);
        assert_eq!(capacity(&run), 60);
        // Two times the capacity is more than the frame needs.
        run.push(&short[60..]).gives(&[], &unknown);
        assert_eq!(capacity(&run), 61);
        run.push(&long[..70]).gives(&[], &[]);
        assert_eq!(capacity(&run), 100);
        run.push(&long[70..]).gives(&[], &unknown);
        run.push(&short[..60])
            .push(&short[60..])
            .gives(&[], &unknown);
        assert_eq!(capacity(&run), 100);
    }

    #[test]
    fn bad_frames_do_not_fill_the_store() {
        let bad = frame(&[0x02, 0x70, 0x80]);
        let limits = Limits::default().with_max_tpkt_len(7);
        // This caller drops the octets after an error, so each call has one error.
        let segment = bad.repeat(208);
        let mut run = Run::with_limits(Mode::Strict, limits);
        for _ in 0..1_000 {
            let mut bytes = &segment[..];
            let push = run.d.push(run.side, &mut bytes, &mut Discard, &mut |_| {});
            assert_eq!(push.unwrap_err().kind, DecodeErrorKind::UnknownPdu);
            assert_eq!(bytes.len(), 207 * 7);
            assert_eq!(stored(&run.d, run.side), 0);
        }
        // This caller uses all octets. The length of a part is not a multiple of 7, so each part
        // ends at a different position in a frame.
        let stream = bad.repeat(1_455 * 1_000 / 7 + 1);
        for (index, part) in stream.as_chunks::<1_455>().0.iter().enumerate() {
            let stored_len = (index + 1) * 1_455 % 7;
            run.push(part);
            assert_eq!(stored(&run.d, run.side), stored_len);
            assert!(run.stream().partial.capacity() <= 7);
        }
        assert_eq!(run.errors.len(), 1_455 * 1_000 / 7);
        assert!(run.seen.is_empty() && !run.is_lost());
    }

    // Errors in a frame with a known length.

    #[test]
    fn after_an_error_the_octets_start_at_the_next_frame() {
        let (bad, good) = (frame(&[0x02, 0x70, 0x80]), tpkt_dt(DATA));
        let stream = [&bad[..], &good, &bad, &good].concat();
        for cut in 0..bad.len() {
            for mode in MODES {
                let mut run = Run::connected(mode, Limits::default());
                run.push(&stream[..cut]).gives(&[], &[]);
                let mut bytes = &stream[cut..];
                let mut seen = vec![];
                let mut push = |bytes: &mut &[u8]| {
                    let mut each = |event: Event<'_>| seen.push(name(&event));
                    run.d.push(run.side, bytes, &mut Discard, &mut each)
                };
                let unknown = Err(error(DecodeErrorKind::UnknownPdu, Layer::Cotp, 1));
                assert_eq!(push(&mut bytes), unknown);
                assert_eq!(bytes, [&good[..], &bad, &good].concat(), "{cut}");
                assert_eq!(push(&mut bytes), unknown);
                assert_eq!(bytes, good, "{cut}");
                assert_eq!(push(&mut bytes), Ok(()));
                assert_eq!(bytes, []);
                assert_eq!(push(&mut bytes), Ok(()));
                assert_eq!(seen, DATA_EVENTS.repeat(2));
            }
        }
    }

    #[test]
    fn an_error_above_the_transport_layer_comes_after_the_events_of_the_lower_layers() {
        // The CP has no mode selector.
        let missing = invalid(Layer::Presentation);
        let mut run = Run::connected(Mode::Strict, Limits::default());
        run.push(&connect_with(&[0x31, 0x00]))
            .gives(&["dt", "connect"], &[missing]);
        run.push(&tpkt_dt(&[0x63, 0x00])).gives(
            &["dt"],
            &[error(DecodeErrorKind::UnknownPdu, Layer::Session, 0)],
        );
        run.push(&data(1, &[0x65, 0x00])).gives(
            &["dt", "data"],
            &[error(DecodeErrorKind::UnknownPdu, Layer::Acse, 0)],
        );
        run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
    }

    #[test]
    fn an_error_in_an_mms_pdu_names_the_mms_layer() {
        // An element that is not a PDU, a PDU with no invoke ID, and one that ends in its invoke
        // ID. The reader finds the last error.
        let cases: [(&[u8], DecodeError); 3] = [
            (
                &hex!("3000"),
                error(DecodeErrorKind::UnknownPdu, Layer::Mms, 0),
            ),
            (
                &hex!("a0028200"),
                error(DecodeErrorKind::InvalidTag, Layer::Mms, 2),
            ),
            (
                &hex!("a003020211"),
                error(DecodeErrorKind::Truncated, Layer::Ber, 2),
            ),
        ];
        for (octets, expected) in cases {
            for mode in MODES {
                let mut run = Run::connected(mode, Limits::default());
                run.push(&data(3, octets))
                    .gives(&["dt", "data"], &[expected]);
                run.push(&rlrq_with(octets))
                    .gives(&["dt", "data", "rlrq"], &[expected]);
                run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
                assert_eq!(run.deviations, []);
            }
        }
    }

    /// The value of the frame of `embedding`, which is an MMS PDU of the connection.
    const EMBEDDED_MMS: &[u8] = &[0xA0, 0x06, 0x02, 0x02, 0x0B, 0xAD, 0x82, 0x00];

    /// Returns a correct frame whose value holds the octets of two more full frames, and the offset
    /// of the first of these frames. Both are data TPDUs with the EOT mark, and the second one has
    /// a data TSDU. The value is an unconfirmed PDU with a service that the codec does not decode.
    fn embedding(reserved: u8) -> (Vec<u8>, usize) {
        let embedded = [tpkt_dt(&[0xEE]), data(3, EMBEDDED_MMS)].concat();
        let value = encoded(|w| {
            let start = w.mark();
            w.octets(Tag::context(1), &[&[0xAA; 60], &embedded[..]].concat())?;
            w.wrap(Tag::context(3).constructed(), start)
        });
        let mut frame = data(3, &value);
        frame[1] = reserved;
        let offset = frame.len().checked_sub(embedded.len()).unwrap();
        (frame, offset)
    }

    const RESERVED: Deviation = Deviation::TpktReservedNonZero;

    /// Returns the ways to make the dissector reject the frame of `embedding` in its header: the
    /// mode, the limits, the frame, and the error.
    fn rejected_headers() -> [(Mode, Limits, Vec<u8>, DecodeError); 4] {
        let small = Limits::default().with_max_tpkt_len(100);
        let length = error(DecodeErrorKind::InvalidLength, Layer::Tpkt, 2);
        let reserved = error(DecodeErrorKind::Rejected(RESERVED), Layer::Tpkt, 1);
        let ([correct, not_zero], strict) = ([0, 1].map(|octet| embedding(octet).0), Mode::Strict);
        [
            (strict, Limits::default(), not_zero.clone(), reserved),
            (strict, small, correct.clone(), length),
            (strict, small, not_zero, reserved),
            (Mode::Tolerant, small, correct, length),
        ]
    }

    #[test]
    fn the_embedding_frame_is_one_mms_pdu() {
        for mode in MODES {
            let mut run = Run::connected(mode, Limits::default());
            let (frame, offset) = embedding(0);
            run.push(&frame);
            assert_ne!(run.seen[2], mms_record(EMBEDDED_MMS));
            run.gives(&DATA_EVENTS, &[]);
            // The embedded octets are two full frames.
            run.push(&frame[offset..])
                .gives(&["dt", "dt", "data", "mms"], &[invalid_session()]);
        }
    }

    /// The error for a TSDU that holds the octet `EE`.
    fn invalid_session() -> DecodeError {
        error(DecodeErrorKind::UnknownPdu, Layer::Session, 0)
    }

    #[test]
    fn a_frame_with_a_rejected_header_is_dropped_by_its_length() {
        let next = tpkt_dt(DATA).repeat(2);
        for (mode, limits, frame, rejected) in rejected_headers() {
            for cut in 0..=frame.len() {
                let mut run = Run::connected(mode, limits);
                run.push(&frame[..cut]);
                // The error comes as soon as the header is complete.
                assert_eq!(run.errors.len(), usize::from(cut >= tpkt::HEADER_LEN));
                run.push(&[&frame[cut..], &next].concat());
                assert!(!run.is_lost());
                if (4..7).contains(&cut) {
                    // The EOT mark is not known, so the next TSDU is dropped too.
                    run.gives(&["dt", "dt", "data", "mms"], &[rejected]);
                } else {
                    run.gives(&DATA_EVENTS.repeat(2), &[rejected]);
                }
            }
        }
    }

    #[test]
    fn a_rejected_header_uses_the_octets_up_to_the_next_frame() {
        let next = tpkt_dt(DATA);
        for (mode, limits, frame, rejected) in rejected_headers() {
            for cut in 0..4 {
                let mut run = Run::connected(mode, limits);
                run.push(&frame[..cut]);
                let stream = [&frame[cut..], &next].concat();
                let mut bytes = &stream[..];
                let result = run.d.push(run.side, &mut bytes, &mut Discard, &mut |_| {});
                assert_eq!(result, Err(rejected));
                assert_eq!(bytes, next);
            }
        }
    }

    #[test]
    fn the_error_for_the_reserved_octet_waits_for_the_length() {
        let mut run = Run::connected(Mode::Strict, Limits::default());
        for octet in [0x03, 0xFF, 0x00] {
            run.push(&[octet]).gives(&[], &[]);
        }
        assert_eq!(stored(&run.d, run.side), 3);
        let rejected = error(DecodeErrorKind::Rejected(RESERVED), Layer::Tpkt, 1);
        run.push(&[0x08]).gives(&[], &[rejected]);
        assert_eq!(stored(&run.d, run.side), 0);
        run.push(&[0x02, 0x70, 0x80]).gives(&[], &[]);
        run.push(&[&[0xEE], &frame(CR)[..]].concat())
            .gives(&["cr"], &[]);
    }

    #[test]
    fn a_reserved_octet_is_one_deviation_in_the_tolerant_mode() {
        let mut stream = tpkt_dt(DATA);
        stream[1] = 0x01;
        let mut run = Run::connected(Mode::Tolerant, Limits::default());
        for octet in &stream {
            run.push(core::slice::from_ref(octet));
        }
        run.gives(&DATA_EVENTS, &[]);
        assert_eq!(run.deviations, [RESERVED]);
    }

    // The effect of a dropped frame on the TSDU in progress.

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Effect {
        /// The TSDU continues.
        Nothing,
        /// The next TPDU starts a new TSDU.
        LostWithEot,
        /// The TPDUs up to the next EOT mark are dropped.
        LostWithoutEot,
    }

    use Effect::{LostWithEot, LostWithoutEot, Nothing};

    /// Calls `drop_frame` in the middle of a TSDU, and returns the effect on that TSDU.
    fn effect(mode: Mode, limits: Limits, drop_frame: impl Fn(&mut Run)) -> Effect {
        let [rest, full] = [&DATA[8..], DATA].map(|tsdu| {
            let mut run = Run::connected(mode, limits);
            run.push(&dt(false, &DATA[..8])).gives(&["dt"], &[]);
            drop_frame(&mut run);
            run.seen.clear();
            run.errors.clear();
            run.push(&tpkt_dt(tsdu));
            // Each effect ends at the next EOT mark.
            let len = run.seen.len();
            run.push(&tpkt_dt(DATA));
            assert_eq!(names(&run.seen[len..]), DATA_EVENTS);
            run.seen.truncate(len);
            run.seen
        });
        match (&names(&rest)[..], &names(&full)[..]) {
            (["dt", "data", "mms"], ["dt", "data"]) => Nothing,
            (["dt"], ["dt", "data", "mms"]) => LostWithEot,
            (["dt"], ["dt"]) => LostWithoutEot,
            other => panic!("{other:?}"),
        }
    }

    /// Each row has a TPDU that the strict mode rejects, and the effect of a frame with it. The
    /// tolerant mode accepts only the first two.
    const REJECTED_TPDUS: [(&[u8], Effect); 14] = [
        (&[0x02, 0xF0, 0x81, 0xBB], LostWithEot),
        (&[0x02, 0xF0, 0x01, 0xBB], LostWithoutEot),
        // A wrong length indicator.
        (&[0x03, 0xF0, 0x80, 0xBB], LostWithoutEot),
        (&[0x03, 0xF0, 0x00, 0xBB], LostWithoutEot),
        (&[0x01, 0xF0, 0x80, 0xBB], LostWithoutEot),
        (&[0x00, 0xF0, 0x80, 0xBB], LostWithoutEot),
        (&[0xFF, 0xF0, 0x80, 0xBB], LostWithoutEot),
        // A code that a peer can read as data.
        (&[0x02, 0xF1, 0x80, 0xBB], LostWithoutEot),
        (&[0x02, 0xFF, 0x80, 0xBB], LostWithoutEot),
        // The other codes.
        (&[0x02, 0xEF, 0x80, 0xBB], Nothing),
        (&[0x02, 0x70, 0x80, 0xBB], Nothing),
        (&[0x02, 0x00, 0x80, 0xBB], Nothing),
        (&[0x06, 0x80, 0x00, 0x01], Nothing),
        (&[0x02, 0xE0, 0x80, 0xBB], Nothing),
    ];

    #[test]
    fn a_rejected_tpdu_has_the_effect_of_its_first_octets() {
        for (index, (tpdu, expected)) in REJECTED_TPDUS.into_iter().enumerate() {
            for mode in MODES {
                if mode == Mode::Tolerant && index < 2 {
                    continue;
                }
                let result = effect(mode, Limits::default(), |run| {
                    run.push(&frame(tpdu));
                    assert_eq!((run.seen.len(), run.errors.len()), (0, 1));
                });
                assert_eq!(result, expected, "{tpdu:02X?}, {mode:?}");
            }
        }
    }

    #[test]
    fn a_dropped_frame_has_the_effect_of_the_octets_that_are_known() {
        for (tpdu, full) in REJECTED_TPDUS {
            let partly = if full == Nothing {
                Nothing
            } else {
                LostWithoutEot
            };
            let known = [LostWithoutEot, LostWithoutEot, partly, full];
            for (count, expected) in known.into_iter().enumerate() {
                let tpkt = frame(tpdu);
                let (first, second) = tpkt.split_at_checked(tpkt::HEADER_LEN + count).unwrap();
                // The frame is in the store, and the gap is its rest.
                let in_store = effect(Mode::Strict, Limits::default(), |run| {
                    run.push(first).gap(second.len());
                    assert_eq!((run.seen.len(), run.errors.len()), (0, 0));
                });
                assert_eq!(in_store, expected, "{tpdu:02X?}, {count}");
                // The header is wrong, and the call holds this part of the frame.
                let mut bad = first.to_vec();
                bad[1] = 0xFF;
                let in_call = effect(Mode::Strict, Limits::default(), |run| {
                    run.push(&bad).push(second);
                    assert_eq!((run.seen.len(), run.errors.len()), (0, 1));
                });
                assert_eq!(in_call, expected, "{tpdu:02X?}, {count}");
                // The same, with the start of the header in the store.
                let in_both = effect(Mode::Strict, Limits::default(), |run| {
                    run.push(&bad[..3]).push(&bad[3..]).push(second);
                    assert_eq!((run.seen.len(), run.errors.len()), (0, 1));
                });
                assert_eq!(in_both, expected, "{tpdu:02X?}, {count}");
            }
        }
    }

    #[test]
    fn the_end_of_a_tsdu_with_a_rejected_tpdu_is_not_a_tsdu() {
        let mut run = Run::connected(Mode::Strict, Limits::default());
        let sequence = |sequence| {
            let kind = DecodeErrorKind::Rejected(Deviation::CotpDataSequenceNonZero);
            let tpdu = [&[0x02, 0xF0, sequence][..], &DATA[..4]].concat();
            (frame(&tpdu), error(kind, Layer::Cotp, 2))
        };
        // The rejected TPDU has no EOT mark.
        let (rejected, rejection) = sequence(0x01);
        run.push(&rejected).gives(&[], &[rejection]);
        run.push(&tpkt_dt(DATA)).gives(&["dt"], &[]);
        run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
        // The rejected TPDU has the EOT mark, and one TPDU comes before it.
        let (rejected, rejection) = sequence(0x81);
        run.push(&dt(false, &[0xEE; 9])).gives(&["dt"], &[]);
        run.push(&rejected).gives(&[], &[rejection]);
        run.push(&tpkt_dt(DATA));
        assert_eq!(run.seen[2], mms_record(DATA_MMS));
        run.gives(&DATA_EVENTS, &[]);
    }

    #[test]
    fn a_tsdu_over_a_limit_gives_one_error() {
        let limits = Limits::default();
        // Each row has the count of TPDUs with the octets of `DATA` that the limits permit.
        let cases = [
            (
                limits.with_max_tsdu_fragments(2),
                2,
                DecodeErrorKind::FragmentLimit,
            ),
            (limits.with_max_tsdu_len(30), 1, DecodeErrorKind::SizeLimit),
        ];
        let part = dt(false, DATA);
        for (limits, permitted, kind) in cases {
            for mode in MODES {
                let mut run = Run::connected(mode, limits);
                run.push(&part.repeat(permitted));
                run.gives(&["dt", "dt"][..permitted], &[]);
                run.push(&[part.repeat(3), tpkt_dt(DATA)].concat())
                    .gives(&["dt"; 4], &[error(kind, Layer::Cotp, 0)]);
                run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
            }
        }
    }

    // The lost state, gaps, and `resync`.

    #[test]
    fn without_a_next_frame_the_framing_is_lost() {
        let version = error(DecodeErrorKind::InvalidValue, Layer::Tpkt, 0);
        let length = error(DecodeErrorKind::InvalidLength, Layer::Tpkt, 2);
        let reserved = error(DecodeErrorKind::Rejected(RESERVED), Layer::Tpkt, 1);
        let next = tpkt_dt(DATA).repeat(3);
        let cases: [(&[u8], [DecodeError; 2]); 5] = [
            (&[0x02, 0x00, 0x00, 0x07], [version; 2]),
            (&[0x04, 0x01, 0x00, 0x16], [version; 2]),
            (&[0x03, 0x00, 0x00, 0x00], [length; 2]),
            (&[0x03, 0x00, 0x00, 0x06], [length; 2]),
            (&[0x03, 0x01, 0x00, 0x06], [reserved, length]),
        ];
        for (header, errors) in cases {
            for (mode, rejected) in MODES.into_iter().zip(errors) {
                for cut in 0..=header.len() {
                    let mut run = Run::connected(mode, Limits::default());
                    run.push(&dt(false, &[0xEE])).gives(&["dt"], &[]);
                    // Each octet after the header is dropped, in the same call and in later calls.
                    run.push(&header[..cut]);
                    run.push(&[&header[cut..], &next].concat());
                    run.push(&next).gives(&[], &[rejected]);
                    assert!(run.is_lost());
                    assert_eq!(stored(&run.d, run.side), 0);
                    assert!(!run.stream().tsdus.reassembler.is_idle());

                    run.resync();
                    assert!(!run.is_lost());
                    run.push(&next)
                        .gives(&["dt", "dt", "data", "mms", "dt", "data", "mms"], &[]);
                }
            }
        }
    }

    #[test]
    fn a_new_dissector_did_not_lose_the_framing() {
        let d = Dissector::new(Mode::Strict, Limits::default());
        assert!(!d.framing_lost(Side::Caller) && !d.framing_lost(Side::Called));
    }

    #[test]
    fn after_a_gap_inside_a_frame_the_next_frame_decodes() {
        let next = tpkt_dt(DATA).repeat(2);
        let (frame, _) = embedding(0);
        for mode in MODES {
            for cut in tpkt::HEADER_LEN..frame.len() {
                for end in cut + 1..=frame.len() {
                    let mut run = Run::connected(mode, Limits::default());
                    run.push(&frame[..cut]).gap(end - cut);
                    assert_eq!(stored(&run.d, run.side), 0);
                    assert_eq!(run.stream().to_drop, frame.len() - end);
                    run.push(&frame[end..]).gives(&[], &[]);
                    assert!(!run.is_lost());
                    run.push(&next);
                    if cut < 7 {
                        run.gives(&["dt", "dt", "data", "mms"], &[]);
                    } else {
                        run.gives(&DATA_EVENTS.repeat(2), &[]);
                    }
                }
            }
        }
    }

    #[test]
    fn a_dropped_frame_can_have_more_than_one_gap() {
        let next = tpkt_dt(DATA);
        for (mode, limits, frame, rejected) in rejected_headers() {
            let rest = frame.len() - 50;
            let mut run = Run::connected(mode, limits);
            // The gaps and the calls of this frame use all of its octets.
            run.push(&frame[..50]).gap(20).push(&frame[70..80]).gap(1);
            assert_eq!(run.stream().to_drop, rest - 31);
            run.gap(rest - 31);
            assert_eq!(run.stream().to_drop, 0);
            assert!(!run.is_lost());
            run.push(&next).gives(&DATA_EVENTS, &[rejected]);

            // The second gap passes the end of the frame.
            let mut run = Run::connected(mode, limits);
            run.push(&frame[..50]).gap(20).gap(rest - 19);
            assert!(run.is_lost());
            run.push(&next).push(&next).gives(&[], &[rejected]);
        }
    }

    #[test]
    fn a_gap_that_has_no_place_in_a_frame_loses_the_framing() {
        let (frame, _) = embedding(0);
        let next = tpkt_dt(DATA).repeat(2);
        let past_end = |cut| frame.len() - cut + 1;
        // Each row has the count of octets before the gap, and the length of the gap.
        let mut cases = vec![(0, 1), (0, frame.len()), (1, 1), (2, 2), (3, 1), (3, 40)];
        cases.extend([0, 1, 2, 3, 4, 7, 50].map(|cut| (cut, past_end(cut))));
        cases.extend([0, 2, 4, 50].map(|cut| (cut, usize::MAX)));
        for (cut, missing) in cases {
            for mode in MODES {
                let mut run = Run::connected(mode, Limits::default());
                run.push(&dt(false, &DATA[..8])).gives(&["dt"], &[]);
                run.push(&frame[..cut]).gap(missing);
                assert!(run.is_lost(), "{cut}, {missing}");
                assert_eq!(stored(&run.d, run.side), 0);
                assert!(!run.stream().tsdus.reassembler.is_idle());
                run.push(&next).gives(&[], &[]);
                // Only `resync` ends the lost state.
                run.gap(0).gap(1).push(&next).gives(&[], &[]);
                assert!(run.is_lost());
                run.resync()
                    .push(&next)
                    .gives(&["dt", "dt", "data", "mms"], &[]);
            }
        }
    }

    #[test]
    fn a_gap_of_zero_octets_changes_nothing() {
        let stream = [
            tpkt_dt_parts(&[&DATA[..8], &DATA[8..]]),
            frame(&[0x02, 0x70, 0x80]),
            tpkt_dt(DATA),
        ]
        .concat();
        for cut in 0..=stream.len() {
            let mut run = Run::connected(Mode::Strict, Limits::default());
            run.push(&stream[..cut]).gap(0).push(&stream[cut..]);
            let unknown = error(DecodeErrorKind::UnknownPdu, Layer::Cotp, 1);
            run.gives(
                &["dt", "dt", "data", "mms", "dt", "data", "mms"],
                &[unknown],
            );
        }
        let (mode, limits, frame, rejected) = rejected_headers()[0].clone();
        let mut run = Run::connected(mode, limits);
        run.push(&frame[..50]).gap(0).push(&frame[50..]);
        run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[rejected]);
    }

    #[test]
    fn resync_drops_the_octets_up_to_the_next_eot_mark() {
        let map: &[(i64, &[u64])] = &[(5, ACSE), (7, MMS)];
        let data = data(7, DATA_MMS);
        let (rejected, _) = embedding(1);
        // Each row has the octets before the call of `resync`, and their events and errors.
        let cases: [(&[u8], &[&str], usize); 5] = [
            (&[], &[], 0),
            // In the middle of a header and of a frame.
            (&data[..2], &[], 0),
            (&data[..20], &[], 0),
            // In the middle of a TSDU.
            (&dt(false, &DATA[..8]), &["dt"], 0),
            // In the middle of a frame that the dissector drops.
            (&rejected[..50], &[], 1),
        ];
        for (before, events, errors) in cases {
            let mut run = Run::new(Mode::Strict);
            run.push(&connect(map)).gives(&["dt", "connect", "cp"], &[]);
            // On the side of the caller, a call of `resync` clears the context map.
            run.side = Side::Called;
            run.push(before);
            assert_eq!(run.errors.len(), errors);
            run.errors.clear();
            run.gives(events, &[]);
            run.resync();
            assert_eq!(stored(&run.d, run.side), 0);
            assert_eq!(run.stream().to_drop, 0);
            run.push(&dt(false, &DATA[..8])).gives(&["dt"], &[]);
            run.push(&data).gives(&["dt"], &[]);
            // The context map is still in use.
            run.push(&data).gives(&DATA_EVENTS, &[]);
        }
    }

    // The cases P1 to P5: octets of a dropped PDU that look like a PDU.

    #[test]
    fn after_a_gap_the_content_of_a_frame_is_not_a_frame() {
        let (frame, offset) = embedding(0);
        for mode in MODES {
            let mut run = Run::connected(mode, Limits::default());
            run.push(&frame[..40]).gap(offset - 40);
            run.push(&frame[offset..]).gives(&[], &[]);
            run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
        }
    }

    /// This is the limit that the documentation of `Dissector::resync` states.
    #[test]
    fn after_resync_the_content_of_a_frame_can_come_out_as_a_pdu() {
        let (frame, offset) = embedding(0);
        for mode in MODES {
            let mut run = Run::connected(mode, Limits::default());
            run.push(&frame[..40]).resync().push(&frame[offset..]);
            assert_eq!(run.seen[3], mms_record(EMBEDDED_MMS));
            run.gives(&["dt", "dt", "data", "mms"], &[]);
        }
    }

    /// The documentation of `Dissector::new` states this result of a late start. The call of
    /// `resync` before the first octets is the remedy that it gives.
    #[test]
    fn a_new_dissector_can_report_the_rest_of_a_tsdu_as_a_full_one() {
        let (first, second) = (dt(false, &[&DATA[..4], &[0xEE; 9]].concat()), tpkt_dt(DATA));
        for mode in MODES {
            let mut whole = Run::connected(mode, Limits::default());
            whole.push(&first).push(&second);
            assert_eq!(names(&whole.seen), ["dt", "dt", "data"]);
            assert_eq!(whole.errors.len(), 1);

            let mut run = Run::connected(mode, Limits::default());
            run.push(&second).gives(&DATA_EVENTS, &[]);

            let mut run = Run::connected(mode, Limits::default());
            run.resync().push(&second).gives(&["dt"], &[]);
            run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
        }
    }

    #[test]
    fn after_a_rejected_header_the_content_of_the_frame_is_not_a_frame() {
        let (_, offset) = embedding(0);
        for (mode, limits, frame, rejected) in rejected_headers() {
            let mut run = Run::connected(mode, limits);
            run.push(&frame[..offset]).gives(&[], &[rejected]);
            run.push(&frame[offset..]).gives(&[], &[]);
            run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
        }
    }

    #[test]
    fn a_tsdu_with_a_part_that_is_missing_does_not_come_out() {
        let unknown = error(DecodeErrorKind::UnknownPdu, Layer::Cotp, 1);
        let length = error(DecodeErrorKind::InvalidLength, Layer::Cotp, 0);
        // The parts of the TSDU before and after the rejected TPDU. Together, and in the second row
        // also the last one alone, they are a full TSDU.
        let cases: [([&[u8]; 3], DecodeError); 2] = [
            ([&DATA[..8], &[0x02, 0xF1, 0x00, 0xBB], &DATA[8..]], unknown),
            ([&[0xEE; 8], &[0x03, 0xF0, 0x80, 0xBB], DATA], length),
        ];
        for ([first, rejected, last], error) in cases {
            for mode in MODES {
                let mut run = Run::connected(mode, Limits::default());
                run.push(&[dt(false, first), frame(rejected), dt(true, last)].concat())
                    .gives(&["dt", "dt"], &[error]);
                run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
            }
        }
    }

    /// The documentation of `Dissector::push` promises less than this.
    #[test]
    fn a_callback_that_panics_adds_no_pdu() {
        // Without its second part, the first TSDU is the one of `DATA`.
        let stream = [
            tpkt_dt_parts(&[&DATA[..8], &[0xEE; 5], &DATA[8..]]),
            tpkt_dt(DATA),
            tpkt_dt_parts(&[&[0xEE; 9], DATA, &DATA[8..], DATA]),
            tpkt_dt(DATA),
        ]
        .concat();
        let mut whole = Run::connected(Mode::Strict, Limits::default());
        whole.push(&stream);
        // Each event panics one time, with the frames in the call and with the frames in the store.
        for panicking in 0..whole.seen.len() {
            for size in [1, 5, stream.len()] {
                let mut run = Run::connected(Mode::Strict, Limits::default());
                let mut count = 0;
                for mut bytes in stream.chunks_exact(size) {
                    while !bytes.is_empty() {
                        let mut each = |event: Event<'_>| {
                            count += 1;
                            if count == panicking + 1 {
                                // This function does not print a message.
                                std::panic::resume_unwind(Box::new(()));
                            }
                            run.seen.push(format!("{} {event:?}", name(&event)));
                        };
                        let push = || run.d.push(run.side, &mut bytes, &mut Discard, &mut each);
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(push));
                    }
                }
                assert_no_new_event(&run.seen, &whole.seen, &["dt", "data", "mms"]);
            }
        }
    }

    // From a TSDU to events.

    /// Asserts the events of each frame in a connection with the context map of the capture. The
    /// lists of events do not have the `dt` event.
    #[track_caller]
    fn assert_events(cases: &[(Vec<u8>, &[&str])]) {
        for (frame, events) in cases {
            for mode in MODES {
                let mut run = Run::connected(mode, Limits::default());
                run.push(frame).gives(&[&["dt"], *events].concat(), &[]);
                assert_eq!(run.deviations, []);
            }
        }
    }

    #[test]
    fn an_spdu_that_opens_a_connection_selects_the_decoder_of_its_user_data() {
        let fields = |user_data| ConnectAccept {
            user_data,
            ..ConnectAccept::default()
        };
        let connect = |user_data| spdu(&Spdu::Connect(fields(user_data)));
        let accept = |user_data| spdu(&Spdu::Accept(fields(user_data)));
        let refuse = |reason, reason_data| {
            spdu(&Spdu::Refuse(Refuse {
                reason,
                reason_data,
                ..Refuse::default()
            }))
        };

        let cp = |user_data| {
            let params = CpParams {
                contexts: &[(1, ACSE), (3, MMS)],
                ..CpParams::default()
            };
            encoded(|w| {
                w.prepend(user_data)?;
                presentation::wrap_cp(w, &params)
            })
        };
        let cpa = |user_data| {
            encoded(|w| {
                w.prepend(user_data)?;
                presentation::wrap_cpa(w, &CpaParams::default())
            })
        };
        let cpr = |user_data| {
            let cpr = presentation::Cpr {
                user_data,
                ..presentation::Cpr::default()
            };
            encoded(|w| cpr.encode(w))
        };

        let request = user_data(1, &aarq(Some(3)));
        let rejection = user_data(1, &apdu(&Apdu::Aare(Aare::new(context_name(), 1))));
        assert_events(&[
            (connect(&cp(&request)), &["connect", "cp", "aarq", "mms"]),
            (connect(&cp(&[])), &["connect", "cp"]),
            (connect(&[]), &["connect"]),
            (accept(&cpa(&rejection)), &["accept", "cpa", "aare"]),
            (accept(&cpa(&[])), &["accept", "cpa"]),
            (accept(&[]), &["accept"]),
            (
                refuse(Some(2), &cpr(Some(&rejection))),
                &["refuse", "cpr", "aare"],
            ),
            (refuse(Some(2), &cpr(None)), &["refuse", "cpr"]),
            (refuse(Some(2), &[]), &["refuse"]),
            // Only the reason 2 comes with a CPR.
            (refuse(Some(1), &cpr(Some(&rejection))), &["refuse"]),
            (refuse(Some(1), &[]), &["refuse"]),
            (refuse(None, &[]), &["refuse"]),
        ]);
    }

    #[test]
    fn each_other_spdu_selects_the_decoder_of_its_user_data() {
        let in_acse = |value: &Apdu<'_>| user_data(1, &apdu(value));
        let ask = in_acse(&Apdu::Rlrq(acse::Release::default()));
        let answer = in_acse(&Apdu::Rlre(acse::Release::default()));
        let end = in_acse(&Apdu::Abrt(acse::Abort::new(0)));

        let finish = |user_data| spdu(&Spdu::Finish(release(user_data)));
        let disconnect = |user_data| spdu(&Spdu::Disconnect(release(user_data)));
        let not_finished = |user_data| spdu(&Spdu::NotFinished(release(user_data)));
        let abort = |user_data| spdu(&Spdu::Abort(release(user_data)));
        let by_user = |user_data| {
            let abort = presentation::Abort::User { user_data };
            encoded(|w| abort.encode(w))
        };
        let by_provider = presentation::Abort::Provider {
            reason: Some(0),
            event: None,
        };
        let by_provider = encoded(|w| by_provider.encode(w));

        assert_events(&[
            (finish(&ask), &["finish", "rlrq"]),
            (finish(&[]), &["finish"]),
            (disconnect(&answer), &["disconnect", "rlre"]),
            (disconnect(&[]), &["disconnect"]),
            (not_finished(&answer), &["not-finished", "rlre"]),
            (not_finished(&[]), &["not-finished"]),
            (abort(&by_user(Some(&end))), &["abort", "aru", "abrt"]),
            (abort(&by_user(None)), &["abort", "aru"]),
            (abort(&by_provider), &["abort", "arp"]),
            (abort(&[]), &["abort"]),
            (spdu(&Spdu::AbortAccept), &["abort-accept"]),
            (tpkt_dt(DATA), &["data", "mms"]),
            (spdu(&Spdu::Data(&ask)), &["data", "rlrq"]),
        ]);
    }

    #[test]
    fn the_cp_gives_the_meaning_of_the_context_identifiers() {
        let rlrq = apdu(&Apdu::Rlrq(acse::Release::default()));
        let (acse_events, unknown) = (["dt", "data", "rlrq"], [invalid(Layer::Presentation)]);
        let mut run = Run::new(Mode::Strict);
        run.push(&connect(&[(5, ACSE), (7, MMS)]))
            .gives(&["dt", "connect", "cp"], &[]);
        // The map applies to both sides.
        for side in [Side::Caller, Side::Called] {
            run.push_from(side, &data(5, &rlrq))
                .gives(&acse_events, &[]);
            run.push_from(side, &data(7, DATA_MMS))
                .gives(&DATA_EVENTS, &[]);
            for id in [1, 3, 9] {
                run.push_from(side, &data(id, DATA_MMS))
                    .gives(&["dt", "data"], &unknown);
            }
        }
        assert_eq!(run.deviations, []);
    }

    #[test]
    fn a_later_cp_of_the_called_side_does_not_change_the_context_map() {
        let rlrq = apdu(&Apdu::Rlrq(acse::Release::default()));
        // The first of these CPs exchanges the two contexts. The second one has other identifiers,
        // the third one has none, and the last one does not decode.
        let later = [
            connect(&[(1, MMS), (3, ACSE)]),
            connect(&[(5, ACSE), (7, MMS)]),
            connect(&[]),
            connect_with(&[0x31, 0x00]),
        ];
        for frame in later {
            for mode in MODES {
                let mut run = Run::new(mode);
                run.push(&connect(&[(1, ACSE), (3, MMS)]))
                    .gives(&["dt", "connect", "cp"], &[]);
                run.push_from(Side::Called, &frame);
                run.seen.clear();
                run.errors.clear();
                for side in [Side::Caller, Side::Called] {
                    run.push_from(side, &data(1, &rlrq))
                        .gives(&["dt", "data", "rlrq"], &[]);
                    run.push_from(side, &data(3, DATA_MMS))
                        .gives(&DATA_EVENTS, &[]);
                    run.push_from(side, &data(7, DATA_MMS))
                        .gives(&["dt", "data"], &[invalid(Layer::Presentation)]);
                }
                assert_eq!(run.deviations, []);
            }
        }
    }

    #[test]
    fn a_later_connect_of_the_caller_clears_the_context_map() {
        let later = [
            connect(&[(5, ACSE), (7, MMS)]),
            connect(&[]),
            // The CP does not decode, or there is none.
            connect_with(&[0x31, 0x00]),
            connect_with(&[]),
        ];
        for frame in later {
            for mode in MODES {
                let mut run = Run::new(mode);
                run.push(&connect(&[(5, ACSE), (7, MMS)]));
                // An SPDU of another type does not clear the map.
                run.push(&data(7, DATA_MMS))
                    .gives(&["dt", "connect", "cp", "dt", "data", "mms"], &[]);
                run.push(&frame);
                assert_no_context_map(&mut run);
            }
        }
    }

    #[test]
    fn a_cp_of_the_called_side_before_the_one_of_the_caller_does_not_count() {
        let exchanged = connect(&[(1, MMS), (3, ACSE)]);
        for mode in MODES {
            let mut run = Run::new(mode);
            run.push_from(Side::Called, &exchanged)
                .gives(&["dt", "connect", "cp"], &[]);
            // The CP of the capture has the usual identifiers. It is the first TSDU of the caller.
            run.push(&tpkt_dt(CONNECT))
                .gives(&["dt", "connect", "cp", "aarq", "mms"], &[]);
            run.push_from(Side::Called, &tpkt_dt(ACCEPT))
                .gives(&["dt", "accept", "cpa", "aare", "mms"], &[]);
            run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
            assert_eq!(run.deviations, []);
        }
    }

    #[test]
    fn a_cp_of_the_called_side_alone_gives_no_context_map() {
        let called = connect(&[(5, ACSE), (7, MMS)]);
        let connect_events = ["dt", "connect", "cp"];

        let mut run = Run::new(Mode::Tolerant);
        run.push_from(Side::Called, &called)
            .gives(&connect_events, &[]);
        run.push(&data(3, DATA_MMS)).gives(&DATA_EVENTS, &[]);
        assert_eq!(run.deviations, [assumed(3)]);

        let mut run = Run::new(Mode::Strict);
        run.push_from(Side::Called, &called)
            .gives(&connect_events, &[]);
        run.push(&data(3, DATA_MMS))
            .gives(&["dt", "data"], &[assumed_error(3)]);

        for mode in MODES {
            let mut run = Run::new(mode);
            run.push_from(Side::Called, &called)
                .gives(&connect_events, &[]);
            for side in [Side::Caller, Side::Called] {
                run.push_from(side, &data(7, DATA_MMS))
                    .gives(&["dt", "data"], &[invalid(Layer::Presentation)]);
            }
        }
    }

    #[test]
    fn the_user_data_of_a_later_cp_of_the_called_side_uses_the_context_map() {
        let params = CpParams {
            contexts: &[(5, ACSE), (7, MMS)],
            ..CpParams::default()
        };
        let later = |acse_id, mms_id| {
            let user_data = user_data(acse_id, &aarq(Some(mms_id)));
            connect_with(&encoded(|w| {
                w.prepend(&user_data)?;
                presentation::wrap_cp(w, &params)
            }))
        };
        let mut run = Run::connected(Mode::Strict, Limits::default());
        assert_eq!(run.side, Side::Called);
        run.push(&later(1, 3))
            .gives(&["dt", "connect", "cp", "aarq", "mms"], &[]);
        run.push(&later(5, 7))
            .gives(&["dt", "connect", "cp"], &[invalid(Layer::Presentation)]);
    }

    /// Asserts that no CP gave a context map. Only the usual identifiers have a meaning. The strict
    /// mode rejects each use of them, and the tolerant mode reported each one time in the life of
    /// the dissector.
    #[track_caller]
    fn assert_no_context_map(run: &mut Run) {
        let rlrq = data(1, &apdu(&Apdu::Rlrq(acse::Release::default())));
        let mms = data(3, DATA_MMS);
        let unknown = [invalid(Layer::Presentation)];
        run.seen.clear();
        run.errors.clear();
        for _ in 0..2 {
            // The caller can be in the discard state, but the map applies to both sides.
            run.push_from(Side::Called, &rlrq);
            if run.d.mode == Mode::Strict {
                run.gives(&["dt", "data"], &[assumed_error(1)]);
                run.push_from(Side::Called, &mms)
                    .gives(&["dt", "data"], &[assumed_error(3)]);
            } else {
                run.gives(&["dt", "data", "rlrq"], &[]);
                run.push_from(Side::Called, &mms).gives(&DATA_EVENTS, &[]);
            }
            for id in [5, 7] {
                run.push_from(Side::Called, &data(id, DATA_MMS))
                    .gives(&["dt", "data"], &unknown);
            }
        }
        if run.d.mode == Mode::Tolerant {
            let assumed_count = |id| run.deviations.iter().filter(|&&d| d == assumed(id)).count();
            assert_eq!([1, 3].map(assumed_count), [1, 1]);
        }
    }

    #[test]
    fn after_a_first_connect_with_an_error_a_second_one_gives_no_context_map() {
        let mut first = tpkt_dt(CONNECT);
        first[1] = 0x01;
        let mut run = Run::new(Mode::Strict);
        let rejected = error(DecodeErrorKind::Rejected(RESERVED), Layer::Tpkt, 1);
        run.push(&first).gives(&[], &[rejected]);
        run.push(&connect(&[(1, MMS), (3, ACSE)]))
            .gives(&["dt", "connect", "cp"], &[]);
        assert_no_context_map(&mut run);
    }

    #[test]
    fn after_a_first_tsdu_over_a_limit_a_connect_gives_no_context_map() {
        let limits = Limits::default().with_max_tsdu_fragments(2);
        let parts = [&CONNECT[..5], &CONNECT[5..9], &CONNECT[9..]];
        for mode in MODES {
            let mut run = Run::with_limits(mode, limits);
            let limit = error(DecodeErrorKind::FragmentLimit, Layer::Cotp, 0);
            run.push(&tpkt_dt_parts(&parts)).gives(&["dt"; 3], &[limit]);
            run.push(&connect(&[(1, MMS), (3, ACSE)]))
                .gives(&["dt", "connect", "cp"], &[]);
            assert_no_context_map(&mut run);
        }
    }

    #[test]
    fn a_cp_that_does_not_identify_both_contexts_gives_no_context_map() {
        let other: &[u64] = &[1, 0, 9506, 2];
        let lists: [&[(i64, &[u64])]; 9] = [
            // Two contexts have the same identifier.
            &[(1, ACSE), (1, MMS)],
            &[(5, ACSE), (1, MMS), (1, ACSE), (3, MMS)],
            &[(3, ACSE), (1, MMS), (3, other)],
            &[(9, other), (3, ACSE), (1, MMS), (9, other)],
            &[(7, MMS), (5, ACSE), (7, MMS)],
            // One of the two contexts is not there, or both.
            &[(5, ACSE)],
            &[(7, MMS)],
            &[(5, other)],
            &[],
        ];
        for contexts in lists {
            for mode in MODES {
                let mut run = Run::new(mode);
                run.push(&connect(contexts))
                    .gives(&["dt", "connect", "cp"], &[]);
                assert_no_context_map(&mut run);
                // A later CP also gives none.
                run.push(&connect(&[(5, ACSE), (7, MMS)]))
                    .gives(&["dt", "connect", "cp"], &[]);
                assert_no_context_map(&mut run);
            }
        }
    }

    #[test]
    fn after_a_first_tsdu_that_is_not_a_connect_a_connect_gives_no_context_map() {
        let bad_cp = connect_with(&[0x31, 0x00]);
        for first in [&tpkt_dt(DATA), &tpkt_dt(ACCEPT), &tpkt_dt(&[]), &bad_cp] {
            for mode in MODES {
                let mut run = Run::new(mode);
                run.push(first);
                run.push(&connect(&[(5, ACSE), (7, MMS)]));
                assert_eq!(names(&run.seen[run.seen.len() - 2..]), ["connect", "cp"]);
                assert_no_context_map(&mut run);
            }
        }
    }

    /// A series of calls that loses a TSDU of the side of `Run`, with the limits for it.
    type Loss<'a> = (Limits, &'a dyn Fn(&mut Run));

    /// Calls `each` for each way to lose a TSDU.
    fn for_each_loss(each: impl Fn(usize, Loss<'_>)) {
        let first = tpkt_dt(CONNECT);
        let part = dt(false, &CONNECT[..9]);
        let bad = |tpdu: &[u8]| frame(&[tpdu, &[0xBB; 4]].concat());
        let rest = |stored: usize| first[stored..].len();
        let default = Limits::default();
        let losses: [Loss<'_>; 12] = [
            // A data TPDU that the decoder rejects.
            (default, &|run| _ = run.push(&bad(&[2, 0xF1, 0x80]))),
            (default, &|run| _ = run.push(&bad(&[3, 0xF0, 0x80]))),
            (default, &|run| {
                _ = run.push(&part).push(&bad(&[2, 0xFF, 0x80]));
            }),
            // A frame, or a TSDU, that is over its limit.
            (default.with_max_tpkt_len(150), &|run| _ = run.push(&first)),
            (default.with_max_tsdu_fragments(1), &|run| {
                _ = run.push(&part).push(&tpkt_dt(&CONNECT[9..]));
            }),
            // A TSDU that the session decoder rejects.
            (default, &|run| _ = run.push(&tpkt_dt(&[0x63, 0x00]))),
            // A gap, with the EOT mark in the known octets and without it.
            (default, &|run| _ = run.push(&first[..50]).gap(rest(50))),
            (default, &|run| _ = run.push(&first[..5]).gap(rest(5))),
            // The framing is lost, or the program does not know the position.
            (default, &|run| _ = run.gap(first.len())),
            (default, &|run| _ = run.push(&[0x02])),
            (default, &|run| _ = run.push(&part).resync()),
            (default, &|run| _ = run.resync()),
        ];
        for (index, loss) in losses.into_iter().enumerate() {
            each(index, loss);
        }
    }

    #[test]
    fn after_a_loss_in_the_first_tsdu_a_connect_gives_no_context_map() {
        for_each_loss(|index, (limits, lose)| {
            for mode in MODES {
                let mut run = Run::with_limits(mode, limits);
                lose(&mut run);
                if run.is_lost() {
                    run.resync();
                }
                run.push(&connect(&[(5, ACSE), (7, MMS)]).repeat(2));
                assert_eq!(names(&run.seen).last(), Some(&"cp"), "{index}");
                assert_no_context_map(&mut run);
            }
        });
    }

    #[test]
    fn a_loss_on_the_side_of_the_caller_clears_the_context_map() {
        for_each_loss(|_, (limits, lose)| {
            for mode in MODES {
                let mut run = Run::with_limits(mode, limits);
                run.push(&connect(&[(5, ACSE), (7, MMS)]))
                    .gives(&["dt", "connect", "cp"], &[]);
                lose(&mut run);
                assert_no_context_map(&mut run);
                if run.is_lost() {
                    run.resync();
                }
                // The first TSDU after the loss can be dropped with it.
                run.push(&tpkt_dt(DATA));
                run.seen.clear();
                run.errors.clear();
                run.push(&data(7, DATA_MMS))
                    .gives(&["dt", "data"], &[invalid(Layer::Presentation)]);
            }
        });
    }

    #[test]
    fn a_loss_on_the_called_side_does_not_clear_the_context_map() {
        for_each_loss(|index, (limits, lose)| {
            for mode in MODES {
                let mut run = Run::with_limits(mode, limits);
                run.push(&connect(&[(5, ACSE), (7, MMS)]))
                    .gives(&["dt", "connect", "cp"], &[]);
                run.side = Side::Called;
                lose(&mut run);
                if run.is_lost() {
                    run.resync();
                }
                run.push(&tpkt_dt(DATA));
                run.seen.clear();
                run.errors.clear();
                for side in [Side::Called, Side::Caller] {
                    run.push_from(side, &data(7, DATA_MMS));
                    assert_eq!(names(&run.seen), DATA_EVENTS, "{index}");
                    run.gives(&DATA_EVENTS, &[]);
                }
                assert_eq!(run.deviations, []);
            }
        });
    }

    #[test]
    fn events_that_are_no_loss_of_the_first_tsdu_do_not_change_its_context_map() {
        let user_data_in_cr = frame(&[&[0x06, 0xE0, 0, 0, 0, 1, 0][..], &[0xBB]].concat());
        let disconnect = frame(&[0x06, 0x80, 0, 1, 0, 2, 3]);
        let connect = connect(&[(5, ACSE), (7, MMS)]);
        for mode in MODES {
            let mut run = Run::new(mode);
            run.push(&frame(CR))
                .push(&user_data_in_cr)
                .push(&disconnect);
            run.push(&frame(&[0x02, 0x70, 0x80]));
            // The gap is in a TPDU that is not data.
            run.push(&disconnect[..8]).gap(3).gap(0);
            // The called side has no effect on the first TSDU of the caller. Its value comes before
            // the CP, so the dissector assumes the meaning of the identifier 3.
            run.push_from(Side::Called, &tpkt_dt(DATA));
            run.push_from(Side::Called, &[0x02]);
            run.d.resync(Side::Called);
            run.seen.clear();
            run.errors.clear();
            // The CONNECT is in two TPDUs, with a TPDU of another type between them.
            let tsdu = &connect[7..];
            run.push(&dt(false, &tsdu[..9])).push(&disconnect);
            run.push(&dt(true, &tsdu[9..]))
                .gives(&["dt", "dr", "dt", "connect", "cp"], &[]);
            run.push(&data(7, DATA_MMS)).gives(&DATA_EVENTS, &[]);
        }
    }

    #[test]
    fn after_a_late_start_a_connect_gives_no_context_map() {
        for mode in MODES {
            let mut run = Run::new(mode);
            run.resync()
                .push(&connect(&[(1, MMS), (3, ACSE)]))
                .gives(&["dt"], &[]);
            assert_no_context_map(&mut run);
        }
    }

    /// Returns a REFUSE that keeps the transport connection.
    fn refuse() -> Vec<u8> {
        spdu(&Spdu::Refuse(Refuse {
            transport_disconnect: Some(0),
            reason: Some(0),
            ..Refuse::default()
        }))
    }

    /// Returns a dissector that has a map of the first session connection, with 1 for MMS and 3 for
    /// ACSE.
    fn first_session(mode: Mode) -> Run {
        let mut run = Run::new(mode);
        run.push(&connect(&[(1, MMS), (3, ACSE)]))
            .gives(&["dt", "connect", "cp"], &[]);
        run
    }

    /// Gives the CONNECT and the ACCEPT of the capture to the dissector, with `between` between
    /// them. Asserts that their values are not read with the map of `first_session`.
    #[track_caller]
    fn assert_second_session(run: &mut Run, between: impl Fn(&mut Run)) {
        let is_strict = run.d.mode == Mode::Strict;
        run.push(&tpkt_dt(CONNECT));
        if is_strict {
            run.gives(&["dt", "connect", "cp"], &[assumed_error(1)]);
        } else {
            run.gives(&["dt", "connect", "cp", "aarq", "mms"], &[]);
        }
        between(run);
        run.push_from(Side::Called, &tpkt_dt(ACCEPT));
        if is_strict {
            run.gives(&["dt", "accept", "cpa"], &[assumed_error(1)]);
            assert_eq!(run.deviations, []);
        } else {
            run.gives(&["dt", "accept", "cpa", "aare", "mms"], &[]);
            assert_eq!(run.deviations, [assumed(1), assumed(3)]);
        }
    }

    #[test]
    fn a_second_session_connection_is_not_read_with_the_first_context_map() {
        for mode in MODES {
            let mut run = first_session(mode);
            run.push_from(Side::Called, &refuse())
                .gives(&["dt", "refuse"], &[]);
            assert_second_session(&mut run, |_| {});
        }
    }

    #[test]
    fn a_second_connect_clears_the_context_map_if_a_gap_hides_the_refuse() {
        for mode in MODES {
            let mut run = first_session(mode);
            let refuse = refuse();
            run.push_from(Side::Called, &refuse[..8]);
            let rest = refuse[8..].len();
            run.d.gap(Side::Called, u64::try_from(rest).unwrap());
            run.gives(&[], &[]);
            assert!(!run.d.framing_lost(Side::Called));
            assert_second_session(&mut run, |_| {});
        }
    }

    #[test]
    fn a_second_connect_clears_the_context_map_if_the_refuse_comes_late() {
        for mode in MODES {
            let mut run = first_session(mode);
            assert_second_session(&mut run, |run| {
                run.push_from(Side::Called, &refuse())
                    .gives(&["dt", "refuse"], &[]);
            });
        }
    }

    /// Returns a frame for each SPDU that ends a session connection, with its events. The values
    /// are in the contexts 5 and 7.
    fn ends_of_a_session() -> [(Vec<u8>, &'static [&'static str]); 4] {
        let information = Some(External {
            indirect_reference: Some(7),
            ..External::new(DATA_MMS)
        });
        let in_acse = |value: &Apdu<'_>| user_data(5, &apdu(value));
        let aare = in_acse(&Apdu::Aare(Aare {
            user_information: information,
            ..Aare::new(context_name(), 1)
        }));
        let rlre = in_acse(&Apdu::Rlre(acse::Release {
            user_information: information,
            ..acse::Release::default()
        }));
        let abrt = in_acse(&Apdu::Abrt(acse::Abort {
            user_information: information,
            ..acse::Abort::new(0)
        }));
        let cpr = presentation::Cpr {
            user_data: Some(&aare),
            ..presentation::Cpr::default()
        };
        let cpr = encoded(|w| cpr.encode(w));
        let refuse = Spdu::Refuse(Refuse {
            reason: Some(REASON_WITH_CPR),
            reason_data: &cpr,
            ..Refuse::default()
        });
        let user_abort = presentation::Abort::User {
            user_data: Some(&abrt),
        };
        let user_abort = encoded(|w| user_abort.encode(w));
        [
            (spdu(&refuse), &["dt", "refuse", "cpr", "aare", "mms"]),
            (
                spdu(&Spdu::Disconnect(release(&rlre))),
                &["dt", "disconnect", "rlre", "mms"],
            ),
            (
                spdu(&Spdu::Abort(release(&user_abort))),
                &["dt", "abort", "aru", "abrt", "mms"],
            ),
            (spdu(&Spdu::AbortAccept), &["dt", "abort-accept"]),
        ]
    }

    #[test]
    fn the_end_of_a_session_connection_clears_the_context_map_after_its_own_values() {
        for (frame, events) in ends_of_a_session() {
            for side in [Side::Caller, Side::Called] {
                for mode in MODES {
                    let mut run = Run::new(mode);
                    run.push(&connect(&[(5, ACSE), (7, MMS)]))
                        .gives(&["dt", "connect", "cp"], &[]);
                    run.push_from(side, &frame).gives(events, &[]);
                    assert_eq!(run.deviations, []);
                    assert_no_context_map(&mut run);
                    // No later CP gives a map.
                    run.push(&connect(&[(5, ACSE), (7, MMS)]))
                        .gives(&["dt", "connect", "cp"], &[]);
                    assert_no_context_map(&mut run);
                }
            }
        }
    }

    #[test]
    fn an_error_in_the_last_spdu_does_not_keep_the_context_map() {
        // The value is in no context, or it is not a PPDU.
        let unknown = user_data(9, DATA_MMS);
        let spdus = [
            (Spdu::Disconnect(release(&unknown)), "disconnect"),
            (Spdu::Abort(release(&unknown)), "abort"),
        ];
        for (value, name) in spdus {
            for mode in MODES {
                let mut run = Run::new(mode);
                run.push(&connect(&[(5, ACSE), (7, MMS)]))
                    .gives(&["dt", "connect", "cp"], &[]);
                run.push_from(Side::Called, &spdu(&value));
                assert_eq!((names(&run.seen), run.errors.len()), (vec!["dt", name], 1));
                assert_no_context_map(&mut run);
            }
        }
    }

    #[test]
    fn a_session_connection_that_ends_before_the_first_connect_gives_no_context_map() {
        for (frame, _) in ends_of_a_session() {
            for mode in MODES {
                let mut run = Run::new(mode);
                run.push_from(Side::Called, &frame);
                run.push(&connect(&[(5, ACSE), (7, MMS)]));
                assert_eq!(names(&run.seen).last(), Some(&"cp"));
                assert_no_context_map(&mut run);
            }
        }
    }

    #[test]
    fn after_an_abort_the_values_of_both_sides_use_the_assumed_identifiers() {
        let abort = spdu(&Spdu::Abort(release(&[])));
        // With the map, 1 is MMS and 3 is ACSE.
        let (rlrq, mms) = (apdu(&Apdu::Rlrq(acse::Release::default())), DATA_MMS);
        for mode in MODES {
            let mut run = Run::new(mode);
            run.push(&connect(&[(1, MMS), (3, ACSE)]))
                .gives(&["dt", "connect", "cp"], &[]);
            for side in [Side::Caller, Side::Called] {
                run.push_from(side, &data(1, mms)).gives(&DATA_EVENTS, &[]);
                run.push_from(side, &data(3, &rlrq))
                    .gives(&["dt", "data", "rlrq"], &[]);
            }
            run.push_from(Side::Called, &abort)
                .gives(&["dt", "abort"], &[]);
            assert_eq!(run.deviations, []);
            for side in [Side::Caller, Side::Called] {
                run.push_from(side, &data(1, &rlrq))
                    .push_from(side, &data(3, mms));
                if mode == Mode::Strict {
                    let errors = [assumed_error(1), assumed_error(3)];
                    run.gives(&["dt", "data", "dt", "data"], &errors);
                } else {
                    run.gives(&["dt", "data", "rlrq", "dt", "data", "mms"], &[]);
                    assert_eq!(run.deviations, [assumed(1), assumed(3)]);
                }
            }
        }
    }

    #[test]
    fn each_period_of_assumed_identifiers_has_its_own_reports() {
        let release = data(1, &apdu(&Apdu::Rlrq(acse::Release::default())));
        let confirmed = data(3, DATA_MMS);
        let mut run = Run::new(Mode::Tolerant);
        // The first period is the time before the first TSDU of the caller.
        for _ in 0..2 {
            run.push_from(Side::Called, &release)
                .push_from(Side::Called, &confirmed);
            assert_eq!(run.deviations, [assumed(1), assumed(3)]);
        }
        run.push(&connect(&[(5, ACSE), (7, MMS)]))
            .push(&data(7, DATA_MMS));
        assert_eq!(run.deviations, [assumed(1), assumed(3)]);
        assert_eq!(run.errors, []);

        // The REFUSE starts the second period.
        run.push_from(Side::Called, &refuse());
        run.seen.clear();
        run.deviations.clear();
        let params = CpParams {
            contexts: &[(1, MMS), (3, ACSE)],
            ..CpParams::default()
        };
        let second = connect_with(&encoded(|w| {
            w.prepend(&user_data(3, &aarq(None)))?;
            presentation::wrap_cp(w, &params)
        }));
        // The identifier 3 has its usual meaning, so the decoder of MMS gets the AARQ.
        let unknown = error(DecodeErrorKind::UnknownPdu, Layer::Mms, 0);
        run.push(&second)
            .gives(&["dt", "connect", "cp"], &[unknown]);
        assert_eq!(run.deviations, [assumed(3)]);
        // These events do not start a new period.
        run.push(&second)
            .push_from(Side::Called, &refuse())
            .resync()
            .push_from(Side::Called, &confirmed);
        assert_eq!(run.deviations, [assumed(3)]);
        run.push_from(Side::Called, &release)
            .push_from(Side::Called, &release);
        assert_eq!(run.deviations, [assumed(3), assumed(1)]);
    }

    #[test]
    fn a_first_connect_that_gives_no_context_map_starts_a_new_period() {
        let confirmed = data(3, DATA_MMS);
        let mut run = Run::new(Mode::Tolerant);
        run.push_from(Side::Called, &confirmed);
        // The CP gives the identifier 1 to two contexts.
        run.push(&connect(&[(5, ACSE), (1, MMS), (1, ACSE), (3, MMS)]));
        assert_eq!(run.deviations, [assumed(3)]);
        for _ in 0..2 {
            run.push_from(Side::Called, &confirmed);
            assert_eq!(run.deviations, [assumed(3); 2]);
        }
    }

    #[test]
    fn a_finish_and_a_not_finished_keep_the_context_map() {
        for value in [
            Spdu::Finish(release(&[])),
            Spdu::NotFinished(release(&[])),
            Spdu::Finish(release(&user_data(9, DATA_MMS))),
        ] {
            let mut run = Run::new(Mode::Strict);
            run.push(&connect(&[(5, ACSE), (7, MMS)]));
            run.push(&spdu(&value))
                .push_from(Side::Called, &spdu(&value));
            run.seen.clear();
            run.errors.clear();
            run.push(&data(7, DATA_MMS)).gives(&DATA_EVENTS, &[]);
        }
    }

    #[test]
    fn a_context_map_has_the_first_context_of_each_abstract_syntax() {
        for mode in MODES {
            let mut run = Run::new(mode);
            let other: &[u64] = &[1, 0, 9506, 2];
            run.push(&connect(&[
                (31, other),
                (21, MMS),
                (23, MMS),
                (25, ACSE),
                (15, ACSE),
            ]))
            .gives(&["dt", "connect", "cp"], &[]);
            let expected = ContextMap::Negotiated { acse: 25, mms: 21 };
            assert_eq!(run.d.contexts.map, expected);
            run.push(&data(21, DATA_MMS)).gives(&DATA_EVENTS, &[]);
            run.push(&data(23, DATA_MMS))
                .gives(&["dt", "data"], &[invalid(Layer::Presentation)]);
        }
    }

    #[test]
    fn the_results_of_the_cpa_do_not_change_the_map() {
        let params = CpaParams {
            results: &[0, 2],
            ..CpaParams::default()
        };
        let cpa = encoded(|w| presentation::wrap_cpa(w, &params));
        let mut run = Run::connected(Mode::Strict, Limits::default());
        run.push(&spdu(&Spdu::Accept(ConnectAccept {
            user_data: &cpa,
            ..ConnectAccept::default()
        })))
        .gives(&["dt", "accept", "cpa"], &[]);
        run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
    }

    #[test]
    fn each_apdu_can_have_an_mms_pdu() {
        let information = Some(External::new(DATA_MMS));
        let release = acse::Release {
            user_information: information,
            ..acse::Release::default()
        };
        let apdus = [
            (
                Apdu::Aarq(Aarq {
                    user_information: information,
                    ..Aarq::new(context_name())
                }),
                "aarq",
            ),
            (
                Apdu::Aare(Aare {
                    user_information: information,
                    ..Aare::new(context_name(), 0)
                }),
                "aare",
            ),
            (Apdu::Rlrq(release), "rlrq"),
            (Apdu::Rlre(release), "rlre"),
            (
                Apdu::Abrt(acse::Abort {
                    user_information: information,
                    ..acse::Abort::new(0)
                }),
                "abrt",
            ),
        ];
        for (value, name) in apdus {
            let mut run = Run::connected(Mode::Strict, Limits::default());
            run.push(&data(1, &apdu(&value)));
            assert_eq!(run.seen[3], mms_record(DATA_MMS));
            run.gives(&["dt", "data", name, "mms"], &[]);
        }
    }

    #[test]
    fn the_limits_apply_to_the_user_data() {
        // The MMS PDU is the fourth element in depth.
        let limits = Limits::default().with_max_ber_depth(3);
        for mode in MODES {
            let mut run = Run::connected(mode, limits);
            run.push(&tpkt_dt(DATA));
            let error = run.errors[0];
            assert_eq!(
                (error.kind, error.layer),
                (DecodeErrorKind::DepthExceeded, Layer::Ber)
            );
            run.gives(&["dt", "data"], &[error]);
        }
    }

    #[test]
    fn the_user_information_of_an_apdu_must_be_in_the_mms_context() {
        for mode in MODES {
            let mut run = Run::connected(mode, Limits::default());
            for reference in [None, Some(3)] {
                run.push(&data(1, &aarq(reference)));
                assert_eq!(run.seen[3], mms_record(DATA_MMS));
                run.gives(&["dt", "data", "aarq", "mms"], &[]);
            }
            for reference in [1, 9] {
                run.push(&data(1, &aarq(Some(reference))))
                    .gives(&["dt", "data", "aarq"], &[invalid(Layer::Acse)]);
            }
        }
    }

    /// Keeps each deviation with its layer and its offset.
    #[derive(Default)]
    struct Reports(Vec<(Deviation, Layer, usize)>);

    impl DeviationSink for Reports {
        fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize) {
            self.0.push((deviation, layer, offset));
        }
    }

    #[test]
    fn with_no_cp_the_usual_identifiers_apply() {
        let release = data(1, &apdu(&Apdu::Rlrq(acse::Release::default())));
        let request = data(1, &aarq(Some(3)));
        let confirmed = data(3, DATA_MMS);
        let (first, third) = (assumed(1), assumed(3));
        // Each row has the frames, and the deviations of the tolerant mode.
        let cases: [(&[&[u8]], &[Deviation]); 5] = [
            (&[&confirmed, &confirmed], &[third]),
            (
                &[&release, &confirmed, &release, &confirmed],
                &[first, third],
            ),
            (&[&confirmed, &release], &[third, first]),
            // The indirect reference of the AARQ also uses the assumed meaning.
            (&[&request, &confirmed, &request], &[first, third]),
            (&[&confirmed, &request], &[third, first]),
        ];
        for (frames, deviations) in cases {
            let mut d = Dissector::new(Mode::Tolerant, Limits::default());
            let (mut reports, mut seen) = (Reports::default(), vec![]);
            for (index, frame) in frames.iter().enumerate() {
                let side = [Side::Caller, Side::Called][index % 2];
                assert_eq!(drain(&mut d, side, frame, &mut reports, &mut seen), []);
            }
            let expected = deviations
                .iter()
                .map(|&deviation| (deviation, Layer::Presentation, 0));
            assert_eq!(reports.0, expected.collect::<Vec<_>>());
        }

        let mut strict = Run::new(Mode::Strict);
        for _ in 0..2 {
            strict
                .push(&confirmed)
                .gives(&["dt", "data"], &[assumed_error(3)]);
            strict
                .push(&request)
                .gives(&["dt", "data"], &[assumed_error(1)]);
        }
        for mode in MODES {
            let mut run = Run::new(mode);
            for id in [-1, 0, 2, 5] {
                run.push(&data(id, DATA_MMS))
                    .gives(&["dt", "data"], &[invalid(Layer::Presentation)]);
            }
            assert_eq!(run.deviations, []);
        }
    }

    #[test]
    fn a_pdv_must_have_a_single_asn1_value() {
        for value in [&[0x81, 0x02, 0x05, 0x00], &[0x82, 0x02, 0x00, 0x05]] {
            // One PDV in the context 3.
            let information = [&[0x61, 0x09, 0x30, 0x07, 0x02, 0x01, 0x03][..], value].concat();
            for mode in MODES {
                let mut run = Run::connected(mode, Limits::default());
                run.push(&spdu(&Spdu::Data(&information)))
                    .gives(&["dt", "data"], &[invalid(Layer::Presentation)]);
            }
        }
    }

    #[test]
    fn the_pdvs_after_an_error_give_no_events() {
        let pdv = |id| user_data(id, DATA_MMS)[2..].to_vec();
        let list = |ids: &[i64]| {
            let pdvs: Vec<u8> = ids.iter().flat_map(|&id| pdv(id)).collect();
            let list = encoded(|w| w.octets(Tag::application(1).constructed(), &pdvs));
            spdu(&Spdu::Data(&list))
        };
        for mode in MODES {
            let mut run = Run::connected(mode, Limits::default());
            run.push(&list(&[3, 3, 3]))
                .gives(&["dt", "data", "mms", "mms", "mms"], &[]);
            // The first error of the TSDU is the one that `push` returns.
            let unknown = [invalid(Layer::Presentation)];
            run.push(&list(&[3, 9, 1, 3]))
                .gives(&["dt", "data", "mms"], &unknown);
            run.push(&tpkt_dt(DATA)).gives(&DATA_EVENTS, &[]);
        }
    }

    #[test]
    fn user_data_without_its_outer_element_is_an_error() {
        let tag = error(DecodeErrorKind::InvalidTag, Layer::Presentation, 0);
        for mode in MODES {
            let mut run = Run::connected(mode, Limits::default());
            run.push(&spdu(&Spdu::Data(DATA_MMS)))
                .gives(&["dt", "data"], &[tag]);
        }
    }

    #[test]
    fn one_frame_can_give_the_deviations_of_three_layers() {
        // The reserved octet of the TPKT and the sequence number of the TPDU are not zero, and the
        // length of the SPDU is not in its shortest form.
        let mut frame = frame(&[0x02, 0xF0, 0x81, 0x1A, 0xFF, 0x00, 0x00]);
        frame[1] = 0x01;
        let mut run = Run::new(Mode::Tolerant);
        run.push(&frame).gives(&["dt", "abort-accept"], &[]);
        assert_eq!(
            run.deviations,
            [
                RESERVED,
                Deviation::CotpDataSequenceNonZero,
                Deviation::SessionLengthNotShortest
            ]
        );
    }

    /// Returns a frame with an ACCEPT that has this CPA.
    fn accept_with(cpa: &[u8]) -> Vec<u8> {
        spdu(&Spdu::Accept(ConnectAccept {
            user_data: cpa,
            ..ConnectAccept::default()
        }))
    }

    /// Returns a frame with a REFUSE that has this CPR.
    fn refuse_with(cpr: &[u8]) -> Vec<u8> {
        spdu(&Spdu::Refuse(Refuse {
            reason: Some(REASON_WITH_CPR),
            reason_data: cpr,
            ..Refuse::default()
        }))
    }

    /// Returns a frame with an ABORT that has this presentation abort.
    fn abort_with(abort: &[u8]) -> Vec<u8> {
        spdu(&Spdu::Abort(release(abort)))
    }

    #[test]
    fn each_decoder_gets_the_mode_and_the_sink() {
        let unknown = |layer| Deviation::UnknownField { layer, tag: 15 };
        let (presentation, acse) = (Layer::Presentation, Layer::Acse);
        let order = Deviation::FieldOrder {
            layer: presentation,
        };
        let long = Deviation::SessionLengthNotShortest;
        // In the CP, the called selector comes before the calling one. Each PDU after it has a
        // field with the tag number 15, which its standard does not define.
        let cp = [
            0x31, 0x0D, 0xA0, 0x03, 0x80, 0x01, 0x01, 0xA2, 0x06, 0x82, 0x01, 0x01, 0x81, 0x01,
            0x01,
        ];
        let cpa = [
            0x31, 0x09, 0xA0, 0x03, 0x80, 0x01, 0x01, 0xA2, 0x02, 0x8F, 0x00,
        ];
        let request = hex!("a00702010782008f00");
        // Each row has a frame with one deviation, and the place of the deviation in the input of
        // the decoder that finds it.
        let cases = [
            (tpkt_dt(&[0x1A, 0xFF, 0x00, 0x00]), long, Layer::Session, 1),
            (connect_with(&cp), order, presentation, 12),
            (accept_with(&cpa), unknown(presentation), presentation, 9),
            (
                refuse_with(&[0x30, 0x02, 0x8F, 0x00]),
                unknown(presentation),
                presentation,
                2,
            ),
            (
                abort_with(&[0xA0, 0x02, 0x8F, 0x00]),
                unknown(presentation),
                presentation,
                2,
            ),
            (data(1, &[0x62, 0x02, 0x8F, 0x00]), unknown(acse), acse, 2),
            (data(3, &request), unknown(Layer::Mms), Layer::Mms, 7),
            (rlrq_with(&request), unknown(Layer::Mms), Layer::Mms, 7),
        ];
        for (frame, deviation, layer, offset) in cases {
            let rejected = error(DecodeErrorKind::Rejected(deviation), layer, offset);
            for (mode, errors, reports) in [
                (Mode::Strict, vec![rejected], vec![]),
                (Mode::Tolerant, vec![], vec![(deviation, layer, offset)]),
            ] {
                let mut run = Run::connected(mode, Limits::default());
                let mut sink = Reports::default();
                let result = drain(&mut run.d, run.side, &frame, &mut sink, &mut run.seen);
                assert_eq!((result, sink.0), (errors, reports));
            }
        }
    }

    #[test]
    fn each_decoder_gets_the_limits_of_the_dissector() {
        let one_context = Limits::default().with_max_presentation_contexts(1);
        let elements = |count| Limits::default().with_max_ber_elements(count);
        let results = CpaParams {
            results: &[0, 0],
            ..CpaParams::default()
        };
        let cpa = encoded(|w| presentation::wrap_cpa(w, &results));
        let size = (DecodeErrorKind::SizeLimit, Layer::Presentation);
        let count = (DecodeErrorKind::ElementLimit, Layer::Ber);
        let short_value = Limits::default().with_max_mms_value_len(1);
        let value = (DecodeErrorKind::SizeLimit, Layer::Mms);
        let report = hex!("a30da00ba103800141a00485020100");
        // The user data of the row with the AARQ has five elements, and the AARQ has seven. The
        // report in the last two rows has one value, which is an integer of two octets.
        let cases = [
            (one_context, connect(&[(1, ACSE), (3, MMS)]), size),
            (one_context, accept_with(&cpa), size),
            (elements(1), refuse_with(&[0x30, 0x02, 0x80, 0x00]), count),
            (elements(1), abort_with(&[0xA0, 0x02, 0x80, 0x00]), count),
            (elements(5), data(1, &aarq(None)), count),
            (short_value, data(3, &report), value),
            (short_value, rlrq_with(&report), value),
        ];
        for (limits, frame, expected) in cases {
            for mode in MODES {
                let mut run = Run::connected(mode, limits);
                run.push(&frame);
                let errors: Vec<_> = run.errors.iter().map(|e| (e.kind, e.layer)).collect();
                assert_eq!(errors, [expected]);
            }
        }
    }

    #[test]
    fn an_error_in_the_user_data_has_its_offset() {
        // An item of the user data is a SEQUENCE.
        let tag = error(DecodeErrorKind::InvalidTag, Layer::Presentation, 2);
        for mode in MODES {
            let mut run = Run::connected(mode, Limits::default());
            run.push(&spdu(&Spdu::Data(&[0x61, 0x02, 0x05, 0x00])))
                .gives(&["dt", "data"], &[tag]);
        }
    }

    #[test]
    fn the_debug_output_has_the_state_and_no_octets() {
        let outputs = [0xE1, 0xE2].map(|octet| {
            let mut run = Run::connected(Mode::Strict, Limits::default());
            run.push(&dt(false, &[octet; 40]));
            run.push(&dt(false, &[octet; 40])[..30]);
            run.push_from(Side::Caller, &[0x02]);
            let storing = format!("{:?}", run.d);
            run.gap(5);
            [storing, format!("{:?}", run.d)]
        });
        assert_eq!(outputs[0], outputs[1]);
        let [storing, dropping] = &outputs[0];
        for text in ["stored: 30", "to_drop: 0", "framing_lost: true", "Strict"] {
            assert!(storing.contains(text), "{storing}");
        }
        assert!(!storing.contains("225"), "{storing}");
        for text in ["stored: 0", "to_drop: 12", "framing_lost: false"] {
            assert!(dropping.contains(text), "{dropping}");
        }
    }

    // Properties.

    /// The octets that both sides send in the handshake, in order, with one frame in each item.
    fn handshake() -> Vec<(Side, Vec<u8>)> {
        vec![
            (Side::Caller, frame(CR)),
            (Side::Called, frame(CC)),
            (Side::Caller, tpkt_dt(CONNECT)),
            (Side::Called, tpkt_dt(ACCEPT)),
            (Side::Caller, tpkt_dt(DATA)),
        ]
    }

    /// Gives the octets to the dissector, and examines the rules that apply to each input. Returns
    /// `true` if there was no error.
    fn check(d: &mut Dissector, side: Side, mut bytes: &[u8]) -> bool {
        let mut is_ok = true;
        while !bytes.is_empty() {
            let (before, was_lost) = (bytes.len(), d.framing_lost(side));
            let mut each = |event: Event<'_>| {
                assert!(!was_lost, "{event:?}");
            };
            if d.push(side, &mut bytes, &mut Discard, &mut each).is_err() {
                assert!(!was_lost);
                is_ok = false;
            } else {
                assert_eq!(bytes, []);
            }
            assert!(bytes.len() < before);
            let stream = d.stream(side);
            assert!(stream.partial.len() < usize::from(d.limits.max_tpkt_len));
            assert!(stream.partial.capacity() <= usize::from(d.limits.max_tpkt_len));
            assert!(stream.partial.is_empty() || (stream.to_drop == 0 && !stream.is_lost));
            assert!(stream.to_drop == 0 || (bytes.is_empty() && !stream.is_lost));
        }
        is_ok
    }

    #[test]
    fn no_change_to_a_capture_vector_makes_the_decoder_panic() {
        let mut messages = handshake();
        for mode in MODES {
            for index in 0..messages.len() {
                let len = messages[index].1.len();
                // A cut of the full stream inside this frame.
                for cut in 0..len {
                    let mut d = Dissector::new(mode, Limits::default());
                    for (side, octets) in &messages[..index] {
                        assert!(check(&mut d, *side, octets));
                    }
                    check(&mut d, messages[index].0, &messages[index].1[..cut]);
                }
                for position in 0..len {
                    let original = messages[index].1[position];
                    for change in 1..=u8::MAX {
                        messages[index].1[position] = original ^ change;
                        // The frames before this one have an effect only through the context map.
                        let mut run = if index > 2 {
                            Run::connected(mode, Limits::default())
                        } else {
                            Run::new(mode)
                        };
                        for (side, octets) in &messages[index..] {
                            check(&mut run.d, *side, octets);
                        }
                    }
                    messages[index].1[position] = original;
                }
            }
        }
    }

    /// Octets that often reach the upper layers: a frame with a data TPDU.
    fn arb_frame() -> impl Strategy<Value = Vec<u8>> {
        let vectors = select(vec![CONNECT, ACCEPT, DATA]);
        let changed = (vectors, any::<Index>(), any::<u8>()).prop_map(|(tsdu, index, octet)| {
            let mut tsdu = tsdu.to_vec();
            let position = index.index(tsdu.len());
            tsdu[position] = octet;
            tsdu
        });
        let payload = prop_oneof![changed, vec(any::<u8>(), 0..64)];
        (0_u8..=1, any::<bool>(), payload).prop_map(|(reserved, eot, payload)| {
            let mut frame = dt(eot, &payload);
            frame[1] = reserved;
            frame
        })
    }

    /// What a caller of the dissector does.
    #[derive(Debug, Clone)]
    enum Step {
        Push(Vec<u8>),
        Gap(u64),
        Resync,
    }

    fn arb_step() -> impl Strategy<Value = Step> {
        prop_oneof![
            4 => vec(any::<u8>(), 0..=128).prop_map(Step::Push),
            8 => arb_frame().prop_map(Step::Push),
            2 => (arb_frame(), any::<Index>()).prop_map(|(frame, cut)| {
                Step::Push(frame[..cut.index(frame.len())].to_vec())
            }),
            1 => prop_oneof![0_u64..100, any::<u64>()].prop_map(Step::Gap),
            1 => Just(Step::Resync),
        ]
    }

    /// Cuts the octets at these positions.
    fn cut<'a>(octets: &'a [u8], cuts: &[Index]) -> Vec<&'a [u8]> {
        let positions = octets.len().checked_add(1).unwrap();
        let mut cuts: Vec<_> = cuts.iter().map(|cut| cut.index(positions)).collect();
        cuts.push(octets.len());
        cuts.sort_unstable();
        let mut start = 0;
        let parts = cuts.into_iter().map(|end| {
            let part = &octets[start..end];
            start = end;
            part
        });
        parts.collect()
    }

    /// The frames of a stream of the caller after its CONNECT. Each data TSDU has a different
    /// value, and some of them are in more than one TPDU.
    fn arb_stream() -> impl Strategy<Value = Vec<u8>> {
        let part = (any::<bool>(), vec(any::<Index>(), 0..3));
        vec(part, 1..8).prop_map(|parts| {
            let mut stream = [frame(CR), tpkt_dt(CONNECT)].concat();
            for (number, (is_embedding, cuts)) in (0_u8..).zip(parts) {
                if is_embedding {
                    stream.extend(embedding(0).0);
                }
                let value = [0xA0, 0x06, 0x02, 0x02, 0x11, number, 0x82, 0x00];
                let tsdu = [&session::DATA_HEADER[..], &user_data(3, &value)].concat();
                stream.extend(tpkt_dt_parts(&cut(&tsdu, &cuts)));
            }
            stream
        })
    }

    /// Asserts that each event with one of these names in `part` is also in `whole`, in the same
    /// order.
    fn assert_no_new_event(part: &[String], whole: &[String], names: &[&str]) {
        let mut whole = whole.iter();
        for event in part {
            if names.iter().any(|name| event.starts_with(name)) {
                assert!(whole.any(|other| other == event), "{event}");
            }
        }
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            octets in vec((any::<bool>(), vec(any::<u8>(), 0..=256)), 2),
            steps in vec((any::<bool>(), arb_step()), 0..12),
            max_tpkt_len in prop_oneof![Just(65_535_u16), 7_u16..200],
        ) {
            let limits = Limits::default().with_max_tpkt_len(max_tpkt_len);
            let octets = octets.into_iter().map(|(side, octets)| (side, Step::Push(octets)));
            let random: Vec<_> = octets.collect();
            for mode in MODES {
                for steps in [&random, &steps] {
                    let mut d = Dissector::new(mode, limits);
                    for (is_caller, step) in steps {
                        let side = if *is_caller { Side::Caller } else { Side::Called };
                        match step {
                            Step::Push(octets) => {
                                check(&mut d, side, octets);
                            }
                            Step::Gap(missing) => d.gap(side, *missing),
                            Step::Resync => d.resync(side),
                        }
                    }
                }
            }
        }

        #[test]
        fn a_stream_in_random_parts_gives_the_same_events(
            stream in arb_stream(),
            cuts in vec(any::<Index>(), 0..20),
        ) {
            prop_assert_eq!(events_of(&cut(&stream, &cuts)), events_of(&[&stream]));
        }

        #[test]
        fn a_gap_adds_no_pdu(
            stream in arb_stream(),
            (start, len) in (any::<Index>(), any::<Index>()),
            cuts in vec(any::<Index>(), 0..5),
        ) {
            let start = start.index(stream.len());
            let (before, after) = stream.split_at_checked(start).unwrap();
            let len = len.index(after.len()).checked_add(1).unwrap();
            for mode in MODES {
                let mut whole = Run::new(mode);
                whole.push(&stream);
                prop_assert_eq!(&whole.errors, &[]);
                let mut run = Run::new(mode);
                for part in cut(before, &cuts) {
                    run.push(part);
                }
                run.gap(len);
                for part in cut(&after[len..], &cuts) {
                    run.push(part);
                }
                assert_no_new_event(&run.seen, &whole.seen, &["data", "mms"]);
            }
        }

        #[test]
        fn the_cuts_of_a_changed_stream_add_no_pdu(
            mut stream in arb_stream(),
            changes in vec((any::<Index>(), any::<u8>()), 1..4),
            cuts in vec(any::<Index>(), 0..20),
        ) {
            for (position, octet) in changes {
                let position = position.index(stream.len());
                stream[position] = octet;
            }
            for mode in MODES {
                let mut whole = Run::connected(mode, Limits::default());
                whole.push(&stream);
                let mut run = Run::connected(mode, Limits::default());
                for part in cut(&stream, &cuts) {
                    run.push(part);
                }
                prop_assert_eq!(run.is_lost(), whole.is_lost());
                assert_no_new_event(&run.seen, &whole.seen, &["connect", "accept", "data"]);
            }
        }
    }
}
