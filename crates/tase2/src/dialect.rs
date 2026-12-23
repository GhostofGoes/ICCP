// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoder modes, and the known deviations that they treat differently.

use alloc::vec::Vec;
use core::fmt;

use crate::error::{DecodeError, DecodeErrorKind, Layer};
use crate::limits::Limits;

/// The mode of a decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the design has exactly two decoder modes"
)]
pub enum Mode {
    /// Rejects each [`Deviation`]. It does not find each input that a conformant encoder never
    /// sends.
    Strict,
    /// Accepts each [`Deviation`], and reports it.
    Tolerant,
}

/// A known deviation. The strict mode rejects it, and the tolerant mode accepts it and reports it.
///
/// The [evidence register][evidence] has a row for the fact behind each deviation, with a status
/// and the sources. It also says which deviations a source shows at a peer.
///
/// [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Deviation {
    /// The reserved octet of the TPKT header is not zero.
    TpktReservedNonZero,
    /// The TPDU size of a COTP connection is not permitted in class 0.
    CotpTpduSizeNotClass0 {
        /// The size in the PDU, as a power of two.
        exponent: u8,
    },
    /// A COTP connection PDU has user data, which class 0 does not permit.
    CotpUserDataInConnect,
    /// The sequence number of a COTP data PDU is not zero.
    CotpDataSequenceNonZero,
    /// A parameter of a COTP connection PDU occurs more than one time.
    CotpDuplicateParameter {
        /// The code of the parameter.
        code: u8,
    },
    /// A COTP connection confirm (CC) has a parameter that X.224 does not define for a CC.
    CotpUnknownParameter {
        /// The code of the parameter.
        code: u8,
    },
    /// A COTP connection confirm (CC) for class 0 has a parameter that X.224 does not use in that
    /// class.
    CotpParameterNotClass0 {
        /// The code of the parameter.
        code: u8,
    },
    /// A length in a session PDU has the form with three octets, but one octet is sufficient.
    SessionLengthNotShortest,
    /// A session PDU has a parameter that X.225 defines, but not for this PDU or not for this
    /// position in the PDU.
    SessionParameterNotPermitted {
        /// The code of the parameter.
        code: u8,
    },
    /// The parameters of a session PDU are not in ascending order of their codes.
    SessionParameterOrder,
    /// The user data in parameter 193 of a session CONNECT is longer than 512 octets.
    SessionUserDataOver512,
    /// A PDU has a field that is not known.
    UnknownField {
        /// The layer of the PDU.
        layer: Layer,
        /// The tag number of the field.
        tag: u32,
    },
    /// The fields of a PDU are not in the order of its definition.
    FieldOrder {
        /// The layer of the PDU.
        layer: Layer,
    },
    /// The decoder has no negotiated meaning for the identifier of a presentation context, so it
    /// assumes the usual one.
    PresentationContextAssumed {
        /// The identifier of the context.
        id: i64,
    },
    /// An MMS identifier has more than 32 octets.
    MmsIdentifierTooLong {
        /// The number of octets.
        len: u32,
    },
    /// An MMS identifier has an octet that is not a letter, a digit, `$`, or `_`, or it starts with
    /// a digit.
    MmsIdentifierCharacter {
        /// The first octet that is not permitted at its position.
        octet: u8,
    },
    /// The class of an MMS service error has a universal tag. In the definition, it has a context
    /// tag.
    MmsErrorClassNotContext,
}

impl fmt::Display for Deviation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TpktReservedNonZero => f.write_str("reserved octet of the TPKT is not zero"),
            Self::CotpTpduSizeNotClass0 { exponent } => {
                write!(
                    f,
                    "TPDU size of 2^{exponent} octets is not permitted in COTP class 0"
                )
            }
            Self::CotpUserDataInConnect => f.write_str("COTP connection PDU has user data"),
            Self::CotpDataSequenceNonZero => {
                f.write_str("sequence number of the COTP data PDU is not zero")
            }
            Self::CotpDuplicateParameter { code } => {
                write!(f, "COTP parameter {code:#04X} occurs more than one time")
            }
            Self::CotpUnknownParameter { code } => {
                write!(
                    f,
                    "unknown parameter {code:#04X} in the COTP connection confirm"
                )
            }
            Self::CotpParameterNotClass0 { code } => {
                write!(
                    f,
                    "COTP connection confirm has the parameter {code:#04X}, \
                     which class 0 does not use"
                )
            }
            Self::SessionLengthNotShortest => {
                f.write_str("session length is not in its shortest form")
            }
            Self::SessionParameterNotPermitted { code } => {
                write!(
                    f,
                    "session parameter {code} is not permitted at this position"
                )
            }
            Self::SessionParameterOrder => {
                f.write_str("session parameters are not in ascending order")
            }
            Self::SessionUserDataOver512 => {
                f.write_str("session user data is longer than 512 octets")
            }
            Self::UnknownField { layer, tag } => {
                write!(f, "unknown field with tag {tag} in the {layer} PDU")
            }
            Self::FieldOrder { layer } => {
                write!(
                    f,
                    "fields of the {layer} PDU are not in the order of its definition"
                )
            }
            Self::PresentationContextAssumed { id } => {
                write!(
                    f,
                    "presentation context {id} has no negotiated meaning, \
                     so the usual one is assumed"
                )
            }
            Self::MmsIdentifierTooLong { len } => {
                write!(f, "MMS identifier has {len} octets, but the maximum is 32")
            }
            Self::MmsIdentifierCharacter { octet } => {
                write!(
                    f,
                    "octet {octet:#04X} is not permitted at its position in an MMS identifier"
                )
            }
            Self::MmsErrorClassNotContext => {
                f.write_str("class of the MMS service error has a universal tag")
            }
        }
    }
}

/// A receiver of the deviations that a tolerant decoder finds.
///
/// A PDU can report many deviations. A hostile one can report about one for each of its octets, and
/// the decoders have no limit for that. A sink that stores the deviations therefore needs its own
/// limit. The implementation for `Vec` has none.
pub trait DeviationSink {
    /// Receives one deviation, with the layer that found it and the offset in its input.
    fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize);
}

/// Keeps the deviation only, without the layer and the offset.
impl DeviationSink for Vec<Deviation> {
    fn report(&mut self, deviation: Deviation, _layer: Layer, _offset: usize) {
        self.push(deviation);
    }
}

/// A sink that drops each event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Discard;

impl DeviationSink for Discard {
    fn report(&mut self, _deviation: Deviation, _layer: Layer, _offset: usize) {}
}

/// The settings of one decoder call.
#[non_exhaustive]
pub struct DecodeCtx<'c> {
    /// The mode of the decoder.
    pub mode: Mode,
    /// The limits, which apply in both modes.
    pub limits: &'c Limits,
    /// The receiver of the deviations.
    pub sink: &'c mut dyn DeviationSink,
    /// Is `true` if a decoder already examined the input. A decoder then only counts the items of a
    /// view inside a value, and it does not decode a type inside a value.
    pub(crate) examined: bool,
}

impl<'c> DecodeCtx<'c> {
    /// Makes a context from its fields.
    pub fn new(mode: Mode, limits: &'c Limits, sink: &'c mut dyn DeviationSink) -> Self {
        Self {
            mode,
            limits,
            sink,
            examined: false,
        }
    }

    /// Handles a deviation by the mode.
    ///
    /// The tolerant mode reports the deviation to the sink and returns `Ok`.
    ///
    /// # Errors
    ///
    /// The strict mode returns [`DecodeErrorKind::Rejected`] and reports nothing.
    pub fn tolerate(
        &mut self,
        deviation: Deviation,
        layer: Layer,
        offset: usize,
    ) -> Result<(), DecodeError> {
        match self.mode {
            Mode::Strict => Err(DecodeError {
                kind: DecodeErrorKind::Rejected(deviation),
                layer,
                offset,
            }),
            Mode::Tolerant => {
                self.sink.report(deviation, layer, offset);
                Ok(())
            }
        }
    }
}

impl fmt::Debug for DecodeCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodeCtx")
            .field("mode", &self.mode)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keeps all that a decoder reports.
    #[derive(Default)]
    struct Reports(Vec<(Deviation, Layer, usize)>);

    impl DeviationSink for Reports {
        fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize) {
            self.0.push((deviation, layer, offset));
        }
    }

    #[test]
    fn tolerate_reports_or_rejects() {
        let limits = Limits::default();
        let deviation = Deviation::TpktReservedNonZero;
        let mut seen = Reports::default();
        let mut ctx = DecodeCtx::new(Mode::Tolerant, &limits, &mut seen);
        assert_eq!(ctx.tolerate(deviation, Layer::Tpkt, 1), Ok(()));
        assert_eq!(seen.0, [(deviation, Layer::Tpkt, 1)]);

        let mut seen = Reports::default();
        let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut seen);
        let error = DecodeError {
            kind: DecodeErrorKind::Rejected(deviation),
            layer: Layer::Tpkt,
            offset: 1,
        };
        assert_eq!(ctx.tolerate(deviation, Layer::Tpkt, 1), Err(error));
        assert_eq!(seen.0, []);
    }

    #[test]
    fn a_vec_keeps_the_deviations() {
        let mut seen = Vec::new();
        seen.report(Deviation::TpktReservedNonZero, Layer::Tpkt, 1);
        assert_eq!(seen, [Deviation::TpktReservedNonZero]);
    }

    #[test]
    fn each_deviation_has_its_text() {
        let layer = Layer::Presentation;
        let cases = [
            (
                Deviation::TpktReservedNonZero,
                "reserved octet of the TPKT is not zero",
            ),
            (
                Deviation::CotpTpduSizeNotClass0 { exponent: 12 },
                "TPDU size of 2^12 octets is not permitted in COTP class 0",
            ),
            (
                Deviation::CotpUserDataInConnect,
                "COTP connection PDU has user data",
            ),
            (
                Deviation::CotpDataSequenceNonZero,
                "sequence number of the COTP data PDU is not zero",
            ),
            (
                Deviation::CotpDuplicateParameter { code: 0xC0 },
                "COTP parameter 0xC0 occurs more than one time",
            ),
            (
                Deviation::CotpUnknownParameter { code: 0x0A },
                "unknown parameter 0x0A in the COTP connection confirm",
            ),
            (
                Deviation::CotpParameterNotClass0 { code: 0x87 },
                "COTP connection confirm has the parameter 0x87, which class 0 does not use",
            ),
            (
                Deviation::SessionLengthNotShortest,
                "session length is not in its shortest form",
            ),
            (
                Deviation::SessionParameterNotPermitted { code: 7 },
                "session parameter 7 is not permitted at this position",
            ),
            (
                Deviation::SessionParameterOrder,
                "session parameters are not in ascending order",
            ),
            (
                Deviation::SessionUserDataOver512,
                "session user data is longer than 512 octets",
            ),
            (
                Deviation::UnknownField { layer, tag: 31 },
                "unknown field with tag 31 in the presentation PDU",
            ),
            (
                Deviation::FieldOrder { layer },
                "fields of the presentation PDU are not in the order of its definition",
            ),
            (
                Deviation::PresentationContextAssumed { id: 3 },
                "presentation context 3 has no negotiated meaning, so the usual one is assumed",
            ),
            (
                Deviation::MmsIdentifierTooLong { len: 33 },
                "MMS identifier has 33 octets, but the maximum is 32",
            ),
            (
                Deviation::MmsIdentifierCharacter { octet: 0x2E },
                "octet 0x2E is not permitted at its position in an MMS identifier",
            ),
            (
                Deviation::MmsErrorClassNotContext,
                "class of the MMS service error has a universal tag",
            ),
        ];
        for (deviation, text) in cases {
            assert_eq!(deviation.to_string(), text);
        }
    }
}
