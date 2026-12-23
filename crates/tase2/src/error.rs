// SPDX-License-Identifier: GPL-3.0-or-later

//! Errors of the decoders and the encoders.

use core::fmt;

use thiserror::Error;

use crate::dialect::Deviation;

/// A protocol layer, or the BER codec that the upper layers use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Layer {
    /// The BER codec.
    Ber,
    /// TPKT, the framing on TCP.
    Tpkt,
    /// COTP, the transport layer.
    Cotp,
    /// The session layer.
    Session,
    /// The presentation layer.
    Presentation,
    /// ACSE, the association control.
    Acse,
    /// MMS, the application layer.
    Mms,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Ber => "BER",
            Self::Tpkt => "TPKT",
            Self::Cotp => "COTP",
            Self::Session => "session",
            Self::Presentation => "presentation",
            Self::Acse => "ACSE",
            Self::Mms => "MMS",
        })
    }
}

/// The reason why a decoder rejected its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// The input ends before the end of the PDU.
    #[error("input is truncated")]
    Truncated,
    /// A tag is malformed, or it is not permitted at this position.
    #[error("invalid tag")]
    InvalidTag,
    /// A length is malformed, is out of its range, or does not agree with the data.
    #[error("invalid length")]
    InvalidLength,
    /// A field has a value that is not permitted, a required field is missing, or a field occurs
    /// more than one time. The documentation of each decoder gives all cases.
    #[error("invalid value")]
    InvalidValue,
    /// The type of the PDU is not known.
    #[error("unknown PDU type")]
    UnknownPdu,
    /// The nesting is deeper than [`Limits::max_ber_depth`](crate::limits::Limits::max_ber_depth),
    /// or the nesting of MMS data is deeper than
    /// [`Limits::max_mms_data_depth`](crate::limits::Limits::max_mms_data_depth).
    #[error("nesting depth is over the limit")]
    DepthExceeded,
    /// A PDU has more elements than
    /// [`Limits::max_ber_elements`](crate::limits::Limits::max_ber_elements), or the scan work goes
    /// over the limit of the [`Budget`](crate::ber::Budget).
    #[error("number of elements is over the limit")]
    ElementLimit,
    /// A size or a count is over its limit in [`Limits`](crate::limits::Limits), or there is no
    /// memory for the data. A TPKT above
    /// [`Limits::max_tpkt_len`](crate::limits::Limits::max_tpkt_len) gives
    /// [`InvalidLength`](Self::InvalidLength) instead.
    #[error("size is over the limit")]
    SizeLimit,
    /// The data has more fragments than
    /// [`Limits::max_tsdu_fragments`](crate::limits::Limits::max_tsdu_fragments).
    #[error("number of fragments is over the limit")]
    FragmentLimit,
    /// The strict mode found a deviation.
    #[error("strict mode rejected a deviation: {0}")]
    Rejected(Deviation),
}

/// An error of a decoder, with the layer and the position that caused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[error("{layer} error at offset {offset}: {kind}")]
#[non_exhaustive]
pub struct DecodeError {
    /// The reason.
    pub kind: DecodeErrorKind,
    /// The layer that found the error.
    pub layer: Layer,
    /// The offset in octets from the start of the input of the decoder.
    pub offset: usize,
}

/// An error of an encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[non_exhaustive]
pub enum EncodeError {
    /// The output buffer has no space for the value.
    #[error("output buffer is full")]
    BufferFull,
    /// The value does not fit in its field.
    #[error("value is too large for its field")]
    ValueTooLarge,
    /// The mark is not a position in the written data.
    #[error("mark is not in the written data")]
    InvalidMark,
    /// The value is not permitted, for example an object identifier with one arc.
    #[error("value is not permitted")]
    InvalidValue,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decode_error_names_the_layer_the_offset_and_the_deviation() {
        let deviation = Deviation::SessionParameterNotPermitted { code: 7 };
        let err = DecodeError {
            kind: DecodeErrorKind::Rejected(deviation),
            layer: Layer::Session,
            offset: 3,
        };
        assert_eq!(
            err.to_string(),
            "session error at offset 3: strict mode rejected a deviation: \
             session parameter 7 is not permitted at this position"
        );
    }

    #[test]
    fn each_layer_has_its_name() {
        let cases = [
            (Layer::Ber, "BER"),
            (Layer::Tpkt, "TPKT"),
            (Layer::Cotp, "COTP"),
            (Layer::Session, "session"),
            (Layer::Presentation, "presentation"),
            (Layer::Acse, "ACSE"),
            (Layer::Mms, "MMS"),
        ];
        for (layer, name) in cases {
            assert_eq!(layer.to_string(), name);
            // The name obeys the width of a format string.
            assert_eq!(format!("{layer:>14}"), format!("{name:>14}"));
        }
    }

    #[test]
    fn each_decode_error_has_its_text() {
        let deviation = Deviation::TpktReservedNonZero;
        let cases = [
            (DecodeErrorKind::Truncated, "input is truncated"),
            (DecodeErrorKind::InvalidTag, "invalid tag"),
            (DecodeErrorKind::InvalidLength, "invalid length"),
            (DecodeErrorKind::InvalidValue, "invalid value"),
            (DecodeErrorKind::UnknownPdu, "unknown PDU type"),
            (
                DecodeErrorKind::DepthExceeded,
                "nesting depth is over the limit",
            ),
            (
                DecodeErrorKind::ElementLimit,
                "number of elements is over the limit",
            ),
            (DecodeErrorKind::SizeLimit, "size is over the limit"),
            (
                DecodeErrorKind::FragmentLimit,
                "number of fragments is over the limit",
            ),
            (
                DecodeErrorKind::Rejected(deviation),
                "strict mode rejected a deviation: reserved octet of the TPKT is not zero",
            ),
        ];
        for (kind, text) in cases {
            assert_eq!(kind.to_string(), text);
        }
    }

    #[test]
    fn each_encode_error_has_its_text() {
        let cases = [
            (EncodeError::BufferFull, "output buffer is full"),
            (
                EncodeError::ValueTooLarge,
                "value is too large for its field",
            ),
            (EncodeError::InvalidMark, "mark is not in the written data"),
            (EncodeError::InvalidValue, "value is not permitted"),
        ];
        for (error, text) in cases {
            assert_eq!(error.to_string(), text);
        }
    }
}
