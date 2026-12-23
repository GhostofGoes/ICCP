// SPDX-License-Identifier: GPL-3.0-or-later

//! TPKT, the framing of the protocol stack on TCP (RFC 1006, section 6).
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::tpkt::{self, Frame};
//!
//! let mut buf = [0; 16];
//! let mut writer = Writer::new(&mut buf);
//! writer.prepend(&[0x02, 0xF0, 0x80])?;
//! tpkt::wrap(&mut writer)?;
//! assert_eq!(writer.as_bytes(), [0x03, 0x00, 0x00, 0x07, 0x02, 0xF0, 0x80]);
//!
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
//! let frame = tpkt::decode(writer.as_bytes(), &mut ctx)?;
//! assert_eq!(frame, Frame::Complete { payload: &[0x02, 0xF0, 0x80], consumed: 7 });
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Evidence
//!
//! The tolerant mode accepts one deviation, [`Deviation::TpktReservedNonZero`]. The fact behind it
//! is that a real product sends the value zero in the reserved octet. Its status in the
//! [evidence register][evidence] is Confirmed.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

use crate::ber::Writer;
use crate::dialect::{DecodeCtx, Deviation, Mode};
use crate::error::{DecodeError, DecodeErrorKind, EncodeError, Layer};
use crate::limits::Limits;

/// The length of the header, in octets.
pub const HEADER_LEN: usize = 4;

const VERSION: u8 = 3;

/// The minimum length of a frame, in octets, with its header.
const MIN_LEN: u16 = 7;

/// The result of [`decode`] for input that has no error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a frame is either complete or not complete"
)]
pub enum Frame<'a> {
    /// The input starts with a full frame.
    Complete {
        /// The octets of the frame after its header.
        payload: &'a [u8],
        /// The length of the frame, in octets, with its header. The next frame starts at this
        /// offset of the input.
        consumed: usize,
    },
    /// The input holds a part of a frame, or it is empty.
    Incomplete {
        /// The count of octets that are missing from the frame. If the input is shorter than the
        /// header, the count of octets that are missing from the header.
        needed: usize,
    },
}

/// Decodes the frame at the start of the input. More octets can follow the frame.
///
/// After [`Frame::Incomplete`], call again with the same octets and the ones that follow them.
///
/// The decoder does not wait for the full frame to find an error. It examines the version and the
/// reserved octet as soon as each one is present, and the length as soon as the header is complete.
/// The tolerant mode reports a deviation only together with [`Frame::Complete`], so repeated calls
/// for one frame report it one time.
///
/// # Errors
///
/// - [`DecodeErrorKind::InvalidValue`] at offset 0 if the version is not 3.
/// - [`DecodeErrorKind::Rejected`] at offset 1 if the reserved octet is not zero and the mode is
///   strict. The tolerant mode accepts the frame and reports [`Deviation::TpktReservedNonZero`].
/// - [`DecodeErrorKind::InvalidLength`] at offset 2 if the length is below 7 or above
///   [`Limits::max_tpkt_len`].
pub fn decode<'a>(input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Frame<'a>, DecodeError> {
    if input.first().is_some_and(|&version| version != VERSION) {
        return Err(error(DecodeErrorKind::InvalidValue, 0));
    }
    let frame = split(input, ctx.limits);
    let reserved_non_zero = input.get(1).is_some_and(|&reserved| reserved != 0);
    if reserved_non_zero
        && (ctx.mode == Mode::Strict || matches!(frame, Ok(Frame::Complete { .. })))
    {
        ctx.tolerate(Deviation::TpktReservedNonZero, Layer::Tpkt, 1)?;
    }
    frame
}

/// Reads the length, and splits the frame from the octets that follow it.
fn split<'a>(input: &'a [u8], limits: &Limits) -> Result<Frame<'a>, DecodeError> {
    let &[_, _, high, low, ..] = input else {
        return Ok(Frame::Incomplete {
            needed: HEADER_LEN.saturating_sub(input.len()),
        });
    };
    let len = u16::from_be_bytes([high, low]);
    if !(MIN_LEN..=limits.max_tpkt_len).contains(&len) {
        return Err(error(DecodeErrorKind::InvalidLength, 2));
    }
    let len = usize::from(len);
    Ok(match input.get(HEADER_LEN..len) {
        Some(payload) => Frame::Complete {
            payload,
            consumed: len,
        },
        None => Frame::Incomplete {
            needed: len.saturating_sub(input.len()),
        },
    })
}

/// Returns the length of the frame that starts with these octets, with its header. The length can
/// be above [`Limits::max_tpkt_len`], and the function does not examine the reserved octet.
///
/// Returns `None` if the header is not complete, or if it does not show where the next frame
/// starts.
pub(crate) fn frame_len(input: &[u8]) -> Option<usize> {
    let &[VERSION, _, high, low, ..] = input else {
        return None;
    };
    let len = u16::from_be_bytes([high, low]);
    (len >= MIN_LEN).then_some(usize::from(len))
}

const fn error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
    DecodeError {
        kind,
        layer: Layer::Tpkt,
        offset,
    }
}

/// Prepends the header for the octets that the writer holds.
///
/// All octets of the writer become the payload of one frame. The caller supplies at least three
/// octets: [`decode`] rejects a frame with a shorter payload, and this function does not check it.
///
/// # Errors
///
/// A call that returns an error adds no octets.
///
/// - [`EncodeError::ValueTooLarge`] if the writer holds more than 65,531 octets.
/// - [`EncodeError::BufferFull`] if the buffer does not have space for the header.
pub fn wrap(w: &mut Writer<'_>) -> Result<(), EncodeError> {
    let len = w
        .len()
        .checked_add(HEADER_LEN)
        .and_then(|len| u16::try_from(len).ok())
        .ok_or(EncodeError::ValueTooLarge)?;
    let [high, low] = len.to_be_bytes();
    w.prepend(&[VERSION, 0, high, low])
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;
    use crate::dialect::Discard;
    use crate::testdata::{ACCEPT, CC, CONNECT, CR, DATA};

    /// Returns the TPKT header plus the payload.
    fn frame(payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len().checked_add(HEADER_LEN).unwrap()).unwrap();
        let [high, low] = len.to_be_bytes();
        [&[0x03, 0x00, high, low], payload].concat()
    }

    fn decode_with<'a>(
        mode: Mode,
        limits: &Limits,
        input: &'a [u8],
    ) -> (Result<Frame<'a>, DecodeError>, Vec<Deviation>) {
        let mut deviations = Vec::new();
        let result = decode(input, &mut DecodeCtx::new(mode, limits, &mut deviations));
        (result, deviations)
    }

    fn strict(input: &[u8]) -> (Result<Frame<'_>, DecodeError>, Vec<Deviation>) {
        decode_with(Mode::Strict, &Limits::default(), input)
    }

    fn tolerant(input: &[u8]) -> (Result<Frame<'_>, DecodeError>, Vec<Deviation>) {
        decode_with(Mode::Tolerant, &Limits::default(), input)
    }

    fn tpkt_error(kind: DecodeErrorKind, offset: usize) -> DecodeError {
        DecodeError {
            kind,
            layer: Layer::Tpkt,
            offset,
        }
    }

    #[test]
    fn decodes_a_frame_and_reports_the_rest() {
        let mut input = frame(CR); // 03 00 00 16 ...
        input.extend_from_slice(&[0x03, 0x00]);
        let (limits, mut sink) = (Limits::default(), Discard);
        let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
        assert_eq!(
            decode(&input, &mut ctx).unwrap(),
            Frame::Complete {
                payload: CR,
                consumed: 22
            }
        );
        assert_eq!(
            decode(&input[22..], &mut ctx).unwrap(),
            Frame::Incomplete { needed: 2 }
        );
        assert_eq!(
            decode(&input[..10], &mut ctx).unwrap(),
            Frame::Incomplete { needed: 12 }
        );
    }

    #[test]
    fn rejects_a_bad_header() {
        assert_eq!(
            strict(&[0x02, 0x00, 0x00, 0x07, 1, 2, 3])
                .0
                .unwrap_err()
                .kind,
            DecodeErrorKind::InvalidValue
        );
        assert_eq!(
            strict(&[0x03, 0x00, 0x00, 0x06, 1, 2]).0.unwrap_err().kind,
            DecodeErrorKind::InvalidLength
        );
        assert_eq!(
            strict(&[0x03, 0x01, 0x00, 0x07, 2, 0xF0, 0x80])
                .0
                .unwrap_err()
                .kind,
            DecodeErrorKind::Rejected(Deviation::TpktReservedNonZero)
        );
        let (result, deviations) = tolerant(&[0x03, 0x01, 0x00, 0x07, 2, 0xF0, 0x80]);
        assert!(matches!(
            result.unwrap(),
            Frame::Complete { consumed: 7, .. }
        ));
        assert_eq!(deviations, vec![Deviation::TpktReservedNonZero]);
    }

    #[test]
    fn wrap_prepends_the_header() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        w.prepend(CR).unwrap();
        wrap(&mut w).unwrap();
        assert_eq!(&w.as_bytes()[..4], &[0x03, 0x00, 0x00, 0x16]);
    }

    #[test]
    fn a_part_of_a_header_needs_the_rest_of_the_header() {
        let header = &frame(CR)[..HEADER_LEN];
        for (present, needed) in [(0, 4), (1, 3), (2, 2), (3, 1)] {
            for decoder in [strict, tolerant] {
                assert_eq!(
                    decoder(&header[..present]),
                    (Ok(Frame::Incomplete { needed }), vec![]),
                    "{present}"
                );
            }
        }
    }

    #[test]
    fn each_error_comes_with_the_octet_that_causes_it() {
        let version = tpkt_error(DecodeErrorKind::InvalidValue, 0);
        let reserved = tpkt_error(DecodeErrorKind::Rejected(Deviation::TpktReservedNonZero), 1);
        let length = tpkt_error(DecodeErrorKind::InvalidLength, 2);
        // Each row has the input, the error of the strict mode, and the error of the tolerant mode.
        // A header with more than one error gives the first one that the mode does not accept.
        let cases: [(&[u8], _, _); 8] = [
            (&[0x02], version, Some(version)),
            (&[0x04], version, Some(version)),
            (&[0x00, 0x01, 0x00, 0x06], version, Some(version)),
            (&[0x03, 0x01], reserved, None),
            (&[0x03, 0xFF, 0x00], reserved, None),
            (&[0x03, 0x00, 0x00, 0x00], length, Some(length)),
            (&[0x03, 0x00, 0x00, 0x06], length, Some(length)),
            (&[0x03, 0x01, 0x00, 0x06], reserved, Some(length)),
        ];
        for (input, in_strict, in_tolerant) in cases {
            assert_eq!(strict(input), (Err(in_strict), vec![]), "{input:02X?}");
            let (result, deviations) = tolerant(input);
            assert_eq!(result.err(), in_tolerant, "{input:02X?}");
            assert_eq!(deviations, [], "{input:02X?}");
        }
    }

    #[test]
    fn a_deviation_is_reported_only_with_the_complete_frame() {
        let mut input = frame(CR);
        input[1] = 0x01;
        for present in 0..input.len() {
            let (result, deviations) = tolerant(&input[..present]);
            assert!(
                matches!(result, Ok(Frame::Incomplete { .. })),
                "{present}: {result:?}"
            );
            assert_eq!(deviations, [], "{present}");
        }
        assert_eq!(
            tolerant(&input),
            (
                Ok(Frame::Complete {
                    payload: CR,
                    consumed: 22
                }),
                vec![Deviation::TpktReservedNonZero]
            )
        );
    }

    #[test]
    fn the_shortest_frame_has_seven_octets() {
        let input = [0x03, 0x00, 0x00, 0x07, 0x02, 0xF0, 0x80];
        for decoder in [strict, tolerant] {
            assert_eq!(
                decoder(&input),
                (
                    Ok(Frame::Complete {
                        payload: &[0x02, 0xF0, 0x80],
                        consumed: 7
                    }),
                    vec![]
                )
            );
        }
    }

    #[test]
    fn a_length_above_the_limit_is_an_error() {
        let limits = Limits::default().with_max_tpkt_len(22);
        let at_limit = frame(CR);
        let above_limit = frame(&[CR, &[0x00]].concat());
        for mode in [Mode::Strict, Mode::Tolerant] {
            assert_eq!(
                decode_with(mode, &limits, &at_limit).0,
                Ok(Frame::Complete {
                    payload: CR,
                    consumed: 22
                })
            );
            for input in [&above_limit[..], &above_limit[..HEADER_LEN]] {
                assert_eq!(
                    decode_with(mode, &limits, input).0,
                    Err(tpkt_error(DecodeErrorKind::InvalidLength, 2))
                );
            }
        }
    }

    #[test]
    fn wrap_accepts_a_payload_that_fits_in_the_length_field() {
        let mut buf = vec![0; 65_536];
        let payload = vec![0xAA; 65_531];
        let mut w = Writer::new(&mut buf);
        w.prepend(&payload).unwrap();
        wrap(&mut w).unwrap();
        assert_eq!(
            strict(w.as_bytes()).0,
            Ok(Frame::Complete {
                payload: &payload,
                consumed: 65_535
            })
        );

        let payload = vec![0xAA; 65_532];
        let mut w = Writer::new(&mut buf);
        w.prepend(&payload).unwrap();
        assert_eq!(wrap(&mut w), Err(EncodeError::ValueTooLarge));
        assert_eq!(w.as_bytes(), payload);
    }

    #[test]
    fn wrap_writes_the_full_header_or_nothing() {
        for free in 0..=HEADER_LEN {
            let mut buf = vec![0; CR.len() + free];
            let mut w = Writer::new(&mut buf);
            w.prepend(CR).unwrap();
            let result = wrap(&mut w);
            if free < HEADER_LEN {
                assert_eq!(result, Err(EncodeError::BufferFull), "{free}");
                assert_eq!(w.as_bytes(), CR, "{free}");
            } else {
                assert_eq!(result, Ok(()));
                assert_eq!(w.as_bytes(), frame(CR));
            }
        }
    }

    /// Decodes the input in both modes, and examines the rules that apply to each input.
    fn check(input: &[u8]) {
        let (in_strict, in_tolerant) = (strict(input), tolerant(input));
        for (result, deviations) in [&in_strict, &in_tolerant] {
            match *result {
                Ok(Frame::Complete { payload, consumed }) => {
                    assert_eq!(payload, &input[HEADER_LEN..consumed]);
                }
                Ok(Frame::Incomplete { needed }) => {
                    assert_ne!(needed, 0);
                    assert_eq!(*deviations, []);
                }
                Err(error) => {
                    assert_eq!(error.layer, Layer::Tpkt);
                    assert!(error.offset < input.len());
                    assert_eq!(*deviations, []);
                }
            }
        }
        assert_eq!(in_strict.1, []);
        if in_strict.0.is_ok() {
            assert_eq!(in_strict, in_tolerant);
        }
    }

    #[test]
    fn no_change_to_a_capture_vector_makes_the_decoder_panic() {
        for payload in [CR, CC, CONNECT, ACCEPT, DATA] {
            let mut input = frame(payload);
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
    fn arb_frame() -> impl Strategy<Value = Vec<u8>> {
        (0_u8..2, 0_u16..600, vec(any::<u8>(), 508)).prop_map(|(reserved, len, rest)| {
            let [high, low] = len.to_be_bytes();
            [vec![0x03, reserved, high, low], rest].concat()
        })
    }

    proptest! {
        #[test]
        fn no_input_makes_the_decoder_panic(
            input in prop_oneof![vec(any::<u8>(), 0..=512), arb_frame()],
        ) {
            check(&input);
        }

        #[test]
        fn a_wrapped_payload_decodes_to_the_same_payload(
            payload in vec(any::<u8>(), 3..=2_000),
        ) {
            let mut buf = vec![0; 2_004];
            let mut w = Writer::new(&mut buf);
            w.prepend(&payload).unwrap();
            wrap(&mut w).unwrap();
            prop_assert_eq!(w.as_bytes(), frame(&payload));
            prop_assert_eq!(
                strict(w.as_bytes()).0,
                Ok(Frame::Complete { payload: &payload, consumed: w.len() })
            );
        }
    }
}
