// SPDX-License-Identifier: GPL-3.0-or-later

//! Decodes a PPDU or user data. A PPDU that decodes must also encode, and decode again to the same
//! value. The same applies to each single ASN.1 value of user data. The crate has no encoder for
//! the two other forms of a value, or for the name of a transfer syntax.
//!
//! The first octet of the input selects the mode: even is strict, and odd is tolerant. The second
//! octet selects the decoder.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tase2::ber::Writer;
use tase2::dialect::{DecodeCtx, Discard, Mode};
use tase2::error::{DecodeError, EncodeError};
use tase2::limits::Limits;
use tase2::presentation::{self, Abort, Cp, Cpa, Cpr, Pdv, PdvValue};

#[derive(Debug, PartialEq)]
enum Ppdu<'a> {
    Cp(Cp<'a>),
    Cpa(Cpa<'a>),
    Cpr(Cpr<'a>),
    Abort(Abort<'a>),
}

impl<'a> Ppdu<'a> {
    fn decode(decoder: u8, input: &'a [u8], ctx: &mut DecodeCtx<'_>) -> Result<Self, DecodeError> {
        match decoder {
            0 => presentation::decode_cp(input, ctx).map(Self::Cp),
            1 => presentation::decode_cpa(input, ctx).map(Self::Cpa),
            2 => presentation::decode_cpr(input, ctx).map(Self::Cpr),
            _ => presentation::decode_abort(input, ctx).map(Self::Abort),
        }
    }

    fn encode(&self, writer: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Cp(cp) => cp.encode(writer),
            Self::Cpa(cpa) => cpa.encode(writer),
            Self::Cpr(cpr) => cpr.encode(writer),
            Self::Abort(abort) => abort.encode(writer),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let &[selector, decoder, ref input @ ..] = data else {
        return;
    };
    let mode = if selector % 2 == 0 {
        Mode::Strict
    } else {
        Mode::Tolerant
    };
    match decoder % 5 {
        4 => check_user_data(mode, input),
        decoder => check_ppdu(mode, decoder, input),
    }
});

fn check_ppdu(mode: Mode, decoder: u8, input: &[u8]) {
    let limits = Limits::default();
    let result = Ppdu::decode(
        decoder,
        input,
        &mut DecodeCtx::new(mode, &limits, &mut Discard),
    );
    let Ok(ppdu) = result else {
        return;
    };
    // These functions decode the items of a list again.
    match &ppdu {
        Ppdu::Cp(cp) => cp.contexts().for_each(drop),
        Ppdu::Cpa(cpa) => cpa.results().for_each(drop),
        _ => {}
    }

    // Larger than the input, so that the encoder always has sufficient space.
    let mut buf = vec![0; input.len() + 64];
    let mut writer = Writer::new(&mut buf);
    ppdu.encode(&mut writer).unwrap();
    let mut deviations = Vec::new();
    let mut ctx = DecodeCtx::new(mode, &limits, &mut deviations);
    assert_eq!(Ppdu::decode(decoder, writer.as_bytes(), &mut ctx), Ok(ppdu));
    // A guard: the strict mode turns each deviation into an error, so this cannot fail today.
    assert!(mode == Mode::Tolerant || deviations.is_empty());
}

fn check_user_data(mode: Mode, input: &[u8]) {
    let Ok(values) = decode_user_data(mode, input) else {
        return;
    };
    for Pdv {
        context_id, value, ..
    } in values
    {
        let PdvValue::SingleAsn1(element) = value else {
            continue;
        };
        let mut buf = vec![0; input.len() + 64];
        let mut writer = Writer::new(&mut buf);
        writer.prepend(element).unwrap();
        presentation::wrap_user_data(&mut writer, context_id).unwrap();
        assert_eq!(
            decode_user_data(mode, writer.as_bytes()),
            Ok(vec![Pdv::new(context_id, value)])
        );
    }
}

fn decode_user_data(mode: Mode, input: &[u8]) -> Result<Vec<Pdv<'_>>, DecodeError> {
    let (limits, mut deviations, mut values) = (Limits::default(), Vec::new(), Vec::new());
    let mut ctx = DecodeCtx::new(mode, &limits, &mut deviations);
    presentation::decode_user_data(input, &mut ctx, &mut |value| values.push(value))?;
    assert_eq!(deviations, []);
    Ok(values)
}
