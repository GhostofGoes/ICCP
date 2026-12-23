// SPDX-License-Identifier: GPL-3.0-or-later

//! Decodes a TPDU. A TPDU that decodes must also encode, and decode again to the same value.
//!
//! The first octet of the input selects the mode: even is strict, and odd is tolerant.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tase2::ber::Writer;
use tase2::cotp;
use tase2::dialect::{DecodeCtx, Discard, Mode};
use tase2::limits::Limits;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, input)) = data.split_first() else {
        return;
    };
    let mode = if selector % 2 == 0 {
        Mode::Strict
    } else {
        Mode::Tolerant
    };
    let limits = Limits::default();
    let Ok(tpdu) = cotp::decode(input, &mut DecodeCtx::new(mode, &limits, &mut Discard)) else {
        return;
    };

    // Larger than the input, so that the encoder always has sufficient space.
    let mut buf = vec![0; input.len() + 64];
    let mut writer = Writer::new(&mut buf);
    tpdu.encode(&mut writer).unwrap();
    let mut deviations = Vec::new();
    let mut ctx = DecodeCtx::new(mode, &limits, &mut deviations);
    assert_eq!(cotp::decode(writer.as_bytes(), &mut ctx), Ok(tpdu));
    // A guard: the strict mode turns each deviation into an error, so this cannot fail today.
    assert!(mode == Mode::Tolerant || deviations.is_empty());
});
