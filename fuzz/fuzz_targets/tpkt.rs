// SPDX-License-Identifier: GPL-3.0-or-later

//! Decodes a TPKT. A complete frame must also encode, and decode again to the same value.
//!
//! The first octet of the input selects the mode: even is strict, and odd is tolerant.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tase2::ber::Writer;
use tase2::dialect::{DecodeCtx, Discard, Mode};
use tase2::limits::Limits;
use tase2::tpkt::{self, Frame};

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
    let result = tpkt::decode(input, &mut DecodeCtx::new(mode, &limits, &mut Discard));
    let Ok(Frame::Complete { payload, consumed }) = result else {
        return;
    };

    // Larger than the input, so that the encoder always has sufficient space.
    let mut buf = vec![0; input.len() + 64];
    let mut writer = Writer::new(&mut buf);
    writer.prepend(payload).unwrap();
    tpkt::wrap(&mut writer).unwrap();
    let mut deviations = Vec::new();
    let mut ctx = DecodeCtx::new(mode, &limits, &mut deviations);
    assert_eq!(
        tpkt::decode(writer.as_bytes(), &mut ctx),
        Ok(Frame::Complete { payload, consumed })
    );
    // A guard: the strict mode turns each deviation into an error, so this cannot fail today.
    assert!(mode == Mode::Tolerant || deviations.is_empty());
});
