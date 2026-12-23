// SPDX-License-Identifier: GPL-3.0-or-later

//! Gives the octets of both sides of a connection to the dissector, in chunks.
//!
//! The first octet of the input selects the mode: even is strict, and odd is tolerant. The second
//! octet is the size of a chunk, where 0 counts as 1. The third octet selects one gap: the lower
//! four bits are the count of missing octets, and the upper four bits are the index of the chunk
//! after the gap. The other octets are the chunks. The first chunk is from the caller, and the side
//! changes after each chunk. If a side lost its framing, its next chunk starts with a `resync`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tase2::dialect::{Discard, Mode};
use tase2::dissect::{Dissector, Side};
use tase2::limits::Limits;

fuzz_target!(|data: &[u8]| {
    let &[mode, chunk_len, gap, ref input @ ..] = data else {
        return;
    };
    let mode = if mode % 2 == 0 {
        Mode::Strict
    } else {
        Mode::Tolerant
    };
    let mut dissector = Dissector::new(mode, Limits::default());
    let sides = [Side::Caller, Side::Called].into_iter().cycle();
    let chunk_len = usize::from(chunk_len).max(1);
    let mut rest = input;
    for (number, side) in sides.enumerate() {
        if rest.is_empty() {
            return;
        }
        let (mut chunk, after) = rest.split_at_checked(chunk_len).unwrap_or((rest, &[]));
        rest = after;
        if dissector.framing_lost(side) {
            dissector.resync(side);
        }
        if number == usize::from(gap >> 4) {
            dissector.gap(side, u64::from(gap & 0x0F));
        }
        while !chunk.is_empty() {
            let len = chunk.len();
            let result = dissector.push(side, &mut chunk, &mut Discard, &mut |_| {});
            if result.is_ok() {
                assert_eq!(chunk, []);
            }
            assert!(chunk.len() < len, "an error used no octet: {result:?}");
        }
    }
});
