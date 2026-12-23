// SPDX-License-Identifier: GPL-3.0-or-later

//! Reads each BER element at each depth, and decodes the content of each primitive one.
//!
//! The first octet of the input is the mode in the other targets. The BER reader has no mode, so
//! this target skips the octet.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tase2::ber::{BitString, Budget, Oid, Reader, decode_bool, decode_integer, string_parts};
use tase2::limits::Limits;

fuzz_target!(|data: &[u8]| {
    let Some((_, input)) = data.split_first() else {
        return;
    };
    let budget = Budget::new(&Limits::default());
    let mut open = vec![Reader::new(input, &budget)];
    while let Some(reader) = open.last_mut() {
        if reader.is_empty() {
            open.pop();
            continue;
        }
        let Ok(tlv) = reader.read() else {
            return;
        };
        if let Ok(parts) = string_parts(&tlv, reader) {
            parts.for_each(drop);
        }
        if tlv.tag.constructed {
            let Ok(nested) = reader.enter(&tlv) else {
                return;
            };
            open.push(nested);
        } else {
            decode_content(tlv.content);
        }
    }
});

fn decode_content(content: &[u8]) {
    let _ = decode_bool(content);
    let _ = decode_integer(content);
    if let Ok(name) = Oid::from_content(content) {
        name.arcs().for_each(drop);
    }
    if let Ok(bits) = BitString::from_content(content) {
        for index in 0..=content.len() * 8 {
            let _ = bits.bit(index);
        }
    }
}
