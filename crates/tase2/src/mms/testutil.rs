// SPDX-License-Identifier: GPL-3.0-or-later

//! Helpers that the tests of the MMS modules share.

use proptest::collection::{SizeRange, vec};
use proptest::prelude::*;

use crate::ber::Writer;
use crate::error::EncodeError;

/// Returns an element with a definite length in its shortest form. The tag is one octet, and the
/// content has at most 65,535 octets.
pub(super) fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let [high, low] = u16::try_from(content.len()).unwrap().to_be_bytes();
    let header = match (high, low) {
        (0, 0..=0x7F) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [&header, content].concat()
}

/// Returns the octets that a call writes to an empty writer, which has space for 65,536 octets.
pub(super) fn written(call: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    let mut buf = vec![0xEE; 65_536];
    let mut w = Writer::new(&mut buf);
    call(&mut w).unwrap();
    w.as_bytes().to_vec()
}

/// Octets that a value can borrow. The test does not free them.
pub(super) fn arb_static(len: impl Into<SizeRange>) -> impl Strategy<Value = &'static [u8]> {
    vec(any::<u8>(), len).prop_map(|octets| &*octets.leak())
}
