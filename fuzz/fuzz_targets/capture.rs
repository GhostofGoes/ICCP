// SPDX-License-Identifier: GPL-3.0-or-later

//! Gives a capture file to the function behind the `decode` command.
//!
//! The first octet of the input selects the options. Bit 1 selects the mode: 0 is strict, and 1 is
//! tolerant. Bit 2 is the option `resync`. The other octets are the file. The TCP port is 102.

#![no_main]

use std::io;

use libfuzzer_sys::fuzz_target;
use tase2::cli::decode::{DecodeOptions, run};
use tase2::dialect::Mode;

fuzz_target!(|data: &[u8]| {
    let Some((flags, file)) = data.split_first() else {
        return;
    };
    let mut options = DecodeOptions::default();
    options.mode = if flags & 1 == 0 {
        Mode::Strict
    } else {
        Mode::Tolerant
    };
    options.resync = flags & 2 != 0;
    let _ = run(file, &options, &mut io::sink());
});
