// SPDX-License-Identifier: GPL-3.0-or-later

//! The codec for the subset of BER that MMS and the upper layers use.

mod length;
mod tag;

pub use length::Length;
pub use tag::{Class, Tag};
