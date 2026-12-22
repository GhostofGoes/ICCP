// SPDX-License-Identifier: GPL-3.0-or-later

//! The codec for the subset of BER that MMS and the upper layers use.

mod length;
mod reader;
mod tag;
mod value;
mod writer;

pub use length::Length;
pub use reader::{Budget, Reader, Tlv};
pub use tag::{Class, Tag};
pub use value::{BitString, Oid, decode_bool, decode_integer, string_parts};
pub use writer::{Mark, Writer};
