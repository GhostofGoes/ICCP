// SPDX-License-Identifier: GPL-3.0-or-later

//! The codec for the subset of BER that MMS and the upper layers use.
//!
//! A [`Writer`] fills a buffer from its end, and a [`Reader`] borrows its values from the input:
//!
//! ```
//! use tase2::ber::{Budget, Oid, Reader, Tag, Writer};
//! use tase2::limits::Limits;
//!
//! // The name of an application context, which is the field with the tag number 1 in an AARQ.
//! let mut buf = [0; 16];
//! let mut writer = Writer::new(&mut buf);
//! let field = writer.mark();
//! writer.oid(Tag::universal(6), &[1, 0, 9506, 2, 3])?;
//! writer.wrap(Tag::context(1).constructed(), field)?;
//! assert_eq!(writer.as_bytes(), [0xA1, 0x07, 0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x03]);
//!
//! let budget = Budget::new(&Limits::default());
//! let mut reader = Reader::new(writer.as_bytes(), &budget);
//! let field = reader.read()?;
//! let name = reader.enter(&field)?.read()?;
//! assert_eq!(Oid::from_content(name.content)?.to_string(), "1.0.9506.2.3");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Evidence
//!
//! The codec has no modes. It has one tolerant rule: [`decode_integer`] and [`decode_unsigned`]
//! accept an integer that is not in its shortest form, which X.690 8.3.2 does not permit. The fact
//! behind it is that a peer can send such an integer. Its status in the
//! [evidence register][evidence] is Unverified.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

pub(crate) mod fields;
mod length;
mod reader;
mod tag;
mod value;
mod writer;

pub use length::Length;
pub use reader::{Budget, Reader, Tlv};
pub use tag::{Class, Tag};
pub use value::{BitString, Oid, decode_bool, decode_integer, decode_unsigned, string_parts};
pub use writer::{Mark, Writer};
