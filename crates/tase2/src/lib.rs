// SPDX-License-Identifier: GPL-3.0-or-later

//! ICCP (TASE.2, IEC 60870-6) protocol with a core that does no I/O.
//!
//! The protocol modules take octets and return values. They read no clock, open no socket, and
//! start no task. The crate is `no_std` and needs `alloc`.
//!
//! The crate decodes and encodes the five layers below MMS. The module [`mms`] decodes and encodes
//! the MMS PDUs with the services that TASE.2 Blocks 1 to 5 use. This includes the names, the data
//! values, the types, and the variable accesses in these PDUs. The module gives each other service
//! as octets. The crate has no association and no network I/O yet.
//!
//! # Layers
//!
//! | Module | Layer | Standard |
//! |---|---|---|
//! | [`tpkt`] | TPKT, the framing on TCP | RFC 1006 |
//! | [`cotp`] | COTP class 0, the transport layer | ITU-T X.224 |
//! | [`session`] | The session layer | ITU-T X.225 |
//! | [`presentation`] | The presentation layer | ITU-T X.226 |
//! | [`acse`] | ACSE, the association control | ITU-T X.227 |
//! | [`mms`] | MMS, the services that read, write, and report variables | ISO 9506 |
//!
//! The module [`ber`] has the codec (ITU-T X.690) that the presentation layer, ACSE, and MMS use.
//! The module [`dissect`] joins the layers for one TCP connection, up to the MMS PDUs. Its
//! [main rule](dissect#the-main-rule) gives the conditions for a correct result.
//!
//! # Modes and limits
//!
//! Each decoder of a layer has a strict mode and a tolerant mode. The strict mode rejects a
//! [`Deviation`](dialect::Deviation), and the tolerant mode reports it. [`Limits`](limits::Limits)
//! keeps the memory and the work of a decoder bounded in both modes.
//!
//! The [evidence register][evidence] has a status and the sources for each wire fact behind the
//! decoders.
//!
//! # Decode a PDU
//!
//! This example decodes the first TPKT frame of a public capture. The frame has a connection
//! request:
//!
//! ```
//! use tase2::cotp::{self, Tpdu, TpduSize};
//! use tase2::dialect::{DecodeCtx, Mode};
//! use tase2::limits::Limits;
//! use tase2::tpkt::{self, Frame};
//!
//! let octets = [
//!     0x03, 0x00, 0x00, 0x16, 0x11, 0xE0, 0x00, 0x00, 0xB0, 0x01, 0x00, //
//!     0xC0, 0x01, 0x0A, 0xC1, 0x02, 0x00, 0x01, 0xC2, 0x02, 0x00, 0x02,
//! ];
//! let limits = Limits::default();
//! let mut deviations = Vec::new();
//! let mut ctx = DecodeCtx::new(Mode::Tolerant, &limits, &mut deviations);
//!
//! let Frame::Complete { payload, consumed } = tpkt::decode(&octets, &mut ctx)? else {
//!     return Err("the frame is not complete".into());
//! };
//! assert_eq!(consumed, octets.len());
//! let Tpdu::ConnectRequest(request) = cotp::decode(payload, &mut ctx)? else {
//!     return Err("the TPDU is not a connection request".into());
//! };
//! assert_eq!(request.tpdu_size.map(TpduSize::octets), Some(1024));
//! assert_eq!(request.called_tsel, Some(&[0x00, 0x02][..]));
//! assert_eq!(deviations, []);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Encode a PDU
//!
//! A [`Writer`](ber::Writer) fills a buffer from its end, so each layer puts its header in front of
//! the octets of the layer above it. This example gives an MMS PDU the headers of the four layers
//! that carry it in an open association:
//!
//! ```
//! use tase2::ber::Writer;
//! use tase2::{cotp, presentation, session, tpkt};
//!
//! let mut buf = [0; 64];
//! let mut writer = Writer::new(&mut buf);
//! // The first confirmed request of the same capture.
//! writer.prepend(&[0xA0, 0x06, 0x02, 0x02, 0x11, 0x4F, 0x82, 0x00])?;
//! // The value 3 is the usual identifier of the presentation context of MMS.
//! presentation::wrap_user_data(&mut writer, 3)?;
//! session::wrap_data(&mut writer)?;
//! cotp::wrap_data(&mut writer, true)?;
//! tpkt::wrap(&mut writer)?;
//! assert_eq!(
//!     writer.as_bytes(),
//!     [
//!         0x03, 0x00, 0x00, 0x1C, // TPKT
//!         0x02, 0xF0, 0x80, // COTP
//!         0x01, 0x00, 0x01, 0x00, // Session
//!         0x61, 0x0F, 0x30, 0x0D, 0x02, 0x01, 0x03, 0xA0, 0x08, // Presentation
//!         0xA0, 0x06, 0x02, 0x02, 0x11, 0x4F, 0x82, 0x00, // MMS
//!     ]
//! );
//! # Ok::<(), tase2::error::EncodeError>(())
//! ```
//!
//! # Decode an MMS PDU
//!
//! This example decodes an information report. The report names a list of variables, and it has the
//! code of a failure and a boolean value:
//!
//! ```
//! use tase2::dialect::{DecodeCtx, Discard, Mode};
//! use tase2::limits::Limits;
//! use tase2::mms::data::Data;
//! use tase2::mms::name::{Identifier, ObjectName};
//! use tase2::mms::service::UnconfirmedService;
//! use tase2::mms::variable::{AccessResult, DataAccessError, VariableAccess};
//! use tase2::mms::{self, Pdu};
//!
//! let octets = b"\xA3\x17\xA0\x15\xA1\x0B\xA1\x09\x1A\x04TEST\x1A\x01A\
//!     \xA0\x06\x80\x01\x0A\x83\x01\x00";
//! let (limits, mut sink) = (Limits::default(), Discard);
//! let mut ctx = DecodeCtx::new(Mode::Tolerant, &limits, &mut sink);
//! let Pdu::Unconfirmed(pdu) = mms::decode(octets, &mut ctx)? else {
//!     return Err("the PDU is not unconfirmed".into());
//! };
//! let UnconfirmedService::InformationReport(report) = pdu.service else {
//!     return Err("the service is not an information report".into());
//! };
//!
//! let list = ObjectName::DomainSpecific {
//!     domain: Identifier::from_bytes(b"TEST"),
//!     item: Identifier::from_bytes(b"A"),
//! };
//! assert_eq!(report.access, VariableAccess::ListName(list));
//! assert!(report.results.iter().eq([
//!     AccessResult::Failure(DataAccessError::OBJECT_NON_EXISTENT),
//!     AccessResult::Success(Data::Boolean(false)),
//! ]));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! # Features
//!
//! No feature is on by default.
//!
//! - `cli` adds the program `tase2`. Its command `decode` prints the PDUs of a capture file. The
//!   feature uses the standard library, and it adds nothing to the public API.
//!
//! # Minimum Rust version
//!
//! The minimum Rust version is 1.100. It rises only in a minor release.
//!
//! [evidence]: https://github.com/GhostofGoes/ICCP/blob/main/docs/evidence.md

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "cli")]
extern crate std;

pub mod acse;
pub mod ber;
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod cli;
pub mod cotp;
pub mod dialect;
pub mod dissect;
pub mod error;
pub mod limits;
pub mod mms;
pub mod presentation;
pub mod session;
#[cfg(test)]
mod testdata;
pub mod tpkt;
