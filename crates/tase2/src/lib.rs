// SPDX-License-Identifier: GPL-3.0-or-later

//! ICCP (TASE.2, IEC 60870-6) protocol with a core that does no I/O.
//!
//! The protocol modules take octets and return values. They read no clock, open no socket, and
//! start no task. The crate is `no_std` and needs `alloc`.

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
pub mod presentation;
pub mod session;
#[cfg(test)]
mod testdata;
pub mod tpkt;
