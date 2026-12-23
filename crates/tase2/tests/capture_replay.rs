// SPDX-License-Identifier: GPL-3.0-or-later

//! Gives the reference capture to the dissector, and compares the counts of its PDUs.

#![cfg(feature = "cli")]

#[cfg(test)]
mod helpers {
    use std::collections::BTreeMap;
    use std::fs::File;

    use tase2::acse::Apdu;
    use tase2::cli::capture::{Connection, read_connections};
    use tase2::cotp::Tpdu;
    use tase2::dialect::{Deviation, Mode};
    use tase2::dissect::{Dissector, Event, Side};
    use tase2::error::DecodeError;
    use tase2::limits::Limits;
    use tase2::session::Spdu;

    /// What the dissector gives for one connection.
    #[derive(Debug, Default, PartialEq, Eq)]
    pub(crate) struct Counts {
        /// The count of each type of PDU, with one name for all MMS PDUs.
        pdus: BTreeMap<&'static str, u32>,
        /// The count of the MMS PDUs with each first octet.
        pub(crate) mms_by_tag: BTreeMap<u8, u32>,
        /// Each error, with the number of its packet.
        pub(crate) errors: Vec<(u32, DecodeError)>,
        /// The count of the sides that lost their framing.
        pub(crate) framing_lost: usize,
        pub(crate) deviations: Vec<Deviation>,
    }

    impl Counts {
        pub(crate) fn of(&self, pdu: &str) -> u32 {
            self.pdus.get(pdu).copied().unwrap_or_default()
        }

        fn add(&mut self, event: Event<'_>) {
            let pdu = match event {
                Event::Tpdu(Tpdu::ConnectRequest(_)) => "cr",
                Event::Tpdu(Tpdu::ConnectConfirm(_)) => "cc",
                Event::Tpdu(Tpdu::Data(_)) => "dt",
                Event::Tpdu(Tpdu::DisconnectRequest(_)) => "dr",
                Event::Spdu(Spdu::Connect(_)) => "connect",
                Event::Spdu(Spdu::Accept(_)) => "accept",
                Event::Spdu(Spdu::Data(_)) => "data",
                Event::Cp(_) => "cp",
                Event::Cpa(_) => "cpa",
                Event::Acse(Apdu::Aarq(_)) => "aarq",
                Event::Acse(Apdu::Aare(_)) => "aare",
                Event::Mms(pdu) => {
                    let count = self.mms_by_tag.entry(pdu[0]).or_default();
                    *count = count.saturating_add(1);
                    "mms"
                }
                _ => "other",
            };
            let count = self.pdus.entry(pdu).or_default();
            *count = count.saturating_add(1);
        }
    }

    /// Returns the one connection of the reference capture.
    pub(crate) fn reference_connection() -> Connection {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/captures/wireshark-wiki/mms.pcap.gz"
        );
        let connections = read_connections(File::open(path).unwrap(), 102).unwrap();
        assert_eq!(connections.len(), 1);
        connections[0].clone()
    }

    /// Gives each segment of a connection to a dissector.
    pub(crate) fn replay(connection: &Connection, mode: Mode) -> Counts {
        let mut dissector = Dissector::new(mode, Limits::default());
        let mut counts = Counts::default();
        let mut deviations = Vec::new();
        for segment in &connection.segments {
            dissector.gap(segment.side, segment.missing.into());
            let mut octets = &segment.payload[..];
            while !octets.is_empty() {
                let mut each = |event: Event<'_>| counts.add(event);
                let result = dissector.push(segment.side, &mut octets, &mut deviations, &mut each);
                let error = result.err().map(|error| (segment.packet, error));
                counts.errors.extend(error);
            }
        }
        let mut sides = vec![Side::Caller, Side::Called];
        sides.retain(|side| dissector.framing_lost(*side));
        counts.framing_lost = sides.len();
        counts.deviations = deviations;
        counts
    }
}

use helpers::{reference_connection, replay};
use tase2::dialect::Mode;

#[test]
fn the_reference_capture_decodes_in_tolerant_mode() {
    let connection = reference_connection();
    assert!(connection.starts_at_syn);
    let counts = replay(&connection, Mode::Tolerant);
    assert_eq!(counts.errors, []);
    assert_eq!(counts.framing_lost, 0);
    assert_eq!(
        (
            counts.of("cr"),
            counts.of("cc"),
            counts.of("dt"),
            counts.of("dr")
        ),
        (1, 1, 163, 0)
    );
    assert_eq!(
        (counts.of("connect"), counts.of("accept"), counts.of("data")),
        (1, 1, 161)
    );
    assert_eq!((counts.of("cp"), counts.of("cpa")), (1, 1));
    assert_eq!((counts.of("aarq"), counts.of("aare")), (1, 1));
    assert_eq!(counts.of("other"), 0);
    // The first octet of an MMS PDU gives its type: confirmed request and response, unconfirmed,
    // and initiate request and response.
    assert_eq!(
        counts.mms_by_tag,
        [(0xA0, 23), (0xA1, 23), (0xA3, 115), (0xA8, 1), (0xA9, 1)].into()
    );
    assert_eq!(counts.deviations, []);
}

#[test]
fn the_reference_capture_also_decodes_in_strict_mode() {
    let connection = reference_connection();
    let counts = replay(&connection, Mode::Strict);
    assert_eq!(counts.errors, []);
    assert_eq!(counts.framing_lost, 0);
    assert_eq!(counts, replay(&connection, Mode::Tolerant));
}
