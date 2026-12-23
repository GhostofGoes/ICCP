// SPDX-License-Identifier: GPL-3.0-or-later

//! Gives the reference capture to the dissector and to the `decode` command, and compares the
//! counts of its PDUs and the first lines.

#![cfg(feature = "cli")]

#[cfg(test)]
mod helpers {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::Read;
    use std::net::SocketAddr;
    use std::process::{Command, Output};

    use flate2::read::MultiGzDecoder;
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

    pub(crate) const REFERENCE_CAPTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/captures/wireshark-wiki/mms.pcap.gz"
    );

    pub(crate) fn reference_capture() -> File {
        File::open(REFERENCE_CAPTURE).unwrap()
    }

    /// Returns the one connection of the reference capture.
    pub(crate) fn reference_connection() -> Connection {
        let connections = read_connections(reference_capture(), 102).unwrap();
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

    /// Splits a line of the `decode` command: the packet, and the text from the layer name.
    pub(crate) fn split_line(line: &str) -> (u32, &str) {
        let parts: Vec<&str> = line.splitn(5, ' ').collect();
        let [packet, source, arrow, destination, text] = parts[..] else {
            panic!("not a line of the command: {line}");
        };
        let [source, destination] = [source, destination].map(|a| a.parse::<SocketAddr>().unwrap());
        assert_ne!(source, destination);
        assert_eq!(arrow, ">");
        (packet.parse().unwrap(), text)
    }

    /// Returns the reference capture as a pcap file with no compression.
    pub(crate) fn unpacked_capture() -> Vec<u8> {
        let mut unpacked = Vec::new();
        let mut decoder = MultiGzDecoder::new(reference_capture());
        decoder.read_to_end(&mut unpacked).unwrap();
        unpacked
    }

    /// Writes a changed capture for a test, and returns its path.
    pub(crate) fn write_capture(name: &str, capture: &[u8]) -> String {
        let path = format!("{}/{name}.pcap", env!("CARGO_TARGET_TMPDIR"));
        fs::write(&path, capture).unwrap();
        path
    }

    pub(crate) fn program() -> Command {
        Command::new(env!("CARGO_BIN_EXE_tase2"))
    }

    pub(crate) fn run_program(args: &[&str]) -> Output {
        program().args(args).output().unwrap()
    }
}

use std::collections::BTreeSet;
use std::process::Stdio;

use helpers::{
    REFERENCE_CAPTURE, program, reference_capture, reference_connection, replay, run_program,
    split_line, unpacked_capture, write_capture,
};
use tase2::cli::decode::{DecodeOptions, run};
use tase2::dialect::Mode;
use tase2::dissect::Side;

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

#[test]
fn prints_the_handshake_of_the_reference_capture() {
    let mut out = Vec::new();
    let errors = run(reference_capture(), &DecodeOptions::default(), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(errors, 0);
    let summaries: Vec<&str> = text
        .lines()
        .take(7)
        .map(|line| split_line(line).1)
        .collect();
    assert_eq!(
        summaries,
        [
            "COTP CR src-ref=0xb001 dst-ref=0x0000 tpdu-size=1024 calling-tsel=0001 \
             called-tsel=0002",
            "COTP CC src-ref=0x1802 dst-ref=0xb001 tpdu-size=1024",
            "COTP DT eot=1 len=190",
            "SES CONNECT version=2 calling-ssel=0001 called-ssel=0002 user-data=166",
            "PRES CP calling-psel=00000001 called-psel=00000002 \
             contexts=1:2.2.1.0.1,3:1.0.9506.2.1",
            "ACSE AARQ context=1.0.9506.1.1 called=1.1.2/2 calling=1.1.1/1",
            "MMS initiate-request len=39",
        ]
    );
    assert_eq!(
        text.lines()
            .filter(|line| line.contains(" MMS unconfirmed "))
            .count(),
        115
    );
    for summary in [
        "PRES CPA responding-psel=00000002 results=0,0",
        "ACSE AARE result=0 context=1.0.9506.1.1",
    ] {
        assert!(text.lines().any(|line| split_line(line).1 == summary));
    }
}

#[test]
fn each_line_of_the_reference_capture_starts_with_a_packet_and_two_addresses() {
    let connection = reference_connection();
    let addresses = [connection.caller, connection.called];
    let mut out = Vec::new();
    run(reference_capture(), &DecodeOptions::default(), &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    // The CR, the CC, the CP, the CPA, the AARQ, and the AARE have one line each. Each of the 163
    // data TPDUs has three lines.
    assert_eq!(text.lines().count(), 495);
    for line in text.lines() {
        let (packet, _) = split_line(line);
        let segments = &connection.segments;
        let segment = segments.iter().find(|s| s.packet == packet).unwrap();
        let [source, destination] = match segment.side {
            Side::Caller => addresses,
            Side::Called => [addresses[1], addresses[0]],
        };
        assert!(line.starts_with(&format!("{packet} {source} > {destination} ")));
    }
}

#[test]
fn the_program_decodes_the_reference_capture() {
    let output = run_program(&["decode", REFERENCE_CAPTURE]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stderr, []);
    let text = String::from_utf8(output.stdout).unwrap();
    let packets: BTreeSet<u32> = text.lines().map(|line| split_line(line).0).collect();
    assert!((1..=498).contains(&packets.len()));
}

#[test]
fn the_exit_code_of_the_program_tells_that_a_line_reports_an_error() {
    let capture = unpacked_capture();
    // The first record is the SYN: 16 octets of its header and 62 octets of the packet. The header
    // of the file has 24 octets.
    let no_syn = [&capture[..24], &capture[24 + 16 + 62..]].concat();
    let path = &write_capture("no-syn", &no_syn);

    let output = run_program(&["decode", path]);
    assert_eq!(output.status.code(), Some(1));
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(split_line(text.trim_end()).1.starts_with("LOST "));

    let output = run_program(&["decode", "--resync", path]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.len() > text.len());
}

#[test]
fn the_program_reports_a_file_that_it_cannot_read() {
    for file in [
        concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
        "no-such-file",
    ] {
        let output = run_program(&["decode", file]);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, []);
        let message = String::from_utf8(output.stderr).unwrap();
        assert!(message.starts_with("tase2: "));
        assert_eq!(message.lines().count(), 1);
    }
}

#[test]
fn the_program_accepts_its_flags() {
    let status = |args: &[&str]| run_program(args).status.code();
    assert_eq!(status(&["decode", "--strict", REFERENCE_CAPTURE]), Some(0));
    // The strict mode rejects a TPKT header with a reserved octet that is not zero.
    let mut capture = unpacked_capture();
    let header = [0x03, 0x00, 0x00, 0x16];
    let start = capture.windows(4).position(|w| w == header).unwrap();
    capture[start + 1] = 1;
    let path = &write_capture("reserved-octet", &capture);
    assert_eq!(status(&["decode", path]), Some(0));
    assert_eq!(status(&["decode", "--strict", path]), Some(1));
    let output = run_program(&["decode", "--port", "103", "--resync", REFERENCE_CAPTURE]);
    assert_eq!((output.status.code(), output.stdout), (Some(0), vec![]));
    assert_eq!(status(&["--help"]), Some(0));
    assert_eq!(status(&["decode", "--help"]), Some(0));
    assert_eq!(status(&["decode", "--unknown", REFERENCE_CAPTURE]), Some(2));
    assert_eq!(status(&["decode"]), Some(2));
}

#[test]
fn a_closed_pipe_ends_the_program_with_no_message() {
    let mut command = program();
    command.args(["decode", REFERENCE_CAPTURE]);
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stderr, []);
}
