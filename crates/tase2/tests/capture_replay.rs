// SPDX-License-Identifier: GPL-3.0-or-later

//! Gives the reference capture to the dissector and to the `decode` command, and compares the
//! counts of its PDUs and services, and the first lines.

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
    use tase2::ber::Writer;
    use tase2::cli::capture::{Connection, read_connections};
    use tase2::cotp::Tpdu;
    use tase2::dialect::{DecodeCtx, Deviation, Discard, Mode};
    use tase2::dissect::{Dissector, Event, Side};
    use tase2::error::{DecodeError, EncodeError};
    use tase2::limits::Limits;
    use tase2::mms::data::{Data, DataList};
    use tase2::mms::initiate::{confirmed_service_name, unconfirmed_service_name};
    use tase2::mms::name::Identifier;
    use tase2::mms::read_write::WriteResult;
    use tase2::mms::service::{Request, Response, UnconfirmedService};
    use tase2::mms::variable::{AccessResult, AccessResults, VariableAccess, VariableEntry};
    use tase2::mms::{self, Pdu};
    use tase2::session::Spdu;

    /// What the dissector gives for one connection.
    #[derive(Debug, Default, PartialEq, Eq)]
    pub(crate) struct Counts {
        /// The count of each type of PDU, with one name for all MMS PDUs.
        pdus: BTreeMap<&'static str, u32>,
        /// The count of the MMS PDUs with each name.
        pub(crate) mms: BTreeMap<&'static str, u32>,
        /// The count of the MMS PDUs with each service, by the name of the PDU and the name of the
        /// service.
        pub(crate) services: BTreeMap<(&'static str, &'static str), u32>,
        /// The count of variables in each information report. It is `None` for a report that names
        /// a variable list.
        pub(crate) report_variables: Vec<Option<usize>>,
        /// The values of each write request. An item is the count of members of a structure, or
        /// `None` for another value.
        pub(crate) written_values: Vec<Vec<Option<usize>>>,
        /// Each error, with the number of its packet.
        pub(crate) errors: Vec<(u32, DecodeError)>,
        /// The count of the sides that lost their framing.
        pub(crate) framing_lost: usize,
        pub(crate) deviations: Vec<Deviation>,
        /// The count of the PDUs with a service whose encoder gives the octets of the capture.
        pub(crate) same_pdus: u32,
        /// The count of the other PDUs with a service, whose octets decode to the same PDU.
        pub(crate) equal_pdus: u32,
        /// The count of lists whose items encode to the octets of the capture, and of the others.
        pub(crate) lists: [u32; 2],
    }

    impl Counts {
        pub(crate) fn of(&self, pdu: &str) -> u32 {
            self.pdus.get(pdu).copied().unwrap_or_default()
        }

        /// Adds one event. `user_data` holds the user data of the last DATA SPDU.
        fn add(&mut self, event: Event<'_>, user_data: &mut Vec<u8>) {
            if let Event::Spdu(Spdu::Data(octets)) = event {
                *user_data = octets.to_vec();
            }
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
                    self.add_mms(&pdu, user_data);
                    "mms"
                }
                _ => "other",
            };
            increment(&mut self.pdus, pdu);
        }

        fn add_mms(&mut self, pdu: &Pdu<'_>, user_data: &[u8]) {
            increment(&mut self.mms, pdu.name());
            let service = match pdu {
                Pdu::ConfirmedRequest(request) => {
                    if let Request::Write(write) = request.service {
                        let members = write.data.iter().map(|value| match value {
                            Data::Structure(members) => Some(members.len()),
                            _ => None,
                        });
                        self.written_values.push(members.collect());
                    }
                    confirmed_service_name(request.service.number())
                }
                Pdu::ConfirmedResponse(response) => {
                    confirmed_service_name(response.service.number())
                }
                Pdu::Unconfirmed(unconfirmed) => {
                    if let UnconfirmedService::InformationReport(report) = unconfirmed.service {
                        self.report_variables.push(match report.access {
                            VariableAccess::Variables(variables) => Some(variables.len()),
                            VariableAccess::ListName(_) => None,
                        });
                    }
                    unconfirmed_service_name(unconfirmed.service.number())
                }
                _ => return,
            };
            increment(&mut self.services, (pdu.name(), service.unwrap()));
            self.add_octets(pdu, user_data);
        }

        /// Encodes the PDU and the items of its lists, and compares them with the capture. An
        /// assertion here prints no octet of the capture.
        fn add_octets(&mut self, pdu: &Pdu<'_>, user_data: &[u8]) {
            let octets = encoded([pdu], |pdu, w| pdu.encode(w));
            if user_data.ends_with(&octets) {
                self.same_pdus = self.same_pdus.saturating_add(1);
            } else {
                let (limits, mut sink) = (Limits::default(), Discard);
                let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
                assert!(mms::decode(&octets, &mut ctx).is_ok_and(|again| again == *pdu));
                self.equal_pdus = self.equal_pdus.saturating_add(1);
            }
            match pdu {
                Pdu::ConfirmedRequest(request) => match request.service {
                    Request::Read(read) => self.add_access(read.access),
                    Request::Write(write) => {
                        self.add_access(write.access);
                        self.add_data(write.data);
                    }
                    _ => {}
                },
                Pdu::ConfirmedResponse(response) => match response.service {
                    Response::Read(read) => self.add_results(read.results),
                    Response::Write(write) => {
                        let items = encoded(write.results.iter(), WriteResult::encode);
                        self.add_list(items == write.results.as_bytes());
                    }
                    Response::GetNameList(list) => {
                        let items = encoded(list.identifiers.iter(), Identifier::encode);
                        self.add_list(items == list.identifiers.as_bytes());
                    }
                    Response::GetNamedVariableListAttributes(list) => {
                        self.add_access(VariableAccess::Variables(list.variables));
                    }
                    _ => {}
                },
                Pdu::Unconfirmed(unconfirmed) => {
                    if let UnconfirmedService::InformationReport(report) = unconfirmed.service {
                        self.add_access(report.access);
                        self.add_results(report.results);
                    }
                }
                _ => {}
            }
        }

        fn add_list(&mut self, is_same: bool) {
            let [same, others] = &mut self.lists;
            let count = if is_same { same } else { others };
            *count = count.saturating_add(1);
        }

        fn add_access(&mut self, access: VariableAccess<'_>) {
            if let VariableAccess::Variables(variables) = access {
                let items = encoded(variables.iter(), VariableEntry::encode);
                self.add_list(items == variables.as_bytes());
            }
        }

        fn add_results(&mut self, results: AccessResults<'_>) {
            let items = encoded(results.iter(), AccessResult::encode);
            self.add_list(items == results.as_bytes());
            for result in results.iter() {
                if let AccessResult::Success(value) = result {
                    self.add_members(value);
                }
            }
        }

        fn add_data(&mut self, values: DataList<'_>) {
            self.add_list(encoded(values.iter(), Data::encode) == values.as_bytes());
            values.iter().for_each(|value| self.add_members(value));
        }

        fn add_members(&mut self, value: Data<'_>) {
            if let Data::Array(values) | Data::Structure(values) = value {
                self.add_data(values);
            }
        }
    }

    /// Encodes the items, one after the other.
    fn encoded<T>(
        items: impl IntoIterator<Item = T>,
        encode: fn(&T, &mut Writer<'_>) -> Result<(), EncodeError>,
    ) -> Vec<u8> {
        let items: Vec<T> = items.into_iter().collect();
        let mut buffer = vec![0; 65_536];
        let mut writer = Writer::new(&mut buffer);
        let result = items
            .iter()
            .rev()
            .try_for_each(|item| encode(item, &mut writer));
        assert_eq!(result, Ok(()));
        writer.as_bytes().to_vec()
    }

    fn increment<K: Ord>(counts: &mut BTreeMap<K, u32>, key: K) {
        let count = counts.entry(key).or_default();
        *count = count.saturating_add(1);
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
        // Not in `Counts`, because a failed assertion prints the counts.
        let mut user_data = Vec::new();
        for segment in &connection.segments {
            dissector.gap(segment.side, segment.missing.into());
            let mut octets = &segment.payload[..];
            while !octets.is_empty() {
                let mut each = |event: Event<'_>| counts.add(event, &mut user_data);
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

    /// Runs the program on a capture that it cannot use in full. Returns its output and the text of
    /// its message after `tase2: `.
    pub(crate) fn decode_a_part(name: &str, capture: &[u8]) -> (String, String) {
        let output = run_program(&["decode", &write_capture(name, capture)]);
        assert_eq!(output.status.code(), Some(2));
        let [text, message] =
            [output.stdout, output.stderr].map(|text| String::from_utf8(text).unwrap());
        assert_eq!(message.lines().count(), 1);
        let message = message.strip_prefix("tase2: ").unwrap();
        (text, message.trim_end().into())
    }

    /// Returns a pcap file with at most `len` octets of each packet.
    pub(crate) fn cut_each_packet(capture: &[u8], len: usize) -> Vec<u8> {
        let (header, mut rest) = capture.split_at_checked(24).unwrap();
        let mut file = header.to_vec();
        while let Some((record, packets)) = rest.split_at_checked(16) {
            let captured = u32::from_le_bytes(record[8..12].try_into().unwrap());
            let captured = usize::try_from(captured).unwrap();
            let (packet, next) = packets.split_at_checked(captured).unwrap();
            let kept = &packet[..captured.min(len)];
            file.extend(&record[..8]);
            file.extend(u32::try_from(kept.len()).unwrap().to_le_bytes());
            file.extend(&record[12..]);
            file.extend(kept);
            rest = next;
        }
        file
    }
}

use std::collections::BTreeMap;
use std::process::Stdio;

use helpers::{
    Counts, REFERENCE_CAPTURE, cut_each_packet, decode_a_part, program, reference_capture,
    reference_connection, replay, run_program, split_line, unpacked_capture, write_capture,
};
use tase2::cli::decode::{DecodeOptions, run};
use tase2::dialect::{Deviation, Mode};
use tase2::dissect::Side;
use tase2::error::{DecodeErrorKind, Layer};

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
    assert_eq!(
        counts.mms,
        [
            ("confirmed-request", 23),
            ("confirmed-response", 23),
            ("unconfirmed", 115),
            ("initiate-request", 1),
            ("initiate-response", 1),
        ]
        .into()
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
fn the_reference_capture_has_the_services_of_note_09() {
    let connection = reference_connection();
    let confirmed = [
        ("identify", 7),
        ("read", 6),
        ("getNameList", 2),
        ("getNamedVariableListAttributes", 4),
        ("write", 4),
    ];
    let mut services = BTreeMap::from([(("unconfirmed", "informationReport"), 115)]);
    for (service, count) in confirmed {
        for pdu in ["confirmed-request", "confirmed-response"] {
            services.insert((pdu, service), count);
        }
    }
    for mode in [Mode::Tolerant, Mode::Strict] {
        let counts = replay(&connection, mode);
        assert_eq!((counts.errors, counts.deviations), (vec![], vec![]));
        assert_eq!(counts.services, services);
        assert_eq!(counts.mms["initiate-request"], 1);
        assert_eq!(counts.mms["initiate-response"], 1);

        let mut variables = counts.report_variables;
        assert_eq!(variables.len(), 115);
        variables.retain(Option::is_some);
        assert_eq!(variables, [Some(7)]);
        // Each request writes one value, which is a structure with 12 members.
        assert_eq!(counts.written_values, vec![vec![Some(12)]; 4]);
        // The peer writes the boolean of a list attributes response as 01, and the encoder as FF.
        assert_eq!((counts.same_pdus, counts.equal_pdus), (157, 4));
        // The other lists have a boolean with the same difference.
        assert_eq!(counts.lists, [305, 4]);

        let mut options = DecodeOptions::default();
        options.mode = mode;
        let mut out = Vec::new();
        assert_eq!(run(reference_capture(), &options, &mut out).unwrap(), 0);
        let text = String::from_utf8(out).unwrap();
        for word in [" ERROR ", " NOTE "] {
            assert!(!text.contains(word), "{word}");
        }
    }
}

#[test]
fn the_replay_records_a_deviation_an_error_a_lost_framing_and_a_gap() {
    let connection = reference_connection();
    // The TPKT header of the last PDU has its own segment, and the rest of the PDU comes after it.
    let header = 328;
    assert_eq!(connection.segments.len(), 330);
    assert_eq!(connection.segments[header].payload.len(), 4);
    let packet = connection.segments[header].packet;
    let errors = |counts: &Counts| -> Vec<_> {
        let errors = counts.errors.iter();
        errors
            .map(|(packet, e)| (*packet, e.kind, e.layer, e.offset))
            .collect()
    };
    let summary = |counts: &Counts| (counts.of("data"), errors(counts), counts.framing_lost);

    // The reserved octet.
    let mut changed = connection.clone();
    changed.segments[header].payload[1] = 1;
    let deviation = Deviation::TpktReservedNonZero;
    let counts = replay(&changed, Mode::Tolerant);
    assert_eq!(summary(&counts), (161, vec![], 0));
    assert_eq!(counts.deviations, [deviation]);
    let counts = replay(&changed, Mode::Strict);
    let error = (packet, DecodeErrorKind::Rejected(deviation), Layer::Tpkt, 1);
    assert_eq!(summary(&counts), (160, vec![error], 0));
    assert_eq!(counts.deviations, []);

    // The version.
    let mut changed = connection.clone();
    changed.segments[header].payload[0] = 4;
    let error = (packet, DecodeErrorKind::InvalidValue, Layer::Tpkt, 0);
    let counts = replay(&changed, Mode::Tolerant);
    assert_eq!(summary(&counts), (160, vec![error], 1));

    // A gap of one octet before the header.
    let mut changed = connection;
    changed.segments[header].missing = 1;
    let counts = replay(&changed, Mode::Tolerant);
    assert_eq!(summary(&counts), (160, vec![], 1));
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
            "MMS initiate-request pdu-size=32000 outstanding=20/20 nesting=4",
        ]
    );
    let count = |start: &str| {
        let summaries = text.lines().map(|line| split_line(line).1);
        summaries.filter(|text| text.starts_with(start)).count()
    };
    assert_eq!(
        count("MMS unconfirmed informationReport list results="),
        114
    );
    assert_eq!(
        count("MMS unconfirmed informationReport variables=7 results=7"),
        1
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
    let mut expected = Vec::new();
    run(
        reference_capture(),
        &DecodeOptions::default(),
        &mut expected,
    )
    .unwrap();
    let texts = [output.stdout, expected].map(|text| String::from_utf8(text).unwrap());
    assert_eq!(texts[0], texts[1]);
    assert_eq!(texts[0].lines().count(), 495);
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
fn the_program_reports_a_capture_that_it_cannot_use_in_full() {
    let mut capture = unpacked_capture();
    let (text, message) = decode_a_part("cut", &capture[..capture.len() - 1]);
    assert_eq!(text.lines().count(), 495);
    assert_eq!(
        message,
        "the output is not complete: the file ends in the middle of a record, after packet 497"
    );

    // The link type is Linux cooked.
    capture[20..24].clone_from_slice(&113_u32.to_le_bytes());
    let (text, message) = decode_a_part("cooked", &capture);
    assert_eq!(text, "");
    assert_eq!(
        message,
        "the output is not complete: 498 packets have a link type other than Ethernet"
    );
}

#[test]
fn the_program_counts_the_payload_that_a_capture_of_headers_does_not_hold() {
    let headers = cut_each_packet(&unpacked_capture(), 54);
    let output = run_program(&["decode", &write_capture("headers", &headers)]);
    assert_eq!((output.status.code(), output.stderr), (Some(0), vec![]));
    let text = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<_> = text.lines().map(split_line).collect();
    assert_eq!(
        lines,
        [
            (452, "GAP 2838 octets are missing at the end of the stream"),
            (497, "GAP 15223 octets are missing at the end of the stream"),
        ]
    );
}

#[test]
fn the_program_escapes_an_argument_in_an_error_text() {
    let cases: [(&[&str], &str); 4] = [
        (&["decode", "a.pcap", "\u{1b}[31mx"], r"'\u{1b}[31mx'"),
        (
            &["decode", "--port", "9\u{1b}[31m", "a.pcap"],
            r"'9\u{1b}[31m'",
        ),
        (&["decode", "a.pcap", "b\nerror: c"], r"'b\nerror: c'"),
        (&["\u{9b}2J"], r"'\u{9b}2J'"),
    ];
    for (args, expected) in cases {
        let output = run_program(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(output.stdout, []);
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.starts_with("error: "), "{text}");
        assert!(text.contains(expected), "{text}");
        assert!(text.lines().count() > 1, "{text}");
        assert!(!text.contains(|c: char| c.is_control() && c != '\n'));
    }
}

/// `/dev/full` accepts no octet, and its error is not the one of a closed pipe.
#[cfg(target_os = "linux")]
#[test]
fn an_output_that_is_full_is_an_error() {
    let full = std::fs::File::options()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let mut command = program();
    command.args(["decode", REFERENCE_CAPTURE]).stdout(full);
    let output = command.stderr(Stdio::piped()).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.starts_with("tase2: cannot write the output: "));
    assert_eq!(message.lines().count(), 1);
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
    let output = run_program(&["decode", "--help"]);
    assert_eq!((output.status.code(), output.stderr), (Some(0), vec![]));
    assert!(
        output
            .stdout
            .starts_with(b"Print the PDUs of a capture file\n")
    );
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
