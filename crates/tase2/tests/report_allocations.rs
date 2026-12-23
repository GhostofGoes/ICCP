// SPDX-License-Identifier: GPL-3.0-or-later

//! Counts the heap allocations of the codec for a report and for a read response.
//!
//! The counted part decodes a report and visits each value. It encodes the report value by value
//! and with `Pdu::encode`, and it encodes a read response value by value. It also decodes a report
//! that names each variable, in both modes and with both forms of a length. The dissector gives the
//! first report from its TPKT frames.
//!
//! The allocator counts each allocation of the process, so this file has only one test.

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

#[cfg(test)]
mod helpers {
    use std::array;

    use tase2::ber::{BitString, Writer};
    use tase2::dialect::{DecodeCtx, Discard, Mode};
    use tase2::dissect::{Dissector, Event, Side};
    use tase2::error::EncodeError;
    use tase2::limits::Limits;
    use tase2::mms::data::{self, BinaryTime, Data, FloatingPoint, UtcTime};
    use tase2::mms::name::{Identifier, ObjectName};
    use tase2::mms::read_write::{
        InformationReport, ReadResponse, wrap_information_report, wrap_read_response,
    };
    use tase2::mms::service::{Response, UnconfirmedService};
    use tase2::mms::variable::{
        AccessResult, DataAccessError, VariableAccess, VariableEntry, VariableList,
        VariableSpecification,
    };
    use tase2::mms::{self, ConfirmedResponse, Pdu};
    use tase2::{cotp, presentation, session, tpkt};

    const LIST_NAME: VariableAccess<'static> =
        VariableAccess::ListName(ObjectName::DomainSpecific {
            domain: Identifier::from_bytes(b"TEST"),
            item: Identifier::from_bytes(b"A1"),
        });

    const INVOKE_ID: u32 = 7;

    /// Returns the four members of the point with this index. Each point has different values.
    fn members_of(index: u32) -> [Data<'static>; 4] {
        [
            Data::FloatingPoint(FloatingPoint::Single(index)),
            Data::BitString(BitString {
                unused_bits: 3,
                bytes: &[0xA8],
            }),
            Data::Integer(!i64::from(index)),
            Data::Unsigned(index.into()),
        ]
    }

    /// Writes a point in front of the ones that the writer holds.
    fn encode_point(members: &[Data<'_>], w: &mut Writer<'_>) -> Result<(), EncodeError> {
        let start = w.mark();
        for member in members.iter().rev() {
            member.encode(w)?;
        }
        data::wrap_structure(w, start)
    }

    /// Writes this count of points.
    fn encode_points(points: u32, w: &mut Writer<'_>) {
        for index in (0..points).rev() {
            encode_point(&members_of(index), w).unwrap();
        }
    }

    /// Returns a report with this count of points.
    pub(crate) fn report(points: u32) -> Vec<u8> {
        let mut buffer = vec![0; 65_536];
        let mut writer = Writer::new(&mut buffer);
        encode_points(points, &mut writer);
        wrap_information_report(&mut writer, &LIST_NAME).unwrap();
        writer.as_bytes().to_vec()
    }

    /// Returns a read response with the values of the report. `Pdu::encode` writes it.
    pub(crate) fn read_response(report: &[u8]) -> Vec<u8> {
        let read = ReadResponse::new(content(decode(report)).results);
        let response = ConfirmedResponse::new(INVOKE_ID, Response::Read(read));
        let mut buffer = vec![0; 65_536];
        let mut writer = Writer::new(&mut buffer);
        Pdu::ConfirmedResponse(response)
            .encode(&mut writer)
            .unwrap();
        writer.as_bytes().to_vec()
    }

    /// Returns two reports with this count of variables, and one result for each variable. The
    /// results are failures, points with a structure for the time, and values of the other kinds.
    /// The second report has indefinite lengths.
    pub(crate) fn reports_of_variables(count: u32) -> [Vec<u8>; 2] {
        let mut buffer = vec![0; 65_536];
        let mut writer = Writer::new(&mut buffer);
        let entry = VariableEntry::new(VariableSpecification::Name(ObjectName::VmdSpecific(
            Identifier::from_bytes(b"A1"),
        )));
        for _ in 0..count {
            entry.encode(&mut writer).unwrap();
        }
        let entries = writer.as_bytes().to_vec();
        let (limits, mut sink) = (Limits::default(), Discard);
        let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
        let access =
            VariableAccess::Variables(VariableList::from_encoded(&entries, &mut ctx).unwrap());

        let mut writer = Writer::new(&mut buffer);
        for index in (0..count).rev() {
            encode_result(index, &mut writer);
        }
        let results = writer.as_bytes().to_vec();
        wrap_information_report(&mut writer, &access).unwrap();
        let definite = writer.as_bytes().to_vec();

        let mut writer = Writer::new(&mut buffer);
        access.encode(&mut writer).unwrap();
        let start = [0xA3, 0x80, 0xA0, 0x80];
        let indefinite = [
            &start[..],
            writer.as_bytes(),
            &[0xA0, 0x80],
            &results,
            &[0; 6],
        ];
        [definite, indefinite.concat()]
    }

    /// Returns the frames of a TSDU with this PDU. Each data TPDU has at most `size` octets of it.
    pub(crate) fn frames(pdu: &[u8], size: usize) -> Vec<u8> {
        let mut buffer = vec![0; 65_536];
        let mut writer = Writer::new(&mut buffer);
        writer.prepend(pdu).unwrap();
        presentation::wrap_user_data(&mut writer, 3).unwrap();
        session::wrap_data(&mut writer).unwrap();
        let tsdu = writer.as_bytes().to_vec();
        let mut frames = Vec::new();
        let mut rest = &tsdu[..];
        while !rest.is_empty() {
            let (part, next) = rest.split_at_checked(size).unwrap_or((rest, &[]));
            let mut writer = Writer::new(&mut buffer);
            writer.prepend(part).unwrap();
            cotp::wrap_data(&mut writer, next.is_empty()).unwrap();
            tpkt::wrap(&mut writer).unwrap();
            frames.extend(writer.as_bytes());
            rest = next;
        }
        frames
    }

    /// Gives the frames of a report to a dissector. Returns the count of points.
    pub(crate) fn dissect_and_count(dissector: &mut Dissector, mut frames: &[u8]) -> usize {
        let mut points = 0;
        let mut each = |event: Event<'_>| {
            if let Event::Mms(pdu) = event {
                points = content(pdu).results.iter().map(visit).count();
            }
        };
        let result = dissector.push(Side::Caller, &mut frames, &mut Discard, &mut each);
        assert_eq!(result, Ok(()));
        points
    }

    fn encode_result(index: u32, w: &mut Writer<'_>) {
        let bits = BitString {
            unused_bits: 0,
            bytes: &[0x01],
        };
        let start = w.mark();
        match index % 8 {
            0 => AccessResult::Failure(DataAccessError(10))
                .encode(w)
                .unwrap(),
            1 => Data::VisibleString(b"A").encode(w).unwrap(),
            2 => Data::Boolean(true).encode(w).unwrap(),
            3 => Data::BinaryTime(BinaryTime::new(1, Some(2)))
                .encode(w)
                .unwrap(),
            4 => Data::UtcTime(UtcTime::new(1, 2, 3)).encode(w).unwrap(),
            5 => Data::OctetString(&[0xFF]).encode(w).unwrap(),
            _ => {
                // The value, the seconds and the milliseconds, and the flags.
                Data::BitString(bits).encode(w).unwrap();
                let time = w.mark();
                Data::Integer(5).encode(w).unwrap();
                Data::Integer(index.into()).encode(w).unwrap();
                data::wrap_structure(w, time).unwrap();
                let value = FloatingPoint::Single(index);
                Data::FloatingPoint(value).encode(w).unwrap();
                data::wrap_structure(w, start).unwrap();
            }
        }
    }

    fn count_values(value: Data<'_>) -> usize {
        match value {
            Data::Structure(items) => items.iter().map(count_values).sum(),
            _ => 1,
        }
    }

    /// Decodes a report in this mode. Returns the count of variables, and the count of failures and
    /// of values that hold no other value.
    pub(crate) fn decode_and_count(report: &[u8], mode: Mode) -> (usize, usize) {
        let report = content(decode_in(mode, report));
        let VariableAccess::Variables(variables) = report.access else {
            panic!("not a list of variables")
        };
        let counts = report.results.iter().map(|result| match result {
            AccessResult::Failure(_) => 1,
            AccessResult::Success(value) => count_values(value),
        });
        (variables.iter().count(), counts.sum())
    }

    /// Decodes a PDU in the tolerant mode.
    fn decode(pdu: &[u8]) -> Pdu<'_> {
        decode_in(Mode::Tolerant, pdu)
    }

    fn decode_in(mode: Mode, pdu: &[u8]) -> Pdu<'_> {
        let (limits, mut sink) = (Limits::default(), Discard);
        let mut ctx = DecodeCtx::new(mode, &limits, &mut sink);
        mms::decode(pdu, &mut ctx).unwrap()
    }

    fn content(pdu: Pdu<'_>) -> InformationReport<'_> {
        let Pdu::Unconfirmed(pdu) = pdu else {
            panic!("not an unconfirmed PDU")
        };
        let UnconfirmedService::InformationReport(report) = pdu.service else {
            panic!("not a report")
        };
        report
    }

    /// Returns the members of a point.
    fn visit(point: AccessResult<'_>) -> [Data<'_>; 4] {
        let AccessResult::Success(Data::Structure(members)) = point else {
            panic!("not a structure: {point:?}")
        };
        assert_eq!(members.len(), 4);
        let mut members = members.iter();
        array::from_fn(|_| members.next().unwrap())
    }

    /// Decodes the report, and compares each value with the one of the point. Returns the count of
    /// points.
    pub(crate) fn decode_and_visit_each_value(report: &[u8]) -> usize {
        let report = content(decode(report));
        assert_eq!(report.access, LIST_NAME);
        let points = (0..).zip(report.results.iter());
        points
            .inspect(|&(index, point)| assert_eq!(visit(point), members_of(index)))
            .count()
    }

    // Each buffer has the exact length of the PDU, so the PDU fills it.

    /// Decodes the report, and writes each value and then the rest of the report.
    pub(crate) fn encode_each_value(report: &[u8], buffer: &mut [u8]) {
        let report = content(decode(report));
        let mut writer = Writer::new(buffer);
        for index in (0..report.results.len()).rev() {
            let point = report.results.iter().nth(index).unwrap();
            encode_point(&visit(point), &mut writer).unwrap();
        }
        wrap_information_report(&mut writer, &report.access).unwrap();
    }

    /// Decodes the report, and writes the decoded PDU.
    pub(crate) fn encode_pdu(report: &[u8], buffer: &mut [u8]) {
        decode(report).encode(&mut Writer::new(buffer)).unwrap();
    }

    /// Writes this count of points and then the rest of a read response.
    pub(crate) fn encode_read_response(points: u32, buffer: &mut [u8]) {
        let mut writer = Writer::new(buffer);
        encode_points(points, &mut writer);
        wrap_read_response(&mut writer, INVOKE_ID).unwrap();
    }
}

use std::hint;

use tase2::dialect::Mode;
use tase2::dissect::Dissector;
use tase2::limits::Limits;

#[test]
fn a_report_and_a_read_response_with_800_points_need_no_allocation() {
    // Made before the count starts.
    let report = helpers::report(800);
    let read_response = helpers::read_response(&report);
    let mut from_values = vec![0; report.len()];
    let mut from_pdu = vec![0; report.len()];
    let mut from_points = vec![0; read_response.len()];
    let reports = helpers::reports_of_variables(800);
    let mut counts = [(0, 0); 4];
    let whole = helpers::frames(&report, usize::MAX);
    let parts = helpers::frames(&report, 1_000);
    let mut dissector = Dissector::new(Mode::Tolerant, Limits::default());
    // The dissector keeps the memory for a TSDU in more than one TPDU.
    helpers::dissect_and_count(&mut dissector, &parts);

    let _profiler = dhat::Profiler::builder().testing().build();
    let before = dhat::HeapStats::get().total_blocks;
    let points = helpers::decode_and_visit_each_value(&report);
    helpers::encode_each_value(&report, &mut from_values);
    helpers::encode_pdu(&report, &mut from_pdu);
    helpers::encode_read_response(800, &mut from_points);
    let dissected =
        [&whole, &parts].map(|frames| helpers::dissect_and_count(&mut dissector, frames));
    let inputs = reports
        .iter()
        .flat_map(|report| [(report, Mode::Strict), (report, Mode::Tolerant)]);
    for (count, (report, mode)) in counts.iter_mut().zip(inputs) {
        *count = helpers::decode_and_count(report, mode);
    }
    let after = dhat::HeapStats::get().total_blocks;
    // The control: the counter sees one allocation.
    hint::black_box(Box::new(0_u8));
    let control = dhat::HeapStats::get().total_blocks;

    assert_eq!(after, before);
    assert!(control > after, "nothing counts the allocations");
    // A quarter of the results have four values each.
    assert_eq!(counts, [(800, 1_400); 4]);
    assert_eq!(dissected, [800, 800]);
    assert_eq!(points, 800);
    assert_eq!(from_values, report);
    assert_eq!(from_pdu, report);
    assert_eq!(from_points, read_response);
}
