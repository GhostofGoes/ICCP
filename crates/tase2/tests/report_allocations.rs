// SPDX-License-Identifier: GPL-3.0-or-later

//! Counts the heap allocations of the codec for a report and for a read response.
//!
//! The counted part decodes a report and visits each value. It encodes the report value by value
//! and with `Pdu::encode`, and it encodes a read response value by value.
//!
//! The allocator counts each allocation of the process, so this file has only one test.

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

#[cfg(test)]
mod helpers {
    use std::array;

    use tase2::ber::{BitString, Writer};
    use tase2::dialect::{DecodeCtx, Discard, Mode};
    use tase2::error::EncodeError;
    use tase2::limits::Limits;
    use tase2::mms::data::{self, Data, FloatingPoint};
    use tase2::mms::name::{Identifier, ObjectName};
    use tase2::mms::read_write::{
        InformationReport, ReadResponse, wrap_information_report, wrap_read_response,
    };
    use tase2::mms::service::{Response, UnconfirmedService};
    use tase2::mms::variable::{AccessResult, VariableAccess};
    use tase2::mms::{self, ConfirmedResponse, Pdu};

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

    /// Decodes a PDU in the tolerant mode.
    fn decode(pdu: &[u8]) -> Pdu<'_> {
        let (limits, mut sink) = (Limits::default(), Discard);
        let mut ctx = DecodeCtx::new(Mode::Tolerant, &limits, &mut sink);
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

#[test]
fn a_report_and_a_read_response_with_800_points_need_no_allocation() {
    // Made before the count starts.
    let report = helpers::report(800);
    let read_response = helpers::read_response(&report);
    let mut from_values = vec![0; report.len()];
    let mut from_pdu = vec![0; report.len()];
    let mut from_points = vec![0; read_response.len()];

    let _profiler = dhat::Profiler::builder().testing().build();
    let before = dhat::HeapStats::get().total_blocks;
    let points = helpers::decode_and_visit_each_value(&report);
    helpers::encode_each_value(&report, &mut from_values);
    helpers::encode_pdu(&report, &mut from_pdu);
    helpers::encode_read_response(800, &mut from_points);
    let after = dhat::HeapStats::get().total_blocks;

    assert_eq!(after, before);
    assert_eq!(points, 800);
    assert_eq!(from_values, report);
    assert_eq!(from_pdu, report);
    assert_eq!(from_points, read_response);
}
