// SPDX-License-Identifier: GPL-3.0-or-later

//! The `decode` command, which prints the PDUs of a capture file.
//!
//! [`run`] writes one line for each PDU from COTP to MMS, except the presentation PDU of a data
//! transfer. The capture is not trusted, and the output can go to a terminal. A line therefore
//! never holds an octet of a PDU as text: it has only fixed words, numbers, addresses, and octets
//! in hexadecimal. The line of an MMS PDU has the counts of its variables, values, and names, and
//! not their content.

use std::cell::RefCell;
use std::fmt::{self, Display, Formatter};
use std::io::{self, Read, Write};
use std::net::SocketAddr;

use super::capture::{Capture, CaptureError, Connection, MissingEnd, Segment, read_capture};
use crate::acse::{self, AeQualifier, ApTitle, Apdu, External};
use crate::cotp::{Connect, Tpdu, TpduSize};
use crate::dialect::{Deviation, DeviationSink, Mode};
use crate::dissect::{Dissector, Event, Side};
use crate::error::{DecodeError, Layer};
use crate::limits::Limits;
use crate::mms::Pdu;
use crate::mms::error::ServiceError;
use crate::mms::initiate::{Initiate, confirmed_service_name, unconfirmed_service_name};
use crate::mms::service::{Request, Response, UnconfirmedService};
use crate::mms::variable::VariableAccess;
use crate::presentation;
use crate::session::{ConnectAccept, Release, Spdu};
use crate::tpkt;

/// The reason of the `LOST` line for a stream that starts in the middle.
const NO_START: &str = "the capture does not hold the start of this connection";

/// The settings of [`run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DecodeOptions {
    /// The TCP port of the connections.
    pub port: u16,
    /// The mode of the decoders.
    pub mode: Mode,
    /// `true` to continue with a guess when the start of the next frame is not known.
    ///
    /// The guess is that a segment that starts like a TPKT header starts a frame. The lines after
    /// it can be wrong, and a hostile peer can select them. See [`Dissector::resync`].
    pub resync: bool,
}

/// The port 102 and the tolerant mode, with no guess.
impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            port: 102,
            mode: Mode::Tolerant,
            resync: false,
        }
    }
}

/// Decodes a capture file, and writes one line to `out` for each PDU from COTP to MMS, except the
/// presentation PDU of a data transfer. Returns the count of the `ERROR` and `LOST` lines.
///
/// Each line starts with the number of the packet, its source, and its destination. A PDU in more
/// than one packet has the number of the packet with its last octet. The text after that is a layer
/// with a summary of the PDU, or one of these words:
///
/// - `NOTE`: a deviation that the tolerant mode accepts. It comes before the line of its PDU.
/// - `ERROR`: a PDU that does not decode.
/// - `GAP`: octets that the capture does not hold. The PDU at the gap is lost. The next complete
///   TSDU of the side can be lost too, with no error: it then has only its `COTP DT` lines.
/// - `LOST`: the start of the next frame of this side is not known, so its later octets are not
///   decoded. With [`DecodeOptions::resync`], that ends at the next `RESYNC` line of the side. Or
///   the capture does not hold the start of the connection, so the connection is not decoded. With
///   [`DecodeOptions::resync`], only a side with no place for a guess has that line, after the
///   other lines of the connection.
/// - `RESYNC`: the start of a guess, which only [`DecodeOptions::resync`] permits. The next
///   complete TSDU of the side can be lost, as after a `GAP` line.
/// - `PARTIAL`: the octets of a frame or a TSDU that is not complete at the end of a side.
///
/// A `GAP` line can also report octets that are missing after the last segment of a side. It then
/// comes at the end of the connection, and its packet is [`MissingEnd::packet`]. A capture that
/// lost only the FIN of a side can give such a line with a count of 1, see [`MissingEnd::count`].
///
/// A `NOTE`, a `GAP`, a `RESYNC`, and a `PARTIAL` line are not errors, and the result does not
/// count them.
///
/// The connections come one after the other, in the order of
/// [`read_connections`](super::capture::read_connections).
///
/// # Errors
///
/// - Each error of [`read_connections`](super::capture::read_connections), except the one for
///   damage after the start of the file. The function then writes nothing.
/// - [`CaptureError::Output`] for the first error of `out`. The function then stops.
/// - [`CaptureError::Incomplete`] if the function could not use the full capture, and `out` gave no
///   error. The function first writes the lines of the part that it could use. The reasons are a
///   file that ends in the middle of a record, a record that is not valid, and packets with a link
///   type other than Ethernet.
///
/// A file that is cut exactly between two packets has no sign of the cut, so it gives no error.
pub fn run(
    input: impl Read,
    options: &DecodeOptions,
    out: &mut dyn Write,
) -> Result<u32, CaptureError> {
    let Capture {
        connections,
        incomplete,
    } = read_capture(input, options.port)?;
    let printer = RefCell::new(Printer {
        out,
        result: Ok(()),
        errors: 0,
    });
    for connection in &connections {
        decode_connection(connection, *options, &printer);
        if printer.borrow().result.is_err() {
            break;
        }
    }
    let Printer {
        out,
        result,
        errors,
    } = printer.into_inner();
    result
        .and_then(|()| out.flush())
        .map_err(CaptureError::Output)?;
    if incomplete.is_empty() {
        Ok(errors)
    } else {
        Err(CaptureError::Incomplete(incomplete.join(", and ")))
    }
}

/// Writes the lines. The events and the deviations of the dissector share it.
struct Printer<'o> {
    out: &'o mut dyn Write,
    /// The first error of `out`. After it, the printer writes nothing.
    result: io::Result<()>,
    /// The count of the lines that report an error.
    errors: u32,
}

/// The start of a line: the packet, and the ends in the direction of its side.
#[derive(Clone, Copy)]
struct Line<'p, 'o> {
    printer: &'p RefCell<Printer<'o>>,
    packet: u32,
    source: SocketAddr,
    destination: SocketAddr,
}

impl<'p, 'o> Line<'p, 'o> {
    fn new(
        printer: &'p RefCell<Printer<'o>>,
        connection: &Connection,
        side: Side,
        packet: u32,
    ) -> Self {
        let (source, destination) = match side {
            Side::Caller => (connection.caller, connection.called),
            Side::Called => (connection.called, connection.caller),
        };
        Self {
            printer,
            packet,
            source,
            destination,
        }
    }

    fn print(&self, text: impl Display) {
        let mut printer = self.printer.borrow_mut();
        if printer.result.is_ok() {
            printer.result = writeln!(
                printer.out,
                "{} {} > {} {text}",
                self.packet, self.source, self.destination
            );
        }
    }

    /// Prints a line that counts as an error.
    fn print_error(&self, text: impl Display) {
        self.print(text);
        let mut printer = self.printer.borrow_mut();
        printer.errors = printer.errors.saturating_add(1);
    }

    /// Prints a `LOST` line. If the user did not set `--resync`, the line names that flag.
    fn print_lost(&self, reason: &str, has_resync: bool) {
        let hint = if has_resync {
            ""
        } else {
            " (use --resync to continue with a guess)"
        };
        self.print_error(format_args!("LOST {reason}{hint}"));
    }
}

impl DeviationSink for Line<'_, '_> {
    fn report(&mut self, deviation: Deviation, layer: Layer, offset: usize) {
        self.print(format_args!("NOTE {layer} at offset {offset}: {deviation}"));
    }
}

/// What the command knows about the frames of one side.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// The capture does not hold the start of the side, and no segment started a guess yet.
    Unknown,
    /// The dissector gets the octets of the side.
    Known,
    /// The same, but the dissector lost the framing, and the `LOST` line is written.
    Lost,
}

/// Prints the lines of one connection, up to the first error of the output.
fn decode_connection(
    connection: &Connection,
    options: DecodeOptions,
    printer: &RefCell<Printer<'_>>,
) {
    if connection.starts_at_syn || options.resync {
        decode_segments(connection, options, printer);
    } else if let Some(segment) = connection.segments.first() {
        // With no segment, there is no octet that the command could decode.
        let line = Line::new(printer, connection, segment.side, segment.packet);
        line.print_lost(NO_START, options.resync);
    }
    // The dissector does not get this gap: no octet follows it, so it cannot hide a later frame.
    for (side, missing) in [
        (Side::Caller, connection.caller_missing_end),
        (Side::Called, connection.called_missing_end),
    ] {
        if let Some(MissingEnd { packet, count }) = missing {
            Line::new(printer, connection, side, packet).print(format_args!(
                "GAP {count} octets are missing at the end of the stream"
            ));
        }
    }
}

fn decode_segments(
    connection: &Connection,
    options: DecodeOptions,
    printer: &RefCell<Printer<'_>>,
) {
    let mut decoder = Decoder::new(connection, options);
    for segment in &connection.segments {
        let line = Line::new(printer, connection, segment.side, segment.packet);
        decoder.decode(segment, line);
        if printer.borrow().result.is_err() {
            return;
        }
    }
    for (side, framing) in [
        (Side::Caller, decoder.caller),
        (Side::Called, decoder.called),
    ] {
        let last = connection.segments.iter().rfind(|s| s.side == side);
        let Some(segment) = last else {
            continue;
        };
        let line = Line::new(printer, connection, side, segment.packet);
        if framing == Framing::Unknown {
            line.print_lost(NO_START, options.resync);
        } else if let Some(count) = decoder.dissector.partial_len(side) {
            line.print(format_args!(
                "PARTIAL {count} octets of a frame that is not complete"
            ));
        }
    }
}

/// The state of one connection.
struct Decoder {
    resync: bool,
    dissector: Dissector,
    caller: Framing,
    called: Framing,
}

impl Decoder {
    fn new(connection: &Connection, options: DecodeOptions) -> Self {
        let framing = if connection.starts_at_syn {
            Framing::Known
        } else {
            Framing::Unknown
        };
        Self {
            resync: options.resync,
            dissector: Dissector::new(options.mode, Limits::default()),
            caller: framing,
            called: framing,
        }
    }

    fn decode(&mut self, segment: &Segment, line: Line<'_, '_>) {
        let (side, missing) = (segment.side, segment.missing);
        let framing = match side {
            Side::Caller => &mut self.caller,
            Side::Called => &mut self.called,
        };
        if missing > 0 {
            line.print(format_args!(
                "GAP {missing} octets are missing in the stream: the PDU at the gap is lost, and \
                 the next one of this side can be lost too"
            ));
            self.dissector.gap(side, missing.into());
        }
        let is_lost = *framing == Framing::Unknown || self.dissector.framing_lost(side);
        if is_lost && self.resync && starts_with_header(&segment.payload) {
            line.print("RESYNC a guess: this segment starts with a TPKT header");
            self.dissector.resync(side);
            *framing = Framing::Known;
        }
        if *framing == Framing::Unknown {
            return;
        }
        let mut sink = line;
        let mut each = |event: Event<'_>| line.print(Summary(event));
        let mut octets = &segment.payload[..];
        while !octets.is_empty() {
            let result = self.dissector.push(side, &mut octets, &mut sink, &mut each);
            if let Err(DecodeError {
                kind,
                layer,
                offset,
            }) = result
            {
                line.print_error(format_args!("ERROR {layer} at offset {offset}: {kind}"));
            }
        }
        if *framing == Framing::Known && self.dissector.framing_lost(side) {
            let reason = if self.resync {
                "the framing of this side is lost, and its octets up to the next RESYNC line are \
                 not decoded"
            } else {
                "the framing of this side is lost, and its later octets are not decoded"
            };
            line.print_lost(reason, self.resync);
            *framing = Framing::Lost;
        }
    }
}

/// Returns `true` if the octets start with a TPKT header whose reserved octet is zero.
fn starts_with_header(octets: &[u8]) -> bool {
    octets.get(1) == Some(&0) && tpkt::frame_len(octets).is_some()
}

/// The text for an event: the layer, the name of the PDU, and its fields.
struct Summary<'e>(Event<'e>);

impl Display for Summary<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Event::Tpdu(tpdu) => fmt_tpdu(f, tpdu),
            Event::Spdu(spdu) => fmt_spdu(f, spdu),
            Event::Cp(cp) => {
                f.write_str("PRES CP")?;
                fmt_field(f, "calling-psel", cp.calling_psel.map(Hex))?;
                fmt_field(f, "called-psel", cp.called_psel.map(Hex))?;
                let mut separator = " contexts=";
                for context in cp.contexts() {
                    write!(f, "{separator}{}:{}", context.id, context.abstract_syntax)?;
                    separator = ",";
                }
                Ok(())
            }
            Event::Cpa(cpa) => {
                f.write_str("PRES CPA")?;
                fmt_field(f, "responding-psel", cpa.responding_psel.map(Hex))?;
                let mut separator = " results=";
                for context in cpa.results() {
                    write!(f, "{separator}{}", context.result)?;
                    separator = ",";
                }
                Ok(())
            }
            Event::Cpr(cpr) => {
                f.write_str("PRES CPR")?;
                fmt_field(f, "responding-psel", cpr.responding_psel.map(Hex))?;
                fmt_field(f, "provider-reason", cpr.provider_reason)?;
                fmt_field(f, "user-data", cpr.user_data.map(<[u8]>::len))
            }
            Event::PresentationAbort(presentation::Abort::User { user_data }) => {
                f.write_str("PRES ARU")?;
                fmt_field(f, "user-data", user_data.map(<[u8]>::len))
            }
            Event::PresentationAbort(presentation::Abort::Provider { reason, event }) => {
                f.write_str("PRES ARP")?;
                fmt_field(f, "reason", *reason)?;
                fmt_field(f, "event", *event)
            }
            Event::Acse(apdu) => fmt_apdu(f, apdu),
            Event::Mms(pdu) => fmt_mms(f, pdu),
        }
    }
}

/// Octets in lowercase hexadecimal, with no separator.
struct Hex<'a>(&'a [u8]);

impl Display for Hex<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|octet| write!(f, "{octet:02x}"))
    }
}

/// Writes a field with a space before it, if the field is present.
fn fmt_field(f: &mut Formatter<'_>, name: &str, value: Option<impl Display>) -> fmt::Result {
    value.map_or(Ok(()), |value| write!(f, " {name}={value}"))
}

/// Returns the length of data, or `None` if there is none.
fn len_if_present(data: &[u8]) -> Option<usize> {
    (!data.is_empty()).then_some(data.len())
}

fn fmt_tpdu(f: &mut Formatter<'_>, tpdu: &Tpdu<'_>) -> fmt::Result {
    match tpdu {
        Tpdu::ConnectRequest(connect) => fmt_transport_connect(f, "CR", connect),
        Tpdu::ConnectConfirm(connect) => fmt_transport_connect(f, "CC", connect),
        Tpdu::Data(data) => {
            let eot = u8::from(data.eot);
            write!(f, "COTP DT eot={eot} len={}", data.payload.len())
        }
        Tpdu::DisconnectRequest(request) => write!(
            f,
            "COTP DR src-ref={:#06x} dst-ref={:#06x} reason={}",
            request.src_ref, request.dst_ref, request.reason
        ),
    }
}

fn fmt_transport_connect(f: &mut Formatter<'_>, name: &str, connect: &Connect<'_>) -> fmt::Result {
    write!(
        f,
        "COTP {name} src-ref={:#06x} dst-ref={:#06x}",
        connect.src_ref, connect.dst_ref
    )?;
    let size = connect.tpdu_size.map(TpduSize::octets);
    fmt_field(f, "tpdu-size", size)?;
    fmt_field(f, "calling-tsel", connect.calling_tsel.map(Hex))?;
    fmt_field(f, "called-tsel", connect.called_tsel.map(Hex))
}

fn fmt_spdu(f: &mut Formatter<'_>, spdu: &Spdu<'_>) -> fmt::Result {
    match spdu {
        Spdu::Connect(fields) => fmt_session_connect(f, "CONNECT", fields),
        Spdu::Accept(fields) => fmt_session_connect(f, "ACCEPT", fields),
        Spdu::Refuse(refuse) => {
            f.write_str("SES REFUSE")?;
            fmt_field(f, "transport-disconnect", refuse.transport_disconnect)?;
            fmt_field(f, "reason", refuse.reason)?;
            fmt_field(f, "reason-data", len_if_present(refuse.reason_data))
        }
        Spdu::Finish(release) => fmt_session_release(f, "FINISH", release),
        Spdu::Disconnect(release) => fmt_session_release(f, "DISCONNECT", release),
        Spdu::NotFinished(release) => fmt_session_release(f, "NOT-FINISHED", release),
        Spdu::Abort(release) => fmt_session_release(f, "ABORT", release),
        Spdu::AbortAccept => f.write_str("SES ABORT-ACCEPT"),
        Spdu::Data(user_data) => write!(f, "SES DATA user-data={}", user_data.len()),
    }
}

fn fmt_session_connect(
    f: &mut Formatter<'_>,
    name: &str,
    fields: &ConnectAccept<'_>,
) -> fmt::Result {
    write!(f, "SES {name}")?;
    fmt_field(f, "version", fields.version)?;
    fmt_field(f, "calling-ssel", fields.calling_ssel.map(Hex))?;
    fmt_field(f, "called-ssel", fields.called_ssel.map(Hex))?;
    fmt_field(f, "user-data", len_if_present(fields.user_data))
}

fn fmt_session_release(f: &mut Formatter<'_>, name: &str, release: &Release<'_>) -> fmt::Result {
    write!(f, "SES {name}")?;
    fmt_field(f, "transport-disconnect", release.transport_disconnect)?;
    fmt_field(f, "user-data", len_if_present(release.user_data))
}

fn fmt_apdu(f: &mut Formatter<'_>, apdu: &Apdu<'_>) -> fmt::Result {
    match apdu {
        Apdu::Aarq(aarq) => {
            write!(f, "ACSE AARQ context={}", aarq.context_name)?;
            fmt_entity(f, "called", aarq.called_ap_title, aarq.called_ae_qualifier)?;
            let (title, qualifier) = (aarq.calling_ap_title, aarq.calling_ae_qualifier);
            fmt_entity(f, "calling", title, qualifier)
        }
        Apdu::Aare(aare) => {
            let (result, context) = (aare.result, aare.context_name);
            write!(f, "ACSE AARE result={result} context={context}")
        }
        Apdu::Rlrq(release) => fmt_acse_release(f, "RLRQ", release),
        Apdu::Rlre(release) => fmt_acse_release(f, "RLRE", release),
        Apdu::Abrt(abort) => {
            write!(f, "ACSE ABRT source={}", abort.source)?;
            fmt_field(f, "diagnostic", abort.diagnostic)?;
            fmt_information(f, abort.user_information)
        }
    }
}

fn fmt_acse_release(f: &mut Formatter<'_>, name: &str, release: &acse::Release<'_>) -> fmt::Result {
    write!(f, "ACSE {name}")?;
    fmt_field(f, "reason", release.reason)?;
    fmt_information(f, release.user_information)
}

fn fmt_information(f: &mut Formatter<'_>, information: Option<External<'_>>) -> fmt::Result {
    let len = information.map(|information| information.single_asn1.len());
    fmt_field(f, "user-information", len)
}

/// Writes the title and the qualifier of an application entity, if it has one of them.
fn fmt_entity(
    f: &mut Formatter<'_>,
    name: &str,
    title: Option<ApTitle<'_>>,
    qualifier: Option<AeQualifier<'_>>,
) -> fmt::Result {
    if title.is_none() && qualifier.is_none() {
        return Ok(());
    }
    write!(f, " {name}=")?;
    match title {
        Some(ApTitle::Form1(octets)) => write!(f, "form1:{}", Hex(octets))?,
        Some(ApTitle::Form2(oid)) => write!(f, "{oid}")?,
        None => {}
    }
    match qualifier {
        Some(AeQualifier::Form1(octets)) => write!(f, "/form1:{}", Hex(octets)),
        Some(AeQualifier::Form2(number)) => write!(f, "/{number}"),
        None => Ok(()),
    }
}

fn fmt_mms(f: &mut Formatter<'_>, pdu: &Pdu<'_>) -> fmt::Result {
    write!(f, "MMS {}", pdu.name())?;
    match pdu {
        Pdu::ConfirmedRequest(request) => {
            write!(f, " invoke={}", request.invoke_id)?;
            fmt_request(f, &request.service)
        }
        Pdu::ConfirmedResponse(response) => {
            write!(f, " invoke={}", response.invoke_id)?;
            fmt_response(f, &response.service)
        }
        Pdu::ConfirmedError(error) => {
            write!(f, " invoke={}", error.invoke_id)?;
            fmt_service_error(f, &error.error)
        }
        Pdu::Unconfirmed(unconfirmed) => fmt_unconfirmed(f, &unconfirmed.service),
        Pdu::Reject(reject) => {
            fmt_field(f, "invoke", reject.original_invoke_id)?;
            fmt_code(f, "category", reject.category_name(), reject.category)?;
            fmt_code(f, "code", reject.code_name(), reject.code)
        }
        Pdu::CancelRequest(invoke_id) | Pdu::CancelResponse(invoke_id) => {
            write!(f, " invoke={invoke_id}")
        }
        Pdu::CancelError(error) => {
            write!(f, " invoke={}", error.original_invoke_id)?;
            fmt_service_error(f, &error.error)
        }
        Pdu::InitiateRequest(initiate) | Pdu::InitiateResponse(initiate) => {
            fmt_initiate(f, initiate)
        }
        Pdu::InitiateError(error) | Pdu::ConcludeError(error) => fmt_service_error(f, error),
        Pdu::ConcludeRequest | Pdu::ConcludeResponse => Ok(()),
    }
}

fn fmt_request(f: &mut Formatter<'_>, service: &Request<'_>) -> fmt::Result {
    let number = service.number();
    fmt_service(f, confirmed_service_name(number), number)?;
    match service {
        Request::Read(read) => fmt_access(f, &read.access),
        Request::Write(write) => {
            fmt_access(f, &write.access)?;
            write!(f, " values={}", write.data.len())
        }
        Request::DefineNamedVariableList(define) => {
            write!(f, " variables={}", define.variables.len())
        }
        Request::GetNamedVariableListAttributes(_) => f.write_str(" list"),
        Request::DeleteNamedVariableList(delete) => {
            fmt_field(f, "names", delete.names.map(|names| names.len()))
        }
        Request::GetNameList(_)
        | Request::Identify
        | Request::GetVariableAccessAttributes(_)
        | Request::Other(_) => Ok(()),
    }
}

fn fmt_response(f: &mut Formatter<'_>, service: &Response<'_>) -> fmt::Result {
    let number = service.number();
    fmt_service(f, confirmed_service_name(number), number)?;
    match service {
        Response::GetNameList(list) => {
            write!(f, " names={}", list.identifiers.len())?;
            f.write_str(if list.more_follows { " more" } else { "" })
        }
        Response::Read(read) => {
            if let Some(access) = &read.access {
                fmt_access(f, access)?;
            }
            write!(f, " results={}", read.results.len())
        }
        Response::Write(write) => write!(f, " results={}", write.results.len()),
        Response::GetNamedVariableListAttributes(list) => {
            write!(f, " variables={}", list.variables.len())
        }
        Response::Identify(_)
        | Response::GetVariableAccessAttributes(_)
        | Response::DefineNamedVariableList
        | Response::DeleteNamedVariableList(_)
        | Response::Other(_) => Ok(()),
    }
}

fn fmt_unconfirmed(f: &mut Formatter<'_>, service: &UnconfirmedService<'_>) -> fmt::Result {
    let number = service.number();
    fmt_service(f, unconfirmed_service_name(number), number)?;
    match service {
        UnconfirmedService::InformationReport(report) => {
            fmt_access(f, &report.access)?;
            write!(f, " results={}", report.results.len())
        }
        UnconfirmedService::EventNotification(_) | UnconfirmedService::Other(_) => Ok(()),
    }
}

/// Writes the name of a service, or its number if it has no name.
fn fmt_service(f: &mut Formatter<'_>, name: Option<&str>, number: u32) -> fmt::Result {
    match name {
        Some(name) => write!(f, " {name}"),
        None => write!(f, " service-{number}"),
    }
}

/// Writes the count of the variables, or the word `list` if the PDU has only the name of a list.
fn fmt_access(f: &mut Formatter<'_>, access: &VariableAccess<'_>) -> fmt::Result {
    match access {
        VariableAccess::Variables(variables) => write!(f, " variables={}", variables.len()),
        VariableAccess::ListName(_) => f.write_str(" list"),
    }
}

fn fmt_initiate(f: &mut Formatter<'_>, initiate: &Initiate<'_>) -> fmt::Result {
    let calling = initiate.max_outstanding_calling;
    let called = initiate.max_outstanding_called;
    fmt_field(f, "pdu-size", initiate.local_detail)?;
    write!(f, " outstanding={calling}/{called}")?;
    fmt_field(f, "nesting", initiate.nesting_level)
}

fn fmt_service_error(f: &mut Formatter<'_>, error: &ServiceError<'_>) -> fmt::Result {
    fmt_code(f, "class", error.class_name(), error.class)?;
    fmt_code(f, "code", error.code_name(), error.code)
}

/// Writes a field with the name of a code, or with its number if it has no name.
fn fmt_code(
    f: &mut Formatter<'_>,
    field: &str,
    name: Option<&str>,
    number: impl Display,
) -> fmt::Result {
    match name {
        Some(name) => write!(f, " {field}={name}"),
        None => write!(f, " {field}={number}"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use etherparse::{PacketBuilder, TcpHeader};
    use pcap_file::pcap::{PcapWriter, RawPcapPacket};
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::{Index, select};

    use super::*;
    use crate::acse::{Aare, Aarq, Abort, Diagnostic};
    use crate::ber::{Oid, Writer};
    use crate::cotp::{self, Disconnect};
    use crate::dialect::{DecodeCtx, Discard};
    use crate::error::EncodeError;
    use crate::mms;
    use crate::presentation::{Cp, CpParams, Cpa, Cpr};
    use crate::session::{self, Refuse};
    use crate::testdata::{
        ACCEPT, CC, CONNECT, CR, DATA, DATA_MMS, INITIATE_REQUEST, INITIATE_RESPONSE, REPORT_ACK,
        hex,
    };

    const CALLER: ([u8; 4], u16) = ([192, 0, 2, 1], 50_000);
    const CALLED: ([u8; 4], u16) = ([192, 0, 2, 2], 102);

    fn address(end: ([u8; 4], u16)) -> SocketAddr {
        end.into()
    }

    /// The sequence that clears a terminal.
    const ESCAPE: &[u8] = &[0x1B, 0x5B, 0x32, 0x4A];

    const START_LOST: &str = "LOST the capture does not hold the start of this connection";
    const START_LOST_HINT: &str = "LOST the capture does not hold the start of this connection \
                                   (use --resync to continue with a guess)";
    const FRAMING_LOST: &str = "LOST the framing of this side is lost, and its octets up to the \
                                next RESYNC line are not decoded";
    const FRAMING_LOST_HINT: &str = "LOST the framing of this side is lost, and its later octets \
                                     are not decoded (use --resync to continue with a guess)";
    const RESYNC: &str = "RESYNC a guess: this segment starts with a TPKT header";
    const ASSUMED: &str = "NOTE presentation at offset 0: presentation context 3 has no \
                           negotiated meaning, so the usual one is assumed";

    const PARTIAL_3: &str = "PARTIAL 3 octets of a frame that is not complete";

    /// The line for a gap in front of a segment.
    fn gap(count: usize) -> String {
        format!(
            "GAP {count} octets are missing in the stream: the PDU at the gap is lost, and the \
             next one of this side can be lost too"
        )
    }

    /// The line for a gap after the last segment of a side.
    fn gap_at_the_end(count: usize) -> String {
        format!("GAP {count} octets are missing at the end of the stream")
    }

    // The lines of the frame `dt(DATA)`.
    const DT: &str = "COTP DT eot=1 len=21";
    const SES_DATA: &str = "SES DATA user-data=17";
    const MMS: &str = "MMS confirmed-request invoke=4431 identify";

    /// Returns the octets that `write` writes to an empty writer.
    fn encoded(write: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
        let mut buf = [0; 1_024];
        let mut w = Writer::new(&mut buf);
        write(&mut w).unwrap();
        w.as_bytes().to_vec()
    }

    /// Returns a TPKT frame with this TPDU.
    fn frame(tpdu: &[u8]) -> Vec<u8> {
        encoded(|w| {
            w.prepend(tpdu)?;
            tpkt::wrap(w)
        })
    }

    /// Returns a TPKT frame with a data TPDU that holds a full TSDU.
    fn dt(tsdu: &[u8]) -> Vec<u8> {
        encoded(|w| {
            w.prepend(tsdu)?;
            cotp::wrap_data(w, true)?;
            tpkt::wrap(w)
        })
    }

    /// The packets of a capture.
    #[derive(Default)]
    struct Capture {
        packets: Vec<Vec<u8>>,
    }

    impl Capture {
        /// Adds a TCP segment between two endpoints.
        fn add(
            &mut self,
            (from, to): (([u8; 4], u16), ([u8; 4], u16)),
            seq: u32,
            syn: bool,
            ack: Option<u32>,
            payload: &[u8],
        ) {
            let mut header = TcpHeader::new(from.1, to.1, seq, 1_024);
            header.syn = syn;
            header.ack = ack.is_some();
            header.acknowledgment_number = ack.unwrap_or_default();
            let builder = PacketBuilder::ethernet2([2; 6], [4; 6])
                .ipv4(from.0, to.0, 64)
                .tcp_header(header);
            let mut packet = vec![0; builder.size(payload.len())];
            builder.write_to_slice(&mut packet, payload).unwrap();
            self.packets.push(packet);
        }

        fn file(&self) -> Vec<u8> {
            self.file_with_cut(0)
        }

        /// Returns a file that does not hold the last `cut` octets of the last packet.
        fn file_with_cut(&self, cut: usize) -> Vec<u8> {
            let mut writer = PcapWriter::new(Vec::new()).unwrap();
            for (packet, left) in self.packets.iter().zip((0..self.packets.len()).rev()) {
                let cut = if left == 0 { cut } else { 0 };
                let captured = packet.len().checked_sub(cut).unwrap();
                let packet = RawPcapPacket {
                    ts_sec: 0,
                    ts_frac: 0,
                    incl_len: u32::try_from(captured).unwrap(),
                    orig_len: u32::try_from(packet.len()).unwrap(),
                    data: packet[..captured].into(),
                };
                writer.write_raw_packet(&packet).unwrap();
            }
            writer.into_inner()
        }
    }

    /// The packets of one connection between `CALLER` and `CALLED`.
    struct Talk {
        capture: Capture,
        /// The next sequence number of the caller and of the called side.
        next: (u32, u32),
    }

    impl Talk {
        /// Starts with the SYN and the SYN ACK, which are the packets 1 and 2.
        fn new() -> Self {
            let mut talk = Self::without_syn();
            talk.capture.add((CALLER, CALLED), 99, true, None, &[]);
            talk.capture
                .add((CALLED, CALLER), 499, true, Some(100), &[]);
            talk
        }

        /// Starts in the middle of the connection.
        fn without_syn() -> Self {
            Self {
                capture: Capture::default(),
                next: (100, 500),
            }
        }

        /// Adds one packet with this payload.
        fn send(mut self, side: Side, payload: &[u8]) -> Self {
            let (ends, seq) = match side {
                Side::Caller => ((CALLER, CALLED), self.next.0),
                Side::Called => ((CALLED, CALLER), self.next.1),
            };
            self.capture.add(ends, seq, false, None, payload);
            self.lose(side, payload.len())
        }

        /// Moves the sequence number of a side, as if the capture lost these octets.
        fn lose(mut self, side: Side, count: usize) -> Self {
            let next = match side {
                Side::Caller => &mut self.next.0,
                Side::Called => &mut self.next.1,
            };
            *next = next.wrapping_add(u32::try_from(count).unwrap());
            self
        }

        fn decode(&self, options: DecodeOptions) -> (u32, Vec<String>) {
            decode(&self.capture.file(), options)
        }
    }

    /// Returns the result of [`run`] and its lines. In each line, the name of the side that sent
    /// the packet replaces the two addresses.
    fn decode(file: &[u8], options: DecodeOptions) -> (u32, Vec<String>) {
        let mut out = Vec::new();
        let errors = run(file, &options, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines = text.lines().map(|line| {
            line.replace("192.0.2.1:50000 > 192.0.2.2:102 ", "caller ")
                .replace("192.0.2.2:102 > 192.0.2.1:50000 ", "called ")
        });
        (errors, lines.collect())
    }

    fn tolerant() -> DecodeOptions {
        DecodeOptions::default()
    }

    fn strict() -> DecodeOptions {
        DecodeOptions {
            mode: Mode::Strict,
            ..tolerant()
        }
    }

    fn resync() -> DecodeOptions {
        DecodeOptions {
            resync: true,
            ..tolerant()
        }
    }

    /// Puts the packet and the side in front of each text.
    fn lines(parts: &[(&str, &[&str])]) -> Vec<String> {
        let lines = parts
            .iter()
            .flat_map(|(start, texts)| texts.iter().map(move |text| format!("{start} {text}")));
        lines.collect()
    }

    #[test]
    fn the_default_options_are_port_102_and_the_tolerant_mode() {
        let options = DecodeOptions::default();
        assert_eq!((options.port, options.mode), (102, Mode::Tolerant));
        assert!(!options.resync);
    }

    #[test]
    fn counts_errors_and_reports_a_bad_file() {
        let bad = [0x03, 0x00, 0x00, 0x07, 0x02, 0x70, 0x80];
        let talk = Talk::new()
            .send(Side::Caller, &frame(CR))
            .send(Side::Called, &bad);
        let mut out = Vec::new();
        assert_eq!(
            run(&talk.capture.file()[..], &tolerant(), &mut out).unwrap(),
            1
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "3 192.0.2.1:50000 > 192.0.2.2:102 COTP CR src-ref=0xb001 dst-ref=0x0000 \
             tpdu-size=1024 calling-tsel=0001 called-tsel=0002\n\
             4 192.0.2.2:102 > 192.0.2.1:50000 ERROR COTP at offset 1: unknown PDU type\n"
        );

        let mut out = Vec::new();
        let random = [0x5F, 0x21, 0xC8, 0x07, 0x9A, 0xE3, 0x44, 0x10, 0xB6, 0x72];
        let result = run(&random[..], &tolerant(), &mut out);
        assert!(matches!(result, Err(CaptureError::Format(_))));
        assert_eq!(out, []);
    }

    #[test]
    fn the_port_selects_the_connections() {
        let talk = Talk::new().send(Side::Caller, &frame(CR));
        let options = DecodeOptions {
            port: 103,
            ..tolerant()
        };
        assert_eq!(talk.decode(options), (0, vec![]));
    }

    #[test]
    fn the_connections_print_one_after_the_other() {
        let other = ([192, 0, 2, 3], 50_000);
        let mut capture = Capture::default();
        for (start, caller) in [CALLER, other].into_iter().enumerate() {
            let seq = u32::try_from(start).unwrap();
            capture.add((caller, CALLED), seq, true, None, &[]);
            capture.add((CALLED, caller), 499, true, Some(seq + 1), &[]);
        }
        capture.add((other, CALLED), 2, false, None, &frame(CR));
        capture.add((CALLER, CALLED), 1, false, None, &frame(CR));
        capture.add((CALLED, other), 500, false, None, &frame(CC));
        let mut out = Vec::new();
        assert_eq!(run(&capture.file()[..], &tolerant(), &mut out).unwrap(), 0);
        let text = String::from_utf8(out).unwrap();
        let starts = text.lines().map(|line| line.split(" COTP").next().unwrap());
        assert_eq!(
            starts.collect::<Vec<_>>(),
            [
                "6 192.0.2.1:50000 > 192.0.2.2:102",
                "5 192.0.2.3:50000 > 192.0.2.2:102",
                "7 192.0.2.2:102 > 192.0.2.3:50000",
            ]
        );
    }

    #[test]
    fn a_gap_inside_a_frame_is_not_an_error() {
        let data = dt(DATA);
        let talk = Talk::new()
            .send(Side::Caller, &data[..10])
            .lose(Side::Caller, 8)
            .send(Side::Caller, &data[18..])
            .send(Side::Caller, &data);
        assert_eq!(
            talk.decode(tolerant()),
            (
                0,
                lines(&[
                    ("4 caller", &[&gap(8)]),
                    ("5 caller", &[DT, SES_DATA, ASSUMED, MMS]),
                ])
            )
        );
    }

    #[test]
    fn a_gap_at_the_start_of_a_frame_loses_the_framing_of_one_side() {
        let data = dt(DATA);
        let talk = Talk::new()
            .send(Side::Called, &frame(CC))
            .lose(Side::Called, 8)
            .send(Side::Called, &data[8..])
            .send(Side::Called, &data)
            .send(Side::Caller, &frame(CR));
        assert_eq!(
            talk.decode(tolerant()),
            (
                1,
                lines(&[
                    (
                        "3 called",
                        &["COTP CC src-ref=0x1802 dst-ref=0xb001 tpdu-size=1024"]
                    ),
                    (
                        "6 caller",
                        &["COTP CR src-ref=0xb001 dst-ref=0x0000 tpdu-size=1024 \
                           calling-tsel=0001 called-tsel=0002"]
                    ),
                    ("4 called", &[&gap(8), FRAMING_LOST_HINT]),
                ])
            )
        );
    }

    #[test]
    fn a_lost_frame_ends_the_side_or_starts_a_guess() {
        let data = dt(DATA);
        let talk = Talk::new()
            .send(Side::Caller, &data)
            .lose(Side::Caller, data.len())
            .send(Side::Caller, &data)
            .send(Side::Caller, &data);
        let gap = gap(28);
        let first: (&str, &[&str]) = ("3 caller", &[DT, SES_DATA, ASSUMED, MMS]);
        assert_eq!(
            talk.decode(tolerant()),
            (1, lines(&[first, ("4 caller", &[&gap, FRAMING_LOST_HINT])]))
        );
        // After the guess, the dissector drops the TPDUs up to the next EOT mark.
        assert_eq!(
            talk.decode(resync()),
            (
                0,
                lines(&[
                    first,
                    ("4 caller", &[&gap, RESYNC, DT]),
                    ("5 caller", &[DT, SES_DATA, MMS]),
                ])
            )
        );
    }

    #[test]
    fn a_guess_needs_a_segment_that_starts_with_a_header() {
        let data = dt(DATA);
        let mut talk = Talk::new().send(Side::Caller, &data);
        talk = talk.lose(Side::Caller, 1);
        let not_headers: [&[u8]; 5] = [
            &data[1..],
            &[3, 0, 0],
            &[3, 0, 0, 6, 2, 0xF0, 0x80],
            &[3, 1, 0, 7, 2, 0xF0, 0x80],
            &[2, 0, 0, 7, 2, 0xF0, 0x80],
        ];
        for payload in not_headers {
            talk = talk.send(Side::Caller, payload);
        }
        // The shortest frame.
        talk = talk.send(Side::Caller, &[3, 0, 0, 7, 2, 0xF0, 0x80]);
        talk = talk.lose(Side::Caller, 2).send(Side::Caller, &data[2..]);
        assert_eq!(
            talk.decode(resync()),
            (
                2,
                lines(&[
                    ("3 caller", &[DT, SES_DATA, ASSUMED, MMS]),
                    ("4 caller", &[&gap(1), FRAMING_LOST]),
                    ("9 caller", &[RESYNC, "COTP DT eot=1 len=0"]),
                    ("10 caller", &[&gap(2), FRAMING_LOST]),
                ])
            )
        );
    }

    #[test]
    fn a_capture_with_no_start_gives_one_error_or_a_guess() {
        let data = dt(DATA);
        let talk = Talk::without_syn()
            .send(Side::Caller, &data)
            .send(Side::Caller, &data);
        assert_eq!(
            talk.decode(tolerant()),
            (1, lines(&[("1 caller", &[START_LOST_HINT])]))
        );
        assert_eq!(
            talk.decode(resync()),
            (
                0,
                lines(&[
                    ("1 caller", &[RESYNC, DT]),
                    ("2 caller", &[DT, SES_DATA, ASSUMED, MMS]),
                ])
            )
        );
    }

    #[test]
    fn with_no_start_each_side_waits_for_its_own_header() {
        let data = dt(DATA);
        let talk = Talk::without_syn()
            .send(Side::Caller, &data[5..])
            .send(Side::Called, &data)
            .send(Side::Caller, &data[1..])
            .send(Side::Called, &data)
            .send(Side::Caller, &data);
        assert_eq!(
            talk.decode(resync()),
            (
                0,
                lines(&[
                    ("2 called", &[RESYNC, DT]),
                    ("4 called", &[DT, SES_DATA, ASSUMED, MMS]),
                    ("5 caller", &[RESYNC, DT]),
                ])
            )
        );
    }

    #[test]
    fn a_side_that_waits_until_the_end_gives_one_error() {
        let data = dt(DATA);
        // The called side has no segment, so it did not lose one.
        let talk = Talk::without_syn()
            .send(Side::Caller, &data[5..])
            .send(Side::Caller, &data[1..]);
        assert_eq!(
            talk.decode(resync()),
            (1, lines(&[("2 caller", &[START_LOST])]))
        );
        let talk = talk
            .send(Side::Called, &data)
            .send(Side::Caller, &data[2..])
            .send(Side::Called, &data);
        assert_eq!(
            talk.decode(resync()),
            (
                1,
                lines(&[
                    ("3 called", &[RESYNC, DT]),
                    ("5 called", &[DT, SES_DATA, ASSUMED, MMS]),
                    ("4 caller", &[START_LOST]),
                ])
            )
        );
        let talk = Talk::without_syn()
            .send(Side::Called, &data[5..])
            .send(Side::Caller, &data[5..]);
        let (errors, lines) = talk.decode(resync());
        assert_eq!((errors, lines.len()), (2, 2));
    }

    #[test]
    fn a_connection_with_no_payload_gives_no_line() {
        let mut capture = Capture::default();
        capture.add((CALLER, CALLED), 99, true, None, &[]);
        assert_eq!(decode(&capture.file(), tolerant()), (0, vec![]));
    }

    #[test]
    fn a_frame_or_a_tsdu_that_is_not_complete_gives_a_line() {
        let data = dt(DATA);
        let part = |payload: &[u8]| {
            encoded(|w| {
                w.prepend(payload)?;
                cotp::wrap_data(w, false)?;
                tpkt::wrap(w)
            })
        };
        let partial = |count| format!("PARTIAL {count} octets of a frame that is not complete");
        let dt_5 = "COTP DT eot=0 len=5";
        let cases = [
            // The part of a TPKT header, and the part of a payload.
            (data[..3].to_vec(), vec![partial(3)]),
            (data[..20].to_vec(), vec![partial(20)]),
            // A TSDU with no EOT mark, then with a part of the next frame too.
            (part(&[0; 5]), vec![dt_5.into(), partial(5)]),
            (
                [part(&[0; 5]), data[..3].to_vec()].concat(),
                vec![dt_5.into(), partial(8)],
            ),
            (part(&[]), vec!["COTP DT eot=0 len=0".into(), partial(0)]),
        ];
        for (payload, expected) in cases {
            let talk = Talk::new().send(Side::Called, &payload);
            let expected: Vec<_> = expected
                .iter()
                .map(|text| format!("3 called {text}"))
                .collect();
            assert_eq!(talk.decode(tolerant()), (0, expected));
        }
        // Each side has its own line, after the other lines and with its last packet.
        let talk = Talk::new()
            .send(Side::Called, &data[..2])
            .send(Side::Caller, &data[..3])
            .send(Side::Called, &data[2..3])
            .send(Side::Caller, &[]);
        assert_eq!(
            talk.decode(tolerant()),
            (
                0,
                lines(&[("4 caller", &[PARTIAL_3]), ("5 called", &[PARTIAL_3])])
            )
        );
    }

    #[test]
    fn a_side_that_drops_its_frame_gives_no_line_for_a_partial_frame() {
        let mut data = dt(DATA);
        let complete = Talk::new().send(Side::Caller, &data);
        assert_eq!(complete.decode(tolerant()).1.len(), 4);
        // The strict mode rejects the header, and the rest of the frame does not arrive.
        data[1] = 1;
        let talk = Talk::new().send(Side::Caller, &data[..10]);
        let (errors, lines) = talk.decode(strict());
        assert_eq!((errors, lines.len()), (1, 1));
        // The side has lost its framing.
        let talk = Talk::new().send(Side::Caller, &[4, 0, 0, 7, 2]);
        let (errors, lines) = talk.decode(tolerant());
        assert_eq!((errors, lines.len()), (2, 2));
    }

    #[test]
    fn a_cut_at_the_end_of_a_side_gives_a_gap_line_after_the_other_lines() {
        let frame = dt(&[0; 119]);
        assert_eq!(frame.len(), 126);
        let partial = "PARTIAL 10 octets of a frame that is not complete";
        let file = Talk::new()
            .send(Side::Caller, &frame)
            .capture
            .file_with_cut(116);
        for options in [tolerant(), resync()] {
            assert_eq!(
                decode(&file, options),
                (0, lines(&[("3 caller", &[partial, &gap_at_the_end(116)])]))
            );
        }

        // The capture does not hold the start of this connection.
        let capture = Talk::without_syn().send(Side::Called, &frame).capture;
        // With no SYN, the side that sends the first payload is the caller.
        let line = |text| format!("1 {} > {} {text}", address(CALLED), address(CALLER));
        for (file, expected) in [
            (
                capture.file_with_cut(116),
                vec![line(START_LOST_HINT), line(&gap_at_the_end(116))],
            ),
            (capture.file_with_cut(126), vec![line(&gap_at_the_end(126))]),
        ] {
            let mut out = Vec::new();
            let errors = run(&file[..], &tolerant(), &mut out).unwrap();
            assert_eq!(errors, u32::try_from(expected.len()).unwrap() - 1);
            let text = String::from_utf8(out).unwrap();
            assert_eq!(text.lines().collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn a_capture_that_is_not_complete_gives_its_lines_and_an_error() {
        let file = Talk::new()
            .send(Side::Caller, &dt(DATA))
            .send(Side::Called, &frame(CC))
            .capture
            .file();
        let cut = &file[..file.len() - 1];
        let mut out = Vec::new();
        let error = run(cut, &tolerant(), &mut out).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the output is not complete: the file ends in the middle of a record, after packet 3"
        );
        assert_eq!(String::from_utf8(out).unwrap().lines().count(), 4);
        // An error of the output is the first one.
        let mut pipe = ClosedPipe {
            is_buffered: true,
            writes: 0,
        };
        let result = run(cut, &tolerant(), &mut pipe);
        assert!(matches!(result, Err(CaptureError::Output(_))));

        // The link type of the file is Linux cooked, and the file is cut too.
        let mut cooked = cut.to_vec();
        cooked[20..24].clone_from_slice(&113_u32.to_be_bytes());
        let mut out = Vec::new();
        let error = run(&cooked[..], &tolerant(), &mut out).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the output is not complete: the file ends in the middle of a record, after packet 3, \
             and 3 packets have a link type other than Ethernet"
        );
        assert_eq!(out, []);
    }

    #[test]
    fn a_wrong_frame_header_is_an_error_and_loses_the_framing() {
        let wrong = [4, 0, 0, 7, 2, 0xF0, 0x80];
        let talk = Talk::new()
            .send(Side::Caller, &wrong)
            .send(Side::Caller, &wrong);
        let error = "ERROR TPKT at offset 0: invalid value";
        assert_eq!(
            talk.decode(tolerant()),
            (2, lines(&[("3 caller", &[error, FRAMING_LOST_HINT])]))
        );
    }

    #[test]
    fn a_deviation_comes_before_its_pdu() {
        let mut data = dt(DATA);
        data[1] = 1;
        let talk = Talk::new().send(Side::Caller, &data);
        let note = "NOTE TPKT at offset 1: reserved octet of the TPKT is not zero";
        assert_eq!(
            talk.decode(tolerant()),
            (
                0,
                lines(&[("3 caller", &[note, DT, SES_DATA, ASSUMED, MMS])])
            )
        );
        let error = "ERROR TPKT at offset 1: strict mode rejected a deviation: \
                     reserved octet of the TPKT is not zero";
        assert_eq!(talk.decode(strict()), (1, lines(&[("3 caller", &[error])])));
    }

    #[test]
    fn an_escape_sequence_prints_in_hexadecimal() {
        let mut request = Connect::new(0, 1);
        request.calling_tsel = Some(ESCAPE);
        request.called_tsel = Some(ESCAPE);
        let params = CpParams {
            calling_psel: ESCAPE,
            called_psel: ESCAPE,
            ..CpParams::default()
        };
        let connect = Spdu::Connect(ConnectAccept {
            calling_ssel: Some(ESCAPE),
            called_ssel: Some(ESCAPE),
            user_data: &encoded(|w| presentation::wrap_cp(w, &params)),
            ..ConnectAccept::default()
        });
        let talk = Talk::new()
            .send(
                Side::Caller,
                &frame(&encoded(|w| Tpdu::ConnectRequest(request).encode(w))),
            )
            .send(Side::Caller, &dt(&encoded(|w| connect.encode(w))));
        let (errors, lines) = talk.decode(tolerant());
        assert_eq!(errors, 0);
        assert!(!lines.concat().contains('\x1B'));
        assert_eq!(
            lines[0],
            "3 caller COTP CR src-ref=0x0001 dst-ref=0x0000 calling-tsel=1b5b324a \
             called-tsel=1b5b324a"
        );
        assert!(lines[2].contains(" calling-ssel=1b5b324a called-ssel=1b5b324a "));
        assert_eq!(
            lines[3],
            "4 caller PRES CP calling-psel=1b5b324a called-psel=1b5b324a"
        );
    }

    fn assert_summaries(cases: &[(Event<'_>, &str)]) {
        for (event, expected) in cases {
            assert_eq!(Summary(*event).to_string(), *expected);
        }
    }

    #[test]
    fn a_transport_pdu_prints_its_fields() {
        let refusal = Disconnect::new(1, 2, 3);
        assert_summaries(&[
            (
                Event::Tpdu(Tpdu::DisconnectRequest(refusal)),
                "COTP DR src-ref=0x0002 dst-ref=0x0001 reason=3",
            ),
            (
                Event::Tpdu(Tpdu::Data(cotp::Data::new(false, &[1, 2]))),
                "COTP DT eot=0 len=2",
            ),
        ]);
    }

    #[test]
    fn each_session_pdu_prints_its_name_and_the_fields_that_are_present() {
        let release = Release {
            transport_disconnect: Some(1),
            user_data: &[0; 5],
        };
        let refuse = Refuse {
            transport_disconnect: Some(1),
            reason: Some(2),
            reason_data: &[0; 3],
        };
        let accept = ConnectAccept {
            version: Some(2),
            called_ssel: Some(&[0xAB]),
            ..ConnectAccept::default()
        };
        assert_summaries(&[
            (
                Event::Spdu(Spdu::Connect(ConnectAccept::default())),
                "SES CONNECT",
            ),
            (
                Event::Spdu(Spdu::Accept(accept)),
                "SES ACCEPT version=2 called-ssel=ab",
            ),
            (
                Event::Spdu(Spdu::Refuse(refuse)),
                "SES REFUSE transport-disconnect=1 reason=2 reason-data=3",
            ),
            (Event::Spdu(Spdu::Refuse(Refuse::default())), "SES REFUSE"),
            (
                Event::Spdu(Spdu::Finish(release)),
                "SES FINISH transport-disconnect=1 user-data=5",
            ),
            (
                Event::Spdu(Spdu::Disconnect(Release::default())),
                "SES DISCONNECT",
            ),
            (
                Event::Spdu(Spdu::NotFinished(Release {
                    transport_disconnect: None,
                    ..release
                })),
                "SES NOT-FINISHED user-data=5",
            ),
            (
                Event::Spdu(Spdu::Abort(release)),
                "SES ABORT transport-disconnect=1 user-data=5",
            ),
            (Event::Spdu(Spdu::AbortAccept), "SES ABORT-ACCEPT"),
            (Event::Spdu(Spdu::Data(&[0; 7])), "SES DATA user-data=7"),
        ]);
    }

    #[test]
    fn each_presentation_pdu_prints_its_name_and_the_fields_that_are_present() {
        let rejection = Cpr {
            responding_psel: Some(&[0, 2]),
            provider_reason: Some(4),
            user_data: Some(&[0; 6]),
        };
        assert_summaries(&[
            (Event::Cp(Cp::default()), "PRES CP"),
            (Event::Cpa(Cpa::default()), "PRES CPA"),
            (
                Event::Cpr(rejection),
                "PRES CPR responding-psel=0002 provider-reason=4 user-data=6",
            ),
            (Event::Cpr(Cpr::default()), "PRES CPR"),
            (
                Event::PresentationAbort(presentation::Abort::User {
                    user_data: Some(&[0; 6]),
                }),
                "PRES ARU user-data=6",
            ),
            (
                Event::PresentationAbort(presentation::Abort::Provider {
                    reason: Some(1),
                    event: Some(2),
                }),
                "PRES ARP reason=1 event=2",
            ),
            (
                Event::PresentationAbort(presentation::Abort::Provider {
                    reason: None,
                    event: None,
                }),
                "PRES ARP",
            ),
        ]);
    }

    /// The name 1.0.9506.2.3.
    fn context_name() -> Oid<'static> {
        Oid::from_content(&[0x28, 0xCA, 0x22, 0x02, 0x03]).unwrap()
    }

    #[test]
    fn each_acse_pdu_prints_its_name_and_the_fields_that_are_present() {
        let release = acse::Release {
            reason: Some(0),
            user_information: Some(External::new(&[0x8B, 0x00])),
        };
        let abort = Abort {
            diagnostic: Some(2),
            user_information: Some(External::new(&[0xA0, 0x01, 0x00])),
            ..Abort::new(1)
        };
        let aare = Aare {
            diagnostic: Some(Diagnostic::ServiceUser(2)),
            ..Aare::new(context_name(), 1)
        };
        assert_summaries(&[
            (
                Event::Acse(Apdu::Aare(aare)),
                "ACSE AARE result=1 context=1.0.9506.2.3",
            ),
            (
                Event::Acse(Apdu::Rlrq(release)),
                "ACSE RLRQ reason=0 user-information=2",
            ),
            (
                Event::Acse(Apdu::Rlre(acse::Release::default())),
                "ACSE RLRE",
            ),
            (
                Event::Acse(Apdu::Abrt(abort)),
                "ACSE ABRT source=1 diagnostic=2 user-information=3",
            ),
            (Event::Acse(Apdu::Abrt(Abort::new(0))), "ACSE ABRT source=0"),
        ]);
    }

    #[test]
    fn a_title_and_a_qualifier_print_in_each_form() {
        let title = ApTitle::Form2(Oid::from_content(&[0x29, 0x02]).unwrap());
        let name = ApTitle::Form1(&[0x30, 0x00]);
        let cases = [
            (None, None, ""),
            (Some(title), Some(AeQualifier::Form2(2)), " called=1.1.2/2"),
            (Some(title), None, " called=1.1.2"),
            (None, Some(AeQualifier::Form2(-2)), " called=/-2"),
            (
                Some(name),
                Some(AeQualifier::Form1(&[0x31, 0x1B])),
                " called=form1:3000/form1:311b",
            ),
        ];
        for (called_ap_title, called_ae_qualifier, expected) in cases {
            let aarq = Aarq {
                called_ap_title,
                called_ae_qualifier,
                ..Aarq::new(context_name())
            };
            assert_eq!(
                Summary(Event::Acse(Apdu::Aarq(aarq))).to_string(),
                format!("ACSE AARQ context=1.0.9506.2.3{expected}")
            );
        }
    }

    /// Asserts the text for each of these MMS PDUs, without the name of the layer.
    #[track_caller]
    fn assert_mms_summaries(cases: &[(&[u8], &str)]) {
        let limits = Limits::default();
        for (octets, expected) in cases {
            let mut sink = Discard;
            let mut ctx = DecodeCtx::new(Mode::Strict, &limits, &mut sink);
            let pdu = mms::decode(octets, &mut ctx).unwrap();
            assert_summaries(&[(Event::Mms(pdu), &format!("MMS {expected}"))]);
        }
    }

    /// Gives these MMS PDUs of the caller to the command. The first PDU is in the packet 3.
    fn decode_mms(pdus: &[&[u8]]) -> (u32, Vec<String>) {
        let mut talk = Talk::new();
        for pdu in pdus {
            let tsdu = encoded(|w| {
                w.prepend(pdu)?;
                presentation::wrap_user_data(w, 3)?;
                session::wrap_data(w)
            });
            talk = talk.send(Side::Caller, &dt(&tsdu));
        }
        talk.decode(tolerant())
    }

    #[test]
    fn a_primitive_mms_pdu_prints_its_name() {
        let pdus: [&[u8]; 4] = [
            &[0x85, 0x01, 0x05],
            &[0x86, 0x01, 0x05],
            &[0x8B, 0],
            &[0x8C, 0],
        ];
        let (errors, mut lines) = decode_mms(&pdus);
        assert_eq!(errors, 0);
        lines.retain(|line| line.contains(" MMS "));
        assert_eq!(
            lines,
            [
                "3 caller MMS cancel-request invoke=5",
                "4 caller MMS cancel-response invoke=5",
                "5 caller MMS conclude-request",
                "6 caller MMS conclude-response",
            ]
        );
    }

    #[test]
    fn prints_the_invoke_id_and_the_service() {
        assert_mms_summaries(&[
            (DATA_MMS, "confirmed-request invoke=4431 identify"),
            (
                &hex!("a009020500ffffffff8300"),
                "confirmed-request invoke=4294967295 rename",
            ),
            (
                &hex!("a1050201078b00"),
                "confirmed-response invoke=7 defineNamedVariableList",
            ),
            // A request with modifiers and a detail.
            (
                &hex!("a0120201073005a1038001058300bf4f03800109"),
                "confirmed-request invoke=7 rename",
            ),
            // The number 1 is `getNameList` in a confirmed PDU.
            (&hex!("a302a100"), "unconfirmed unsolicitedStatus"),
        ]);
    }

    #[test]
    fn prints_the_number_of_a_service_with_no_name() {
        assert_mms_summaries(&[
            (
                &hex!("a0060201079f5700"),
                "confirmed-request invoke=7 service-87",
            ),
            (
                &hex!("a1060201079f5700"),
                "confirmed-response invoke=7 service-87",
            ),
            (&hex!("a3028300"), "unconfirmed service-3"),
        ]);
    }

    #[test]
    fn prints_the_counts_of_a_service_with_values() {
        assert_mms_summaries(&[
            (
                &hex!("a017020107a412a110a00e3005a0038001413005a003800142"),
                "confirmed-request invoke=7 read variables=2",
            ),
            (
                &hex!("a00c020107a407a105a103800141"),
                "confirmed-request invoke=7 read list",
            ),
            (
                &hex!("a10d020107a408a10680010a850105"),
                "confirmed-response invoke=7 read results=2",
            ),
            (
                &hex!("a111020107a40ca005a103800141a103850105"),
                "confirmed-response invoke=7 read list results=1",
            ),
            (
                &hex!("a016020107a511a0073005a003800141a006850105850106"),
                "confirmed-request invoke=7 write variables=1 values=2",
            ),
            (
                &hex!("a10a020107a5058100800103"),
                "confirmed-response invoke=7 write results=2",
            ),
            (
                &hex!("a30ca00aa103800141a003850105"),
                "unconfirmed informationReport list results=1",
            ),
        ]);
    }

    #[test]
    fn prints_the_counts_of_a_service_for_objects() {
        assert_mms_summaries(&[
            (
                &hex!("a00e020107a109a003800100a1028000"),
                "confirmed-request invoke=7 getNameList",
            ),
            (
                &hex!("a00a020107a605a003800141"),
                "confirmed-request invoke=7 getVariableAccessAttributes",
            ),
            (
                &hex!("a10d020107a608800100a203850110"),
                "confirmed-response invoke=7 getVariableAccessAttributes",
            ),
            (
                &hex!("a018020107ab13800141a00e3005a0038001413005a003800142"),
                "confirmed-request invoke=7 defineNamedVariableList variables=2",
            ),
            (
                &hex!("a008020107ac03800141"),
                "confirmed-request invoke=7 getNamedVariableListAttributes list",
            ),
            (
                &hex!("a111020107ac0c800100a1073005a003800142"),
                "confirmed-response invoke=7 getNamedVariableListAttributes variables=1",
            ),
            (
                &hex!("a010020107ad0b800100a106800141800142"),
                "confirmed-request invoke=7 deleteNamedVariableList names=2",
            ),
            // The scope 3 needs no name.
            (
                &hex!("a008020107ad03800103"),
                "confirmed-request invoke=7 deleteNamedVariableList",
            ),
            (
                &hex!("a10b020107ad06800102810101"),
                "confirmed-response invoke=7 deleteNamedVariableList",
            ),
            (
                &hex!("a317a215a003800141a103800142820140a406800400000001"),
                "unconfirmed eventNotification",
            ),
        ]);
    }

    #[test]
    fn prints_the_count_of_a_name_list() {
        assert_mms_summaries(&[
            (
                &hex!("a10d020107a108a0061a01411a0142"),
                "confirmed-response invoke=7 getNameList names=2 more",
            ),
            (
                &hex!("a110020107a10ba0061a01411a0142810100"),
                "confirmed-response invoke=7 getNameList names=2",
            ),
        ]);
    }

    #[test]
    fn prints_the_values_of_an_initiate_request() {
        assert_mms_summaries(&[
            (
                INITIATE_REQUEST,
                "initiate-request pdu-size=32000 outstanding=20/20 nesting=4",
            ),
            (
                INITIATE_RESPONSE,
                "initiate-response pdu-size=32000 outstanding=20/20 nesting=4",
            ),
            // The PDU does not have the two optional values.
            (
                &hex!("a813810105820106a40b8001018102054082020308"),
                "initiate-request outstanding=5/6",
            ),
        ]);
    }

    #[test]
    fn prints_the_class_and_the_code_of_an_error() {
        assert_mms_summaries(&[
            (
                &hex!("a20a800107a205a003870102"),
                "confirmed-error invoke=7 class=access code=object-non-existent",
            ),
            (
                &hex!("a20a800107a205a003870163"),
                "confirmed-error invoke=7 class=access code=99",
            ),
            (
                &hex!("a70a800107a105a0038a0101"),
                "cancel-error invoke=7 class=cancel code=invoke-id-unknown",
            ),
            (
                &hex!("aa05a003880100"),
                "initiate-error class=initiate code=other",
            ),
            (
                &hex!("ad05a003890101"),
                "conclude-error class=conclude code=further-communication-required",
            ),
        ]);
    }

    #[test]
    fn prints_the_category_and_the_code_of_a_reject() {
        assert_mms_summaries(&[
            (
                &hex!("a406800105810101"),
                "reject invoke=5 category=confirmed-requestPDU code=unrecognized-service",
            ),
            (
                &hex!("a403850100"),
                "reject category=pdu-error code=unknown-pdu-type",
            ),
            (&hex!("a4038501ff"), "reject category=pdu-error code=-1"),
        ]);
    }

    #[test]
    fn prints_the_error_and_the_deviation_of_an_mms_pdu() {
        // An element that is not a PDU, and a request with an unknown field.
        let (errors, mut lines) = decode_mms(&[&hex!("3000"), &hex!("a00702010782008f00")]);
        assert_eq!(errors, 1);
        lines.retain(|line| line.contains(" MMS "));
        assert_eq!(
            lines,
            [
                "3 caller ERROR MMS at offset 0: unknown PDU type",
                "4 caller NOTE MMS at offset 7: unknown field with tag 15 in the MMS PDU",
                "4 caller MMS confirmed-request invoke=7 identify",
            ]
        );
    }

    #[test]
    fn prints_counts_and_no_name() {
        // Each PDU has the text `TEST` in another field.
        let cases: [(&[u8], &str); 14] = [
            (
                REPORT_ACK,
                "unconfirmed informationReport variables=2 results=2",
            ),
            (
                &hex!("a111020107a20c800454455354810142820143"),
                "confirmed-response invoke=7 identify",
            ),
            (
                &hex!("a113020107a10ea0091a04544553541a0142810100"),
                "confirmed-response invoke=7 getNameList names=2",
            ),
            // The domain, and the name to continue after.
            (
                &hex!("a018020107a113a003800100a106810454455354820454455354"),
                "confirmed-request invoke=7 getNameList",
            ),
            (
                &hex!("a013020107ac0ea10c1a04544553541a0454455354"),
                "confirmed-request invoke=7 getNamedVariableListAttributes list",
            ),
            (
                &hex!("a017020107a412a110a10ea10c1a04544553541a0454455354"),
                "confirmed-request invoke=7 read list",
            ),
            (
                &hex!("a10d020107a408a1068a0454455354"),
                "confirmed-response invoke=7 read results=1",
            ),
            (
                &hex!("a015020107a610a00ea10c1a04544553541a0454455354"),
                "confirmed-request invoke=7 getVariableAccessAttributes",
            ),
            (
                &hex!("a11a020107a615800100a210a00ea10c1a04544553541a0454455354"),
                "confirmed-response invoke=7 getVariableAccessAttributes",
            ),
            (
                &hex!("a01c020107ab17a10c1a04544553541a0454455354a0073005a003800141"),
                "confirmed-request invoke=7 defineNamedVariableList variables=1",
            ),
            (
                &hex!("a01e020107ad19800102a10ea10c1a04544553541a0454455354820454455354"),
                "confirmed-request invoke=7 deleteNamedVariableList names=1",
            ),
            (
                &hex!("a322a220a00ea10c1a04544553541a0454455354a103800142820140a406800400000001"),
                "unconfirmed eventNotification",
            ),
            // The description of an error, and a service that the codec does not decode.
            (
                &hex!("a210800107a20ba003870102820454455354"),
                "confirmed-error invoke=7 class=access code=object-non-existent",
            ),
            (
                &hex!("a009020107830454455354"),
                "confirmed-request invoke=7 rename",
            ),
        ];
        let pdus = cases.map(|(pdu, _)| pdu);
        for pdu in pdus {
            assert!(pdu.windows(4).any(|octets| octets == b"TEST"));
        }
        let (errors, mut lines) = decode_mms(&pdus);
        assert_eq!(errors, 0);
        // The second text is the name in hexadecimal.
        for name in ["TEST", "54455354"] {
            assert!(!lines.concat().contains(name));
        }
        lines.retain(|line| line.contains(" MMS "));
        let expected = (3..).zip(cases);
        let expected = expected.map(|(packet, (_, text))| format!("{packet} caller MMS {text}"));
        assert_eq!(lines, expected.collect::<Vec<_>>());
    }

    /// A pipe with no reader, which counts the calls of `write`.
    struct ClosedPipe {
        /// `true` if a buffer in front of the pipe takes the octets, so that only `flush` fails.
        is_buffered: bool,
        writes: usize,
    }

    impl ClosedPipe {
        fn result<T>(value: T, is_ok: bool) -> io::Result<T> {
            is_ok
                .then_some(value)
                .ok_or_else(|| ErrorKind::BrokenPipe.into())
        }
    }

    impl Write for ClosedPipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes = self.writes.saturating_add(1);
            Self::result(buf.len(), self.is_buffered)
        }

        fn flush(&mut self) -> io::Result<()> {
            Self::result((), !self.is_buffered)
        }
    }

    #[test]
    fn a_broken_pipe_stops_the_output() {
        // The first packet gives four lines.
        let file = Talk::new()
            .send(Side::Caller, &dt(DATA))
            .send(Side::Called, &frame(CC))
            .capture
            .file();
        for is_buffered in [false, true] {
            let mut pipe = ClosedPipe {
                is_buffered,
                writes: 0,
            };
            match run(&file[..], &tolerant(), &mut pipe) {
                Err(CaptureError::Output(error)) => {
                    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                }
                other => panic!("not an error of the output: {other:?}"),
            }
            assert_eq!(pipe.writes == 1, !is_buffered);
        }
    }

    proptest! {
        #[test]
        fn no_payload_puts_a_control_character_into_the_output(
            vector in select(vec![CONNECT, ACCEPT, DATA, CR, CC]),
            changes in vec((any::<Index>(), any::<u8>()), 0..4),
            is_strict: bool,
            resync: bool,
            has_syn: bool,
        ) {
            let mut payload = match vector[0] {
                0x11 | 0x09 => frame(vector),
                _ => dt(vector),
            };
            for (index, octet) in changes {
                *index.get_mut(&mut payload) = octet;
            }
            let talk = if has_syn { Talk::new() } else { Talk::without_syn() };
            let talk = talk.send(Side::Caller, &payload).send(Side::Caller, &payload);
            let mode = if is_strict { Mode::Strict } else { Mode::Tolerant };
            let options = DecodeOptions { mode, resync, ..tolerant() };
            let (_, lines) = talk.decode(options);
            let is_printable = |c| (' '..='~').contains(&c);
            prop_assert!(lines.iter().all(|line| line.chars().all(is_printable)));
        }
    }
}
