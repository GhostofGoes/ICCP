// SPDX-License-Identifier: GPL-3.0-or-later

//! Reads the TCP connections of a capture file.
//!
//! [`read_connections`] takes a pcap or pcapng file, also with gzip compression, and gives the
//! payload of each TCP connection on one port, in stream order.
//!
//! The reader uses the TCP segments over IPv4 and IPv6 on Ethernet, with or without VLAN tags. It
//! skips each other packet, each IP fragment, and each packet whose TCP header is not complete in
//! the capture. [`run`](super::decode::run) reports only the packets with another link type. The
//! reader does not examine checksums, because the network card of the sender often writes them
//! after the capture.
//!
//! The file is not trusted. The limits that [`read_connections`] names keep the memory of the
//! reader bounded.

use std::boxed::Box;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::format;
use std::io::{self, ErrorKind, Read};
use std::mem;
use std::net::SocketAddr;
use std::string::{String, ToString};
use std::vec::Vec;

use etherparse::{LaxNetSlice, LaxSlicedPacket, TransportSlice};
use flate2::read::MultiGzDecoder;
use pcap_file::DataLink;
use pcap_file::pcap::{PcapReadError, PcapReader};
use pcap_file::pcapng::blocks::{
    Block, CUSTOM_BLOCK_COPIABLE, CUSTOM_BLOCK_NON_COPIABLE, ENHANCED_PACKET_BLOCK,
    INTERFACE_DESCRIPTION_BLOCK, PACKET_BLOCK, SECTION_HEADER_BLOCK, SIMPLE_PACKET_BLOCK,
    SYSTEMD_JOURNAL_EXPORT_BLOCK,
};
use pcap_file::pcapng::{PcapNgReadError, PcapNgReader, PcapNgState};

use crate::dissect::Side;

/// The limits of the reader, except the one for the octets that wait.
#[derive(Clone, Copy)]
struct ReaderLimits {
    /// The maximum length of the capture data after decompression.
    data_len: u64,
    /// The maximum count of connections. A connection uses more memory than the packet that starts
    /// it.
    connections: usize,
    /// The maximum length of the interface descriptions in one section of a pcapng file.
    ///
    /// `pcap-file` keeps each description, and the options of a description can use ten times their
    /// length in the file.
    interfaces_len: usize,
}

/// The documentation of [`read_connections`] and the texts of the errors give these values.
const LIMITS: ReaderLimits = ReaderLimits {
    data_len: 1 << 30,
    connections: 1 << 16,
    interfaces_len: 1 << 20,
};

/// The maximum count of octets that wait in one direction of a connection: 1 MiB.
const MAX_WAITING_LEN: usize = 1 << 20;

/// The octets that each waiting segment counts in addition to its payload, for the memory that it
/// uses.
const WAITING_COST: usize = 64;

/// The largest distance of a RST from the next octet of its side, in octets: 1 MiB. The reader
/// ignores a RST with a larger one, with the two exceptions that [`read_connections`] names.
const MAX_RESET_DISTANCE: u64 = 1 << 20;

const GZIP_MAGIC: [u8; 2] = [0x1F, 0x8B];
const PCAPNG_MAGIC: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];

/// The start of a pcap file, for the two octet orders and the two resolutions of the time.
const PCAP_MAGICS: [[u8; 4]; 4] = [
    [0xA1, 0xB2, 0xC3, 0xD4],
    [0xD4, 0xC3, 0xB2, 0xA1],
    [0xA1, 0xB2, 0x3C, 0x4D],
    [0x4D, 0x3C, 0xB2, 0xA1],
];

/// The reason why the program cannot read a capture file or write its output.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaptureError {
    /// The input gave an error.
    #[error("cannot read the capture file: {0}")]
    Io(#[source] io::Error),
    /// The data is not a capture that the reader accepts.
    #[error("cannot decode the capture file: {0}")]
    Format(String),
    /// The output gave an error. The reader itself never returns this.
    #[error("cannot write the output: {0}")]
    Output(#[source] io::Error),
    /// The reader could not use the full capture. The text has each reason. Only
    /// [`run`](super::decode::run) returns this, after it wrote the lines of the part that the
    /// reader could use.
    #[error("the output is not complete: {0}")]
    Incomplete(String),
}

/// The payload of one TCP segment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Segment {
    /// The number of the packet in the capture, from 1, as Wireshark shows it.
    pub packet: u32,
    /// The side that sent the segment.
    pub side: Side,
    /// The new octets of the segment. An octet that an earlier segment had is not in it.
    pub payload: Vec<u8>,
    /// The count of octets of this side that are missing before the segment, from the sequence
    /// numbers. Zero means that there is no gap. It is also zero for the first segment of a side
    /// if no SYN or SYN ACK shows where the stream starts. The exception is a capture that cut all
    /// payload of the first packet of the side: the count then has the octets of that packet.
    pub missing: u32,
}

/// The octets of one side that the capture does not hold, after the last segment of that side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MissingEnd {
    /// The number of the first packet that shows the last one of these octets. It can be a packet
    /// of the other side, with an acknowledgment.
    pub packet: u32,
    /// The count of the octets.
    ///
    /// The count comes from the length of a cut packet, from the sequence number of a FIN, or from
    /// an acknowledgment of the other side. A FIN takes one sequence number. If the capture lost
    /// only the FIN of a side, but holds its acknowledgment, the count is therefore 1.
    ///
    /// The reader does not know if an acknowledgment number is plausible, so one wrong number can
    /// give a wrong count. If the capture has the SYN of the caller, an acknowledgment of the
    /// called side counts only after a SYN ACK or payload from it.
    pub count: u64,
}

/// One TCP connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Connection {
    /// The end that sent the SYN, or that received the SYN ACK. If the capture holds neither, the
    /// end that sent the first payload.
    pub caller: SocketAddr,
    /// The other end.
    pub called: SocketAddr,
    /// `true` if the capture holds the SYN of the caller and the SYN ACK of the called side that
    /// answers it. The reader then knows the first octet of each side, and [`Segment::missing`] is
    /// exact from the start.
    ///
    /// If one of the two is not in the capture, the field is `false`. The first segment of a side
    /// can then be in the middle of its stream. The field is also `false` if the reader finds two
    /// different starts for the called side.
    pub starts_at_syn: bool,
    /// The segments of both sides.
    ///
    /// The segments of one side are always in stream order. Between the two sides, the order is the
    /// one of the packets, with one exception: a segment that arrived early waits for the octets
    /// before it. It comes out in one of these places:
    ///
    /// - At the packet that filled the gap, directly after the octets before it.
    /// - At a packet of the other side that acknowledges octets of the segment, before the payload
    ///   of that packet. The other side then has the octets before the segment, so the reader takes
    ///   them for lost and reports the gap. A capture can also record an acknowledgment before its
    ///   data, for example after a merge of two captures. The reader then drops a segment that is
    ///   only late.
    /// - At the packet that brought the waiting octets of its side above 1 MiB. Each waiting
    ///   segment counts as 64 octets more than its payload. Only the segments up to the next gap
    ///   come out, and this repeats while the count is above the limit.
    /// - At the end of the capture. The segments of the two sides that still wait are then merged
    ///   by their packet numbers.
    ///
    /// For a capture with lost or reordered packets, the order between the two sides is therefore
    /// an estimate.
    pub segments: Vec<Segment>,
    /// The octets of the caller that are missing after its last segment, or `None` if the capture
    /// shows none. It is also `None` if the capture has no SYN and no packet with payload of that
    /// side, because the reader then has no place to count from. The same applies if only an
    /// acknowledgment that does not count shows the octets, see [`MissingEnd::count`].
    pub caller_missing_end: Option<MissingEnd>,
    /// The same for the called side.
    pub called_missing_end: Option<MissingEnd>,
}

/// What [`read_capture`] gives.
#[derive(Debug)]
pub(crate) struct Capture {
    pub(crate) connections: Vec<Connection>,
    /// Each reason why the connections do not show the full capture.
    pub(crate) incomplete: Vec<String>,
}

/// Reads a pcap or pcapng stream, also with gzip compression, and returns each TCP connection that
/// uses `port`.
///
/// The segments of a connection are in stream order: no octet is repeated, and a segment that
/// arrives early waits for its turn. The connections have the order of their first packets.
///
/// A connection ends at a RST, or when both sides sent a FIN. The reader ignores a RST with a
/// sequence number that is before the next octet of its side, or more than 1 MiB after it. There
/// are two exceptions, which always count:
///
/// - A RST with the last acknowledgment number of the other side. The other side expects that
///   number. If the capture has the SYN of the caller, the numbers of the called side count from
///   its first SYN ACK or payload. An earlier number can be from an older connection.
/// - A RST from a side with no known octet, for example the answer to a SYN that a server refuses.
///
/// Between two endpoints, a new connection starts at each of these packets:
///
/// - A SYN, except a repeated SYN with the same sequence number before the end of the connection.
///   The repeated SYN also starts a connection if the capture has payload of the called side
///   before it, but no SYN ACK. That payload can be from an older connection.
/// - A SYN ACK that does not acknowledge the SYN of the connection in progress, and each SYN ACK
///   after the end. The capture then does not hold the SYN of the new connection.
/// - After the end, a packet with payload that is not only a repeat of octets of the ended
///   connection, by its sequence numbers. The capture then holds neither the SYN nor the SYN ACK
///   of the new connection. The payload can also be from the ended connection, if it arrived after
///   the end.
///
/// After the end, the reader drops a packet whose payload has only sequence numbers of the ended
/// connection. It takes the packet for a repeat. If the capture lost the handshake of a new
/// connection, octets of the new connection can have such numbers, and the reader drops them too.
///
/// These rules can split one connection. A late SYN ACK for an older SYN does that, and so does a
/// SYN ACK that acknowledges payload of the SYN. [`Connection::starts_at_syn`] is `false` for the
/// later part. A repeated SYN after payload of the called side can also split one. The field is
/// then `false` for the earlier part.
///
/// The reader can join two connections only if the capture lost the end of the first one, or if the
/// reader ignored the RST that ended it. It does so if the capture also lost the SYN and the SYN
/// ACK of the second one, or if both have the same sequence numbers.
///
/// The result does not have a connection with no SYN, no SYN ACK, and no payload, because nothing
/// shows which end is the caller.
///
/// A file that ends in the middle of a packet gives the connections up to that point. A damaged
/// length that points after the end of the file has the same effect. The function does not report
/// this, and it does not report a packet with a link type other than Ethernet. The function
/// [`run`](super::decode::run) reports both. A file that is cut exactly between two packets has no
/// sign of the cut, so nothing reports it.
///
/// The function returns each payload, so it holds the capture in memory. For a large capture, it
/// uses at most about three times the length of the capture data (a measured factor of 2.9). The
/// limit of 1 GiB for that data bounds this part. Each connection also adds up to about 1 KB, so a
/// capture of many short connections has a larger factor. The limit on connections bounds that
/// part.
///
/// # Errors
///
/// - [`CaptureError::Io`] if `input` gives an error.
/// - [`CaptureError::Format`] if the data is not a capture, if it is damaged, or if it is over a
///   limit of the reader: 1 GiB for the capture data after decompression, 65,536 connections,
///   8 MB for one packet, and 1 MiB for the interface descriptions in one section of a pcapng file.
///
/// For a capture over the limit of the data or of the connections, filter it by address first. Then
/// read each part. A split by time also works, but a connection that continues in a later part has
/// no start there.
pub fn read_connections(input: impl Read, port: u16) -> Result<Vec<Connection>, CaptureError> {
    read_with_limits(input, port, LIMITS)
}

fn read_with_limits(
    input: impl Read,
    port: u16,
    limits: ReaderLimits,
) -> Result<Vec<Connection>, CaptureError> {
    match read_flows(input, port, limits)? {
        (_, Some(Stop::Damage(message))) => Err(CaptureError::Format(message)),
        (flows, _) => Ok(flows.into_connections()),
    }
}

/// Reads a capture like [`read_connections`], and also gives each reason for an incomplete result.
///
/// The end of the file in the middle of a record is such a reason, and so is a record that is not
/// valid. The result then has the connections up to that point. Packets with a link type other than
/// Ethernet are the third reason.
///
/// # Errors
///
/// The errors of [`read_connections`], except the one for damage after the start of the file.
pub(crate) fn read_capture(input: impl Read, port: u16) -> Result<Capture, CaptureError> {
    let (flows, stop) = read_flows(input, port, LIMITS)?;
    let mut incomplete = Vec::new();
    incomplete.extend(stop.map(|stop| match stop {
        Stop::Cut(reason) => format!("{reason}, after packet {}", flows.packet),
        Stop::Damage(message) => message,
    }));
    if flows.other_links > 0 {
        let count = flows.other_links;
        incomplete.push(format!(
            "{count} packets have a link type other than Ethernet"
        ));
    }
    Ok(Capture {
        connections: flows.into_connections(),
        incomplete,
    })
}

/// Why the reader stopped before the end of the capture.
enum Stop {
    /// The file ends too early.
    Cut(&'static str),
    /// The data is damaged. The text is the one of the error.
    Damage(String),
}

fn read_flows(
    mut input: impl Read,
    port: u16,
    limits: ReaderLimits,
) -> Result<(Flows, Option<Stop>), CaptureError> {
    let start = read_start(&mut input, 2).map_err(data_error)?;
    let input = start.chain(input);
    let input: Box<dyn Read + '_> = if start == GZIP_MAGIC {
        Box::new(MultiGzDecoder::new(input))
    } else {
        Box::new(input)
    };
    let mut data = Limited {
        input,
        left: limits.data_len,
    };
    let magic = read_start(&mut data, 4).map_err(data_error)?;
    let data = magic.chain(data);
    let mut flows = Flows::new(port, limits.connections);
    let stop = if magic == PCAPNG_MAGIC {
        read_pcapng(data, &mut flows, limits.interfaces_len)?
    } else if PCAP_MAGICS.iter().any(|pcap| magic == pcap) {
        read_pcap(data, &mut flows)?
    } else {
        return Err(CaptureError::Format(
            "it does not start like a pcap or pcapng file".into(),
        ));
    };
    Ok((flows, stop))
}

/// Reads up to `len` octets.
fn read_start(input: &mut impl Read, len: u64) -> io::Result<Vec<u8>> {
    let mut start = Vec::new();
    input.take(len).read_to_end(&mut start)?;
    Ok(start)
}

/// The error of [`Limited`].
#[derive(Debug, thiserror::Error)]
#[error("more than 1 GiB of capture data (filter the capture by address, and decode each part)")]
struct DataLimit;

/// Gives an error for more than `left` octets.
struct Limited<R> {
    input: R,
    left: u64,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = loop {
            match self.input.read(buf) {
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                result => break result?,
            }
        };
        let left = self.left.checked_sub(count as u64);
        self.left = left.ok_or_else(|| io::Error::new(ErrorKind::InvalidData, DataLimit))?;
        Ok(count)
    }
}

/// Converts an error of the decompressed data. The decoder of gzip and [`Limited`] use these kinds
/// for bad data.
fn data_error(error: io::Error) -> CaptureError {
    match error.kind() {
        ErrorKind::InvalidData | ErrorKind::InvalidInput | ErrorKind::UnexpectedEof => {
            CaptureError::Format(error.to_string())
        }
        _ => CaptureError::Io(error),
    }
}

/// Returns the text for an error of the pcap or pcapng format, with its causes.
fn format_message(error: &dyn Error, packet: u32) -> String {
    let mut message = format!("{error}");
    let mut source = error.source();
    while let Some(cause) = source {
        message = format!("{message}: {cause}");
        source = cause.source();
    }
    format!("after packet {packet}: {message}")
}

/// Converts an error in the header of the file.
fn header_error(error: &dyn Error) -> CaptureError {
    CaptureError::Format(format_message(error, 0))
}

fn is_end(error: &io::Error) -> bool {
    error.kind() == ErrorKind::UnexpectedEof
}

/// Finds the reason for an error of the data after the header of the file. `rest` is the data that
/// the reader of the format did not take.
///
/// The end of the file is not an error of the input, and damaged data is not one either. The
/// readers of the formats give the same error for the end of the file and for a packet that is
/// longer than their buffer, and then `rest` has more data.
fn stop_reason(error: io::Error, mut rest: impl Read, packet: u32) -> Result<Stop, CaptureError> {
    let error = if is_end(&error) {
        match read_start(&mut rest, 1) {
            Ok(octets) if octets.is_empty() => {
                return Ok(Stop::Cut("the file ends in the middle of a record"));
            }
            Ok(_) => {
                return Ok(Stop::Damage(format!(
                    "after packet {packet}: a packet or a block is longer than 8 MB"
                )));
            }
            // Only the decoder of gzip gives this kind, for a file that ends too early.
            Err(error) if is_end(&error) => {
                return Ok(Stop::Cut("the compressed data is not complete"));
            }
            Err(error) => error,
        }
    } else {
        error
    };
    let is_limit = matches!(error.get_ref(), Some(source) if source.is::<DataLimit>());
    match data_error(error) {
        CaptureError::Format(message) if !is_limit => Ok(Stop::Damage(message)),
        error => Err(error),
    }
}

/// Reads the packets of a pcap file. The result is `None` at the end of the file.
fn read_pcap(data: impl Read, flows: &mut Flows) -> Result<Option<Stop>, CaptureError> {
    let mut reader = PcapReader::new(data).map_err(|error| match error {
        PcapReadError::Io(error) => data_error(error),
        PcapReadError::Validation(error) => header_error(&error),
    })?;
    let link = reader.header().datalink;
    let error = loop {
        match reader.next_raw_packet() {
            Some(Ok(packet)) => flows.add(Some(link), &packet.data, packet.orig_len)?,
            Some(Err(error)) => break error,
            None => return Ok(None),
        }
    };
    let stop = match error {
        PcapReadError::Io(error) => stop_reason(error, reader.into_inner(), flows.packet)?,
        PcapReadError::Validation(error) => Stop::Damage(format_message(&error, flows.packet)),
    };
    Ok(Some(stop))
}

/// Reads the packets of a pcapng file. The result is `None` at the end of the file.
fn read_pcapng(
    data: impl Read,
    flows: &mut Flows,
    max_interfaces_len: usize,
) -> Result<Option<Stop>, CaptureError> {
    let mut reader = PcapNgReader::new(data).map_err(|error| match error {
        PcapNgReadError::Io(error) => data_error(error),
        error => header_error(&error),
    })?;
    let mut interfaces_len = 0_usize;
    let error = loop {
        let (block, state) = match reader.next_raw_block() {
            Some(Ok(block)) => block,
            Some(Err(error)) => break error,
            None => return Ok(None),
        };
        match block.type_ {
            SECTION_HEADER_BLOCK => interfaces_len = 0,
            INTERFACE_DESCRIPTION_BLOCK => {
                interfaces_len = interfaces_len.saturating_add(block.body.len());
                if interfaces_len > max_interfaces_len {
                    return Err(CaptureError::Format(
                        "more than 1 MiB of interface descriptions".into(),
                    ));
                }
            }
            ENHANCED_PACKET_BLOCK | SIMPLE_PACKET_BLOCK | PACKET_BLOCK => {
                match block.try_into_block(state) {
                    Ok(block) => add_block(block, state, flows)?,
                    Err(error) => {
                        return Ok(Some(Stop::Damage(format_message(&error, flows.packet))));
                    }
                }
            }
            // Wireshark gives these records a number too.
            SYSTEMD_JOURNAL_EXPORT_BLOCK | CUSTOM_BLOCK_COPIABLE | CUSTOM_BLOCK_NON_COPIABLE => {
                flows.add(None, &[], 0)?;
            }
            _ => {}
        }
    };
    let stop = match error {
        PcapNgReadError::Io(error) => stop_reason(error, reader.into_inner(), flows.packet)?,
        error => Stop::Damage(format_message(&error, flows.packet)),
    };
    Ok(Some(stop))
}

/// Adds the packet of a pcapng block.
fn add_block(block: Block<'_>, state: &PcapNgState, flows: &mut Flows) -> Result<(), CaptureError> {
    let (interface, frame, len) = match block {
        Block::EnhancedPacket(p) => (p.interface_id, p.data, p.original_len),
        Block::Packet(p) => (p.interface_id.into(), p.data, p.original_len),
        Block::SimplePacket(p) => (0, p.data, p.original_len),
        _ => return Ok(()),
    };
    let interface = usize::try_from(interface)
        .ok()
        .and_then(|index| state.interfaces().get(index));
    flows.add(interface.map(|interface| interface.linktype), &frame, len)
}

/// The fields of a TCP segment that the reader uses.
struct Tcp<'a> {
    source: SocketAddr,
    destination: SocketAddr,
    /// The sequence number of the first payload octet.
    seq: u32,
    syn: bool,
    /// The acknowledgment number, if the segment has one.
    ack: Option<u32>,
    fin: bool,
    rst: bool,
    /// The payload octets that the capture holds.
    payload: &'a [u8],
    /// The count of payload octets after them that the capture does not hold.
    cut: usize,
}

impl<'a> Tcp<'a> {
    /// Finds the TCP segment in an Ethernet frame. `original_len` is the length of the frame on
    /// the network.
    fn parse(frame: &'a [u8], original_len: u32) -> Option<Self> {
        let packet = LaxSlicedPacket::from_ethernet(frame).ok()?;
        // The parser gives no transport header for an IP fragment.
        let TransportSlice::Tcp(tcp) = packet.transport? else {
            return None;
        };
        // The length of the IP payload in the IP header, and the captured part of it.
        let (source, destination, len, captured) = match packet.net? {
            LaxNetSlice::Ipv4(ip) => {
                let header = ip.header();
                let len = usize::from(header.total_len());
                // Zero is not an error: a sender leaves the length to its network card.
                let len = match len.checked_sub(header.slice().len()) {
                    None if len > 0 => return None,
                    len => len.unwrap_or(0),
                };
                let auth = ip.extensions().auth.map_or(0, |auth| auth.slice().len());
                (
                    header.source_addr().into(),
                    header.destination_addr().into(),
                    len,
                    auth.saturating_add(ip.payload().payload.len()),
                )
            }
            LaxNetSlice::Ipv6(ip) => {
                let header = ip.header();
                let extensions = ip.extensions().slice().len();
                (
                    header.source_addr().into(),
                    header.destination_addr().into(),
                    usize::from(header.payload_length()),
                    extensions.saturating_add(ip.payload().payload.len()),
                )
            }
            LaxNetSlice::Arp(_) => return None,
        };
        // The capture record has the length of a packet with no length in its IP header.
        let cut = if len == 0 {
            let original_len = usize::try_from(original_len).unwrap_or(usize::MAX);
            original_len.saturating_sub(frame.len())
        } else {
            len.saturating_sub(captured)
        };
        // The data of a RST is a message about the RST, and not a part of the stream.
        let (payload, cut) = if tcp.rst() {
            (&[][..], 0)
        } else {
            (tcp.payload(), cut)
        };
        Some(Self {
            source: SocketAddr::new(source, tcp.source_port()),
            destination: SocketAddr::new(destination, tcp.destination_port()),
            seq: tcp.sequence_number().wrapping_add(tcp.syn().into()),
            syn: tcp.syn() && !tcp.rst(),
            ack: tcp.ack().then(|| tcp.acknowledgment_number()),
            fin: tcp.fin() && !tcp.rst(),
            rst: tcp.rst(),
            payload,
            cut,
        })
    }

    /// Returns the length of the payload on the network.
    fn payload_len(&self) -> u64 {
        (self.payload.len() as u64).saturating_add(self.cut as u64)
    }

    fn has_payload(&self) -> bool {
        self.payload_len() > 0
    }
}

/// The connections that use one port.
struct Flows {
    port: u16,
    max_connections: usize,
    /// The number of the last packet.
    packet: u32,
    /// The count of packets with a known link type other than Ethernet.
    other_links: u32,
    all: Vec<Flow>,
    /// The position in `all` of the last connection of each pair of endpoints.
    last: HashMap<(SocketAddr, SocketAddr), usize>,
}

impl Flows {
    fn new(port: u16, max_connections: usize) -> Self {
        Self {
            port,
            max_connections,
            packet: 0,
            other_links: 0,
            all: Vec::new(),
            last: HashMap::new(),
        }
    }

    /// Adds the next packet of the capture. The link type is `None` if it is not known.
    /// `original_len` is the length of the packet on the network.
    fn add(
        &mut self,
        link: Option<DataLink>,
        frame: &[u8],
        original_len: u32,
    ) -> Result<(), CaptureError> {
        self.packet = self.packet.saturating_add(1);
        if link != Some(DataLink::ETHERNET) {
            self.other_links = self.other_links.saturating_add(link.is_some().into());
            return Ok(());
        }
        let Some(tcp) = Tcp::parse(frame, original_len) else {
            return Ok(());
        };
        let (source, destination) = (tcp.source, tcp.destination);
        if source.port() != self.port && destination.port() != self.port {
            return Ok(());
        }
        let pair = (source.min(destination), source.max(destination));
        let last = self.last.get(&pair).copied().filter(|&index| {
            let flow = self.all.get(index);
            flow.is_some_and(|flow| flow.contains(&tcp))
        });
        let index = if let Some(index) = last {
            index
        } else {
            let index = self.all.len();
            if index >= self.max_connections {
                return Err(CaptureError::Format(
                    "more than 65,536 connections \
                     (filter the capture by address, and decode each part)"
                        .into(),
                ));
            }
            self.all.push(Flow::new(&tcp));
            self.last.insert(pair, index);
            index
        };
        if let Some(flow) = self.all.get_mut(index) {
            flow.add(self.packet, &tcp);
        }
        Ok(())
    }

    fn into_connections(self) -> Vec<Connection> {
        let flows = self.all.into_iter();
        flows.filter_map(Flow::into_connection).collect()
    }
}

/// A connection with the state of its two streams.
struct Flow {
    connection: Connection,
    /// The sequence number of the first octet of the caller, from its SYN or from the SYN ACK that
    /// answers it.
    call: Option<u32>,
    /// `false` if the direction of the connection is not known yet.
    has_caller: bool,
    has_reset: bool,
    caller: Stream,
    called: Stream,
}

impl Flow {
    /// Makes a connection from its first segment.
    fn new(tcp: &Tcp<'_>) -> Self {
        // The source of a SYN is the caller, and the source of a SYN ACK is the called side.
        let (ends, call) = match tcp.ack {
            Some(ack) if tcp.syn => ((tcp.destination, tcp.source), Some(ack)),
            _ => ((tcp.source, tcp.destination), tcp.syn.then_some(tcp.seq)),
        };
        Self {
            connection: Connection {
                caller: ends.0,
                called: ends.1,
                starts_at_syn: false,
                segments: Vec::new(),
                caller_missing_end: None,
                called_missing_end: None,
            },
            call,
            has_caller: call.is_some(),
            has_reset: false,
            caller: Stream::new(Side::Caller, call),
            called: Stream::new(Side::Called, None),
        }
    }

    /// Returns `false` if the segment starts a new connection between the same endpoints.
    fn contains(&self, tcp: &Tcp<'_>) -> bool {
        if !tcp.syn {
            let stream = if tcp.source == self.connection.caller {
                &self.caller
            } else {
                &self.called
            };
            return !self.has_ended() || !tcp.has_payload() || stream.is_repeat(tcp);
        }
        // The first octet of the caller comes after its SYN, and the SYN ACK acknowledges the SYN.
        let (caller, call) = match tcp.ack {
            None => (tcp.source, tcp.seq),
            Some(ack) => (tcp.destination, ack),
        };
        // Payload of the called side before its SYN ACK can be from an older connection. The
        // repeated SYN then starts the new one.
        if tcp.ack.is_none() && self.called.next.is_some() && self.called.is_first_exact.is_none() {
            return false;
        }
        !self.has_ended() && self.call == Some(call) && self.connection.caller == caller
    }

    fn has_ended(&self) -> bool {
        self.has_reset || (self.caller.has_fin && self.called.has_fin)
    }

    /// Adds the next segment. A connection does not change after its end.
    fn add(&mut self, packet: u32, tcp: &Tcp<'_>) {
        if self.has_ended() {
            return;
        }
        let connection = &mut self.connection;
        if !self.has_caller && tcp.has_payload() {
            // The two streams have no octet yet. Only a FIN and an acknowledgment can have changed
            // them.
            if tcp.source != connection.caller {
                mem::swap(&mut connection.caller, &mut connection.called);
                mem::swap(&mut self.caller.has_fin, &mut self.called.has_fin);
                mem::swap(&mut self.caller.acknowledged, &mut self.called.acknowledged);
            }
            self.has_caller = true;
        }
        let (stream, other) = if tcp.source == connection.caller {
            (&mut self.caller, &mut self.called)
        } else {
            (&mut self.called, &mut self.caller)
        };
        if tcp.rst {
            if !stream.accepts_reset(tcp.seq) {
                return;
            }
            self.has_reset = true;
        }
        if let Some(ack) = tcp.ack {
            // Before the called side answers the SYN, its number can be from an older connection.
            let is_answer = stream.side == Side::Caller || stream.next.is_some();
            let is_current = is_answer || other.is_first_exact.is_none();
            if is_current {
                other.count_acknowledged(ack, packet);
            }
            // The caller can also refuse the answer itself, with a RST at the number of the answer.
            if is_current || tcp.syn || tcp.has_payload() {
                other.acknowledged = Some(ack);
            }
            other.acknowledge(ack, &mut connection.segments);
        }
        stream.add(packet, tcp, &mut connection.segments);
    }

    fn into_connection(mut self) -> Option<Connection> {
        let mut connection = self.connection;
        connection.starts_at_syn = self.caller.has_known_start() && self.called.has_known_start();
        let mut waiting = Vec::new();
        self.caller.release(u64::MAX, &mut waiting);
        let mut answers = Vec::new();
        self.called.release(u64::MAX, &mut answers);
        let mut answers = answers.into_iter().peekable();
        for segment in waiting {
            while let Some(answer) = answers.next_if(|answer| answer.packet < segment.packet) {
                connection.segments.push(answer);
            }
            connection.segments.push(segment);
        }
        connection.segments.extend(answers);
        connection.caller_missing_end = self.caller.missing_end();
        connection.called_missing_end = self.called.missing_end();
        self.has_caller.then_some(connection)
    }
}

/// The octets of one side of a connection.
///
/// A position is the count of octets from the start of the stream, plus a constant. Its low 32 bits
/// are the sequence number.
struct Stream {
    side: Side,
    /// The sequence number of the first octet, as far as the reader knows.
    first: Option<u32>,
    /// `Some(true)` if each SYN or SYN ACK of this side agrees with `first`. `None` if there is
    /// none.
    is_first_exact: Option<bool>,
    has_fin: bool,
    /// The position after the last octet of the last segment. `None` if the capture has no octet
    /// and no SYN yet.
    next: Option<u64>,
    /// The position after the last octet that was sent in order. The capture did not hold the
    /// octets between `next` and this position until now, and no segment waits for them.
    sent: u64,
    /// The position after the last payload octet that a packet of either side shows, and the first
    /// packet that shows it.
    end: (u64, u32),
    /// The last acknowledgment number of the other side. After the SYN of the caller, the numbers
    /// of the called side count only from its first SYN ACK or payload.
    acknowledged: Option<u32>,
    /// The ranges of positions that the packets had, also the octets that the capture cut. Each
    /// range has its start and its end, and there is a gap between two ranges.
    ranges: BTreeMap<u64, u64>,
    /// The parts that arrived early, by their position and their packet.
    waiting: BTreeMap<(u64, u32), Part>,
    /// The sum of [`Part::cost`] for the parts in `waiting`.
    waiting_len: usize,
}

/// The part of a stream that one TCP segment has.
struct Part {
    payload: Vec<u8>,
    cut: usize,
    fin: bool,
}

impl Part {
    fn cost(&self) -> usize {
        self.payload.len().saturating_add(WAITING_COST)
    }
}

impl Stream {
    const fn new(side: Side, first: Option<u32>) -> Self {
        Self {
            side,
            first,
            is_first_exact: None,
            has_fin: false,
            next: None,
            sent: 0,
            end: (0, 0),
            acknowledged: None,
            ranges: BTreeMap::new(),
            waiting: BTreeMap::new(),
            waiting_len: 0,
        }
    }

    fn has_known_start(&self) -> bool {
        self.is_first_exact == Some(true)
    }

    /// Returns the position of a sequence number, which is less than 2 GiB from the last octet.
    fn position(&self, seq: u32) -> u64 {
        let distance = seq.wrapping_sub((self.sent & 0xFFFF_FFFF) as u32);
        self.sent.wrapping_add_signed(distance.cast_signed().into())
    }

    /// Returns `true` if a RST of this side with this sequence number ends the connection. An
    /// endpoint ignores a RST that is not in its window (RFC 5961), so another one says nothing.
    /// The window starts at the acknowledgment number of the endpoint.
    fn accepts_reset(&self, seq: u32) -> bool {
        let distance = self.position(seq).checked_sub(self.sent);
        self.next.is_none()
            || self.acknowledged == Some(seq)
            || distance.is_some_and(|distance| distance <= MAX_RESET_DISTANCE)
    }

    /// Returns the octets that are missing after the last segment, if nothing waits.
    fn missing_end(&self) -> Option<MissingEnd> {
        let (end, packet) = self.end;
        let count = end.checked_sub(self.next?).filter(|&count| count > 0)?;
        Some(MissingEnd { packet, count })
    }

    /// Returns `true` if earlier packets had each payload octet of the segment.
    fn is_repeat(&self, tcp: &Tcp<'_>) -> bool {
        let start = self.position(tcp.seq);
        let range = self.ranges.range(..=start).next_back();
        range.is_some_and(|(_, &end)| end >= start.saturating_add(tcp.payload_len()))
    }

    /// Adds a range of positions, and joins it with the ranges that it touches.
    fn add_range(&mut self, mut start: u64, mut end: u64) {
        while let Some((&other_start, &other_end)) = self.ranges.range(..=end).next_back()
            && other_end >= start
        {
            self.ranges.remove(&other_start);
            start = start.min(other_start);
            end = end.max(other_end);
        }
        self.ranges.insert(start, end);
    }

    fn add(&mut self, packet: u32, tcp: &Tcp<'_>, segments: &mut Vec<Segment>) {
        // If a side has a FIN but no payload before its first SYN ACK, the reader takes the FIN for
        // one of an older connection.
        let is_start = tcp.syn && self.next.is_none();
        self.has_fin = tcp.fin || (self.has_fin && !is_start);
        // The start of a stream does not come from a segment with no octets, because the sequence
        // number of a keep-alive segment is an old one.
        let is_fin = tcp.fin && self.next.is_some();
        if !(tcp.syn || is_fin || tcp.has_payload()) {
            return;
        }
        let first = *self.first.get_or_insert(tcp.seq);
        if tcp.syn {
            let is_exact = self.is_first_exact.unwrap_or(true) && first == tcp.seq;
            self.is_first_exact = Some(is_exact);
        }
        // The constant keeps the position of an old segment above zero.
        let next = *self.next.get_or_insert((1 << 32) | u64::from(first));
        self.sent = self.sent.max(next);
        let position = self.position(tcp.seq);
        let end = position.saturating_add(tcp.payload_len());
        if end > self.end.0 {
            self.end = (end, packet);
        } else if tcp.fin && self.end.0 == end.saturating_add(1) {
            // An acknowledgment that came before this FIN also counts it.
            self.end.0 = end;
        }
        if tcp.has_payload() {
            self.add_range(position, end);
        }
        let part = Part {
            payload: tcp.payload.to_vec(),
            cut: tcp.cut,
            fin: tcp.fin,
        };
        if position <= self.sent {
            self.take(position, packet, part, segments);
            self.release(0, segments);
            return;
        }
        self.waiting_len = self.waiting_len.saturating_add(part.cost());
        self.waiting.insert((position, packet), part);
        while self.waiting_len > MAX_WAITING_LEN
            && let Some((&(start, _), _)) = self.waiting.first_key_value()
        {
            self.release(start.saturating_add(1), segments);
        }
    }

    /// Uses an acknowledgment number of the other side, which has each octet before that number.
    fn acknowledge(&mut self, ack: u32, segments: &mut Vec<Segment>) {
        self.release(self.position(ack), segments);
    }

    /// Uses the same number for the count of the octets that are missing at the end.
    fn count_acknowledged(&mut self, ack: u32, packet: u32) {
        let position = self.position(ack);
        // After a FIN, the number can also count the FIN.
        if self.next.is_some() && !self.has_fin && position > self.end.0 {
            self.end = (position, packet);
        }
    }

    /// Releases each part that starts before `end`, and then each part that follows with no gap.
    fn release(&mut self, end: u64, segments: &mut Vec<Segment>) {
        while let Some(entry) = self.waiting.first_entry() {
            let (position, packet) = *entry.key();
            if position >= end && position > self.sent {
                break;
            }
            let part = entry.remove();
            self.waiting_len = self.waiting_len.saturating_sub(part.cost());
            self.take(position, packet, part, segments);
        }
    }

    /// Adds the new octets of a part to the stream.
    fn take(&mut self, position: u64, packet: u32, part: Part, segments: &mut Vec<Segment>) {
        let next = self.next.unwrap_or(position);
        let start = position.max(next);
        let captured_end = position.saturating_add(part.payload.len() as u64);
        let old = usize::try_from(start.saturating_sub(position)).unwrap_or(usize::MAX);
        let payload = match old {
            0 => part.payload,
            _ => part.payload.get(old..).unwrap_or_default().to_vec(),
        };
        if !payload.is_empty() {
            segments.push(Segment {
                packet,
                side: self.side,
                payload,
                missing: u32::try_from(start.saturating_sub(next)).unwrap_or(u32::MAX),
            });
            self.next = Some(captured_end);
        }
        let end = captured_end.saturating_add(part.cut as u64);
        let after_fin = end.saturating_add(part.fin.into());
        if self.next == Some(end) {
            self.next = Some(after_fin);
        }
        self.sent = self.sent.max(after_fin);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::ops::Range;
    use std::slice;
    use std::time::Duration;

    use etherparse::{PacketBuilder, TcpHeader};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use pcap_file::Endianness;
    use pcap_file::pcap::{PcapHeader, PcapTsResolution, PcapWriter, RawPcapPacket};
    use pcap_file::pcapng::blocks::enhanced_packet::{EnhancedPacketBlock, EnhancedPacketOption};
    use pcap_file::pcapng::blocks::interface_description::{
        InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
    };
    use pcap_file::pcapng::blocks::packet::PacketBlock;
    use pcap_file::pcapng::blocks::simple_packet::SimplePacketBlock;
    use pcap_file::pcapng::{PcapNgWriter, RawBlock};
    use proptest::collection::vec;
    use proptest::prelude::*;
    use proptest::sample::select;

    use super::*;
    use crate::cli::decode::{DecodeOptions, run};
    use crate::testdata::{CC, CR};

    const PORT: u16 = 102;

    /// The length of an Ethernet, an IPv4, and a TCP header with no options.
    const HEADERS_LEN: usize = 14 + 20 + 20;

    type End = ([u8; 4], u16);

    const CLIENT: End = ([192, 0, 2, 1], 50_000);
    const OTHER_CLIENT: End = ([192, 0, 2, 1], 50_001);
    const SERVER: End = ([192, 0, 2, 2], PORT);

    /// Returns an Ethernet frame with a TCP segment. The flags are the letters `S`, `A`, `F`, `R`.
    fn frame(from: End, to: End, seq: u32, flags: &str, payload: &[u8]) -> Vec<u8> {
        let mut header = TcpHeader::new(from.1, to.1, seq, 1_024);
        header.syn = flags.contains('S');
        header.ack = flags.contains('A');
        header.fin = flags.contains('F');
        header.rst = flags.contains('R');
        let builder = PacketBuilder::ethernet2([2; 6], [4; 6])
            .ipv4(from.0, to.0, 64)
            .tcp_header(header);
        let mut frame = vec![0; builder.size(payload.len())];
        builder.write_to_slice(&mut frame, payload).unwrap();
        frame
    }

    /// A SYN of the client with the sequence number 99, so that its stream starts at 100.
    fn syn() -> Vec<u8> {
        frame(CLIENT, SERVER, 99, "S", b"")
    }

    /// The answer to [`syn`]. The stream of the server starts at 500.
    fn syn_ack() -> Vec<u8> {
        syn_ack_with(499, 100)
    }

    /// A SYN ACK of the server with this sequence number and this acknowledgment number.
    fn syn_ack_with(seq: u32, ack: u32) -> Vec<u8> {
        with_ack(ack, frame(SERVER, CLIENT, seq, "SA", b""))
    }

    /// Sets the acknowledgment number of a frame. The other frames have the number zero, which
    /// acknowledges no octet of these streams.
    fn with_ack(ack: u32, mut frame: Vec<u8>) -> Vec<u8> {
        frame[14 + 20 + 8..14 + 20 + 12].clone_from_slice(&ack.to_be_bytes());
        frame
    }

    fn from_client(seq: u32, payload: &[u8]) -> Vec<u8> {
        frame(CLIENT, SERVER, seq, "A", payload)
    }

    fn from_server(seq: u32, payload: &[u8]) -> Vec<u8> {
        frame(SERVER, CLIENT, seq, "A", payload)
    }

    /// Writes a pcap file. Each packet has the count of octets that the capture holds of its frame.
    fn pcap_with(header: PcapHeader, packets: &[(&Vec<u8>, usize)]) -> Vec<u8> {
        let mut writer = PcapWriter::with_header(Vec::new(), header).unwrap();
        for &(frame, captured) in packets {
            let packet = RawPcapPacket {
                ts_sec: 0,
                ts_frac: 0,
                incl_len: u32::try_from(captured).unwrap(),
                orig_len: u32::try_from(frame.len()).unwrap(),
                data: frame[..captured].into(),
            };
            writer.write_raw_packet(&packet).unwrap();
        }
        writer.into_inner()
    }

    fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
        let packets: Vec<_> = frames.iter().map(|frame| (frame, frame.len())).collect();
        pcap_with(PcapHeader::default(), &packets)
    }

    fn enhanced_packet(frame: &[u8]) -> EnhancedPacketBlock<'_> {
        EnhancedPacketBlock {
            original_len: u32::try_from(frame.len()).unwrap(),
            data: frame.into(),
            ..EnhancedPacketBlock::default()
        }
    }

    fn pcapng(endianness: Endianness, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut writer = PcapNgWriter::with_endianness(Vec::new(), endianness).unwrap();
        let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 0);
        writer.write_pcapng_block(interface).unwrap();
        for frame in frames {
            writer.write_pcapng_block(enhanced_packet(frame)).unwrap();
        }
        writer.into_inner()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn connections(frames: &[Vec<u8>]) -> Vec<Connection> {
        read_connections(&pcap(frames)[..], PORT).unwrap()
    }

    /// Reads a capture with one connection.
    fn connection(frames: &[Vec<u8>]) -> Connection {
        let connections = connections(frames);
        assert_eq!(connections.len(), 1);
        connections[0].clone()
    }

    /// Returns the packet, the side, the count of missing octets, and the payload of each segment.
    fn segments(connection: &Connection) -> Vec<(u32, Side, u32, &[u8])> {
        let segments = connection.segments.iter();
        segments
            .map(|s| (s.packet, s.side, s.missing, &s.payload[..]))
            .collect()
    }

    fn address(end: End) -> SocketAddr {
        end.into()
    }

    fn format_error(input: &[u8]) -> String {
        match read_connections(input, PORT) {
            Err(CaptureError::Format(message)) => message,
            other => panic!("not a format error: {other:?}"),
        }
    }

    #[test]
    fn returns_segments_in_stream_order() {
        let frames = [
            syn(),
            from_client(100, b"one"),
            from_client(106, b"three"),
            from_client(103, b"two"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (2, Side::Caller, 0, &b"one"[..]),
                (4, Side::Caller, 0, b"two"),
                (3, Side::Caller, 0, b"three"),
            ]
        );
    }

    #[test]
    fn drops_a_repeated_segment() {
        let one = from_client(100, b"one");
        let frames = [syn(), one.clone(), one, from_client(103, b"two")];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (2, Side::Caller, 0, &b"one"[..]),
                (4, Side::Caller, 0, b"two"),
            ]
        );
    }

    #[test]
    fn drops_a_repeated_segment_that_waits() {
        let three = from_client(106, b"three");
        let frames = [
            syn(),
            from_client(100, b"one"),
            three.clone(),
            three,
            from_client(103, b"two"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (2, Side::Caller, 0, &b"one"[..]),
                (5, Side::Caller, 0, b"two"),
                (3, Side::Caller, 0, b"three"),
            ]
        );
    }

    #[test]
    fn a_partly_repeated_segment_adds_its_new_octets() {
        let frames = [
            syn(),
            from_client(100, b"abcd"),
            from_client(102, b"cdef"),
            // A segment that waits, and then one that fills the gap and repeats a part of it.
            from_client(108, b"ij"),
            from_client(106, b"ghi"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (2, Side::Caller, 0, &b"abcd"[..]),
                (3, Side::Caller, 0, b"ef"),
                (5, Side::Caller, 0, b"ghi"),
                (4, Side::Caller, 0, b"j"),
            ]
        );
    }

    #[test]
    fn marks_a_gap() {
        // The capture does not hold the four octets from 103 to 106, or the two at 112.
        let frames = [
            syn(),
            from_client(100, b"one"),
            from_client(107, b"three"),
            from_client(114, b"five"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (2, Side::Caller, 0, &b"one"[..]),
                (3, Side::Caller, 4, b"three"),
                (4, Side::Caller, 2, b"five"),
            ]
        );
    }

    #[test]
    fn marks_a_gap_at_the_start_of_each_side() {
        let frames = [
            syn(),
            syn_ack(),
            from_client(105, b"later"),
            from_server(501, b"answer"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (3, Side::Caller, 5, &b"later"[..]),
                (4, Side::Called, 1, b"answer"),
            ]
        );
    }

    #[test]
    fn a_segment_with_no_fill_comes_out_at_the_end_of_the_capture() {
        let frames = [
            syn(),
            syn_ack(),
            from_client(110, b"early"),
            from_server(500, b"one"),
            from_server(503, b"two"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (4, Side::Called, 0, &b"one"[..]),
                (5, Side::Called, 0, b"two"),
                (3, Side::Caller, 10, b"early"),
            ]
        );
    }

    #[test]
    fn at_the_end_of_the_capture_the_two_sides_have_the_order_of_the_packets() {
        let late = from_server(510, b"b");
        let frames = [
            syn(),
            syn_ack(),
            late.clone(),
            from_client(110, b"a"),
            from_client(111, b"c"),
            from_server(511, b"d"),
            from_client(112, b"e"),
            // This packet waits too, but it has no new octet, so its number has no effect.
            late,
            from_server(512, b"f"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (3, Side::Called, 10, &b"b"[..]),
                (4, Side::Caller, 10, b"a"),
                (5, Side::Caller, 0, b"c"),
                (6, Side::Called, 0, b"d"),
                (7, Side::Caller, 0, b"e"),
                (9, Side::Called, 0, b"f"),
            ]
        );
    }

    #[test]
    fn at_the_end_of_the_capture_each_side_keeps_its_stream_order() {
        let frames = [
            syn(),
            syn_ack(),
            from_client(111, b"second"),
            from_server(510, b"b"),
            from_client(110, b"1"),
            from_server(511, b"d"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (4, Side::Called, 10, &b"b"[..]),
                (5, Side::Caller, 10, b"1"),
                (3, Side::Caller, 0, b"second"),
                (6, Side::Called, 0, b"d"),
            ]
        );
    }

    /// Returns the packet and the count of missing octets of each segment.
    fn order(frames: &[Vec<u8>]) -> Vec<(u32, u32)> {
        let segments = connection(frames).segments;
        segments.iter().map(|s| (s.packet, s.missing)).collect()
    }

    #[test]
    fn segments_wait_up_to_1_mib_for_a_gap() {
        const LEN: u32 = 1 << 15;
        let block = vec![0xAB; 1 << 15];
        // The octet 101 waits for the octet 100. It does not count after that.
        let mut frames = vec![
            syn(),
            syn_ack(),
            from_client(101, b"b"),
            from_client(100, b"a"),
        ];
        // The octet 102 is missing. The packets 5 to 36 wait. With 64 octets for each of them, they
        // have 1 MiB.
        frames.extend((0..31).map(|i| from_client(103 + i * LEN, &block)));
        let last = block.len() - 32 * 64;
        frames.push(from_client(103 + 31 * LEN, &block[..last]));
        frames.push(from_server(500, b"one"));
        assert_eq!(order(&frames)[..4], [(4, 0), (3, 0), (37, 0), (5, 1)]);

        // One more octet is above the limit.
        let end = 103 + 32 * LEN - 32 * 64;
        frames.push(from_client(end, b"x"));
        frames.push(from_server(503, b"two"));
        // The octet 102 comes too late, because the gap is already reported.
        frames.push(from_client(102, b"z"));
        frames.push(from_client(end + 1, b"y"));
        let mut expected = vec![(4, 0), (3, 0), (37, 0), (5, 1)];
        expected.extend((6..=36).map(|packet| (packet, 0)));
        expected.extend([(38, 0), (39, 0), (41, 0)]);
        assert_eq!(order(&frames), expected);
    }

    #[test]
    fn above_the_limit_the_segments_after_a_later_gap_wait() {
        const LEN: u32 = 1 << 15;
        let block = vec![0xAB; 1 << 15];
        let blocks = |start: u32, count: u32| {
            let block = &block;
            (0..count).map(move |i| from_client(start + i * LEN, block))
        };
        // The capture lost the octet 100. The two later gaps have one octet each, and their octets
        // arrive after the count is above the limit.
        let second = 101 + 16 * LEN;
        let third = second + 1 + 15 * LEN;
        let mut frames = vec![syn(), syn_ack()];
        frames.extend(blocks(101, 16));
        frames.extend(blocks(second + 1, 15));
        frames.extend(blocks(third + 1, 1));
        frames.push(from_client(second, b"x"));
        frames.push(from_client(third, b"y"));
        let mut expected = vec![(3, 1)];
        expected.extend((4..=18).map(|packet| (packet, 0)));
        expected.push((35, 0));
        expected.extend((19..=33).map(|packet| (packet, 0)));
        expected.extend([(36, 0), (34, 0)]);
        assert_eq!(order(&frames), expected);
    }

    #[test]
    fn above_the_limit_more_than_one_gap_can_end() {
        const LEN: u32 = 1 << 15;
        let block = vec![0xAB; 1 << 15];
        // The octets 100 and 102 are missing. The octet 101 is not enough for the limit.
        let mut frames = vec![syn(), syn_ack(), from_client(101, b"b")];
        frames.extend((0..32).map(|i| from_client(103 + i * LEN, &block)));
        frames.push(from_server(500, b"one"));
        let mut expected = vec![(3, 1), (4, 1)];
        expected.extend((5..=35).map(|packet| (packet, 0)));
        expected.push((36, 0));
        assert_eq!(order(&frames), expected);
    }

    #[test]
    fn a_waiting_segment_with_no_captured_octet_counts_too() {
        // The octet 100 is missing. The capture holds no payload octet of the packets after it.
        let read = |count: u32| {
            let mut frames = vec![syn(), syn_ack()];
            frames.extend((0..count).map(|i| from_client(101 + i, b"x")));
            let mut packets: Vec<_> = frames.iter().map(|f| (f, HEADERS_LEN)).collect();
            let end = from_client(101 + count, b"end");
            let answer = from_server(500, b"answer");
            packets.extend([(&end, end.len()), (&answer, answer.len())]);
            let file = pcap_with(PcapHeader::default(), &packets);
            let connections = read_connections(&file[..], PORT).unwrap();
            let segments = connections[0].segments.iter();
            segments.map(|s| (s.side, s.missing)).collect::<Vec<_>>()
        };
        // Each packet counts as 64 octets, so 16,384 of them are 1 MiB.
        let count = 16_382;
        assert_eq!(read(count), [(Side::Called, 0), (Side::Caller, count + 1)]);
        let count = 16_384;
        assert_eq!(read(count), [(Side::Caller, count + 1), (Side::Called, 0)]);
    }

    #[test]
    fn an_acknowledgment_confirms_a_gap() {
        let frames = [
            syn(),
            syn_ack(),
            from_client(100, b"a"),
            // The capture lost the three octets before this one.
            from_client(104, b"b"),
            with_ack(101, from_server(500, b"one")),
            from_client(105, b"c"),
            with_ack(106, from_server(503, b"")),
            with_ack(106, from_server(503, b"two")),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (3, Side::Caller, 0, &b"a"[..]),
                (5, Side::Called, 0, b"one"),
                (4, Side::Caller, 3, b"b"),
                (6, Side::Caller, 0, b"c"),
                (8, Side::Called, 0, b"two"),
            ]
        );
    }

    #[test]
    fn an_acknowledgment_in_a_packet_with_payload_comes_before_the_payload() {
        let frames = [
            syn(),
            syn_ack(),
            from_client(104, b"b"),
            // It follows the segment before it, so it does not need its own acknowledgment.
            from_client(105, b"c"),
            with_ack(105, from_server(500, b"one")),
            // The other direction.
            from_server(505, b"two"),
            with_ack(506, from_client(106, b"d")),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (3, Side::Caller, 4, &b"b"[..]),
                (4, Side::Caller, 0, b"c"),
                (5, Side::Called, 0, b"one"),
                (6, Side::Called, 2, b"two"),
                (7, Side::Caller, 0, b"d"),
            ]
        );
    }

    #[test]
    fn an_acknowledgment_of_the_octets_before_a_segment_does_not_release_it() {
        let frames = [
            syn(),
            syn_ack(),
            from_client(104, b"b"),
            from_client(110, b"later"),
            with_ack(104, from_server(500, b"")),
            from_client(100, b"fill"),
            with_ack(105, from_server(500, b"one")),
            with_ack(111, from_server(503, b"two")),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (6, Side::Caller, 0, &b"fill"[..]),
                (3, Side::Caller, 0, b"b"),
                (7, Side::Called, 0, b"one"),
                (4, Side::Caller, 5, b"later"),
                (8, Side::Called, 0, b"two"),
            ]
        );
    }

    #[test]
    fn an_acknowledgment_number_wraps_at_32_bits() {
        let frames = [
            frame(CLIENT, SERVER, u32::MAX - 3, "S", b""),
            syn_ack_with(499, u32::MAX - 2),
            from_client(3, b"g"),
            with_ack(4, from_server(500, b"one")),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (3, Side::Caller, 6, &b"g"[..]),
                (4, Side::Called, 0, b"one"),
            ]
        );
    }

    #[test]
    fn the_segments_of_the_two_sides_have_the_order_of_the_packets() {
        let frames = [
            syn(),
            syn_ack(),
            from_client(100, b"a"),
            from_server(500, b"b"),
            from_client(101, b"c"),
            from_server(501, b"d"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (3, Side::Caller, 0, &b"a"[..]),
                (4, Side::Called, 0, b"b"),
                (5, Side::Caller, 0, b"c"),
                (6, Side::Called, 0, b"d"),
            ]
        );
    }

    #[test]
    fn a_segment_that_waited_comes_out_after_the_one_that_fills_the_gap() {
        let frames = [
            syn(),
            syn_ack(),
            from_client(101, b"second"),
            from_server(500, b"b"),
            from_client(100, b"1"),
            from_server(501, b"d"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (4, Side::Called, 0, &b"b"[..]),
                (5, Side::Caller, 0, b"1"),
                (3, Side::Caller, 0, b"second"),
                (6, Side::Called, 0, b"d"),
            ]
        );
    }

    #[test]
    fn separates_two_connections() {
        let frames = [
            // The first packet of a connection gives its place, also if it has no payload.
            frame(OTHER_CLIENT, SERVER, 7, "A", b""),
            syn(),
            from_client(100, b"one"),
            frame(OTHER_CLIENT, SERVER, 7, "A", b"other"),
            from_client(103, b"two"),
        ];
        let connections = connections(&frames);
        let ends: Vec<_> = connections.iter().map(|c| (c.caller, c.called)).collect();
        assert_eq!(
            ends,
            [
                (address(OTHER_CLIENT), address(SERVER)),
                (address(CLIENT), address(SERVER)),
            ]
        );
        assert_eq!(
            segments(&connections[0]),
            [(4, Side::Caller, 0, &b"other"[..])]
        );
        assert_eq!(
            segments(&connections[1]),
            [
                (3, Side::Caller, 0, &b"one"[..]),
                (5, Side::Caller, 0, b"two"),
            ]
        );
    }

    #[test]
    fn separates_two_clients_of_a_server_with_the_smallest_address() {
        let server = ([192, 0, 2, 1], PORT);
        let clients = [2, 3].map(|host| ([192, 0, 2, host], 50_000));
        let connections = connections(&[
            frame(clients[0], server, 100, "A", b"one"),
            frame(clients[1], server, 700, "A", b"other"),
            frame(clients[0], server, 103, "A", b"two"),
        ]);
        let ends: Vec<_> = connections.iter().map(|c| (c.caller, c.called)).collect();
        assert_eq!(ends, clients.map(|c| (address(c), address(server))));
        assert_eq!(
            segments(&connections[0]),
            [
                (1, Side::Caller, 0, &b"one"[..]),
                (3, Side::Caller, 0, b"two"),
            ]
        );
        assert_eq!(
            segments(&connections[1]),
            [(2, Side::Caller, 0, &b"other"[..])]
        );
    }

    #[test]
    fn a_second_syn_starts_a_second_connection() {
        let second = frame(CLIENT, SERVER, 7_999, "S", b"");
        // The other end sends this one, so it does not repeat the SYN before it.
        let from_the_other_end = frame(SERVER, CLIENT, 7_999, "S", b"");
        let frames = [
            syn(),
            from_client(100, b"one"),
            second,
            from_client(8_000, b"two"),
            from_the_other_end,
            from_server(8_000, b"three"),
        ];
        let connections = connections(&frames);
        assert_eq!(connections.len(), 3);
        assert_eq!(
            segments(&connections[0]),
            [(2, Side::Caller, 0, &b"one"[..])]
        );
        assert_eq!(
            segments(&connections[1]),
            [(4, Side::Caller, 0, &b"two"[..])]
        );
        assert_eq!(connections[2].caller, address(SERVER));
        assert_eq!(
            segments(&connections[2]),
            [(6, Side::Caller, 0, &b"three"[..])]
        );
    }

    #[test]
    fn a_repeated_syn_starts_no_connection() {
        let frames = [
            syn(),
            syn(),
            syn_ack(),
            from_client(100, b"one"),
            // A copy that arrives late.
            syn(),
            from_client(103, b"two"),
        ];
        let connection = connection(&frames);
        assert!(connection.starts_at_syn);
        assert_eq!(
            segments(&connection),
            [
                (4, Side::Caller, 0, &b"one"[..]),
                (6, Side::Caller, 0, b"two"),
            ]
        );
    }

    /// Reads a connection, then the packets that end it, and then a connection with the same ends
    /// and the same sequence numbers.
    fn check_end(end: &[Vec<u8>]) {
        let first = [
            syn(),
            syn_ack(),
            from_client(100, b"one"),
            from_server(500, b"answer"),
        ];
        let second = [
            syn(),
            syn_ack(),
            from_client(100, b"second"),
            from_server(500, b"another answer"),
        ];
        let connections = connections(&[&first[..], end, &second].concat());
        assert_eq!(connections.len(), 2);
        assert!(connections.iter().all(|c| c.starts_at_syn));
        assert_eq!(
            segments(&connections[0]),
            [
                (3, Side::Caller, 0, &b"one"[..]),
                (4, Side::Called, 0, b"answer"),
            ]
        );
        let payloads = connections[1].segments.iter();
        let payloads: Vec<_> = payloads.map(|s| (s.missing, &s.payload[..])).collect();
        assert_eq!(payloads, [(0, &b"second"[..]), (0, b"another answer")]);
    }

    #[test]
    fn a_reset_ends_a_connection() {
        check_end(&[frame(CLIENT, SERVER, 103, "R", b"")]);
        check_end(&[frame(SERVER, CLIENT, 506, "RA", b"")]);
    }

    #[test]
    fn a_reset_far_from_the_next_octet_does_not_end_a_connection() {
        const MIB: u32 = 1 << 20;
        // The next octet of the client is the one at 103, and the one of the server is at 500.
        for (from, to, next) in [(CLIENT, SERVER, 103_u32), (SERVER, CLIENT, 500)] {
            for (seq, ends) in [
                (next - 1, false),
                (next, true),
                (next + MIB, true),
                (next + MIB + 1, false),
                (next.wrapping_sub(1 << 31), false),
            ] {
                let frames = [
                    syn(),
                    syn_ack(),
                    from_client(100, b"one"),
                    frame(from, to, seq, "R", b""),
                    from_client(103, b"two"),
                ];
                let connections = connections(&frames);
                let counts: Vec<_> = connections.iter().map(|c| c.segments.len()).collect();
                let expected = if ends { vec![1, 1] } else { vec![2] };
                assert_eq!(counts, expected, "{seq}");
            }
        }
    }

    #[test]
    fn the_next_octet_for_a_reset_comes_after_the_octets_that_the_capture_cuts() {
        let one = from_client(100, b"one");
        let reset = |seq| frame(CLIENT, SERVER, seq, "R", b"");
        for (seq, count) in [(102, 1), (103, 2)] {
            let (reset, two) = (reset(seq), from_client(103, b"two"));
            let packets = [
                (&syn(), HEADERS_LEN),
                (&one, HEADERS_LEN + 1),
                (&reset, HEADERS_LEN),
                (&two, HEADERS_LEN + 3),
            ];
            let file = pcap_with(PcapHeader::default(), &packets);
            assert_eq!(read_connections(&file[..], PORT).unwrap().len(), count);
        }
    }

    #[test]
    fn a_reset_that_does_not_count_has_no_effect() {
        // The two segments of the client wait for the octets before them. A RST that counts would
        // confirm the gap, and its acknowledgment number is above each octet of the client.
        let frames = |reset| {
            [
                syn(),
                syn_ack(),
                from_client(104, b"b"),
                with_ack(9_000, frame(SERVER, CLIENT, reset, "RA", b"")),
                from_server(500, b"one"),
                from_client(100, b"fill"),
            ]
        };
        let connection = connection(&frames(499));
        assert_eq!(
            segments(&connection),
            [
                (5, Side::Called, 0, &b"one"[..]),
                (6, Side::Caller, 0, b"fill"),
                (3, Side::Caller, 0, b"b"),
            ]
        );
        assert_eq!(connection.caller_missing_end, None);
        let missing = MissingEnd {
            packet: 4,
            count: 8_895,
        };
        let ended = connections(&frames(500));
        assert_eq!(ended[0].caller_missing_end, Some(missing));
        assert_eq!(segments(&ended[0]), [(3, Side::Caller, 4, &b"b"[..])]);
    }

    #[test]
    fn a_reset_of_a_side_with_no_known_octet_ends_a_connection() {
        // The server refuses the first SYN, and the client sends it again. A refusal has the
        // sequence number 0. The reader accepts each number, because it knows no octet of the
        // server.
        for seq in [0, 3_000_000_000] {
            let refusal = with_ack(100, frame(SERVER, CLIENT, seq, "RA", b""));
            let frames = [syn(), refusal, syn(), syn_ack(), from_client(100, b"one")];
            let connections = connections(&frames);
            assert_eq!(connections.len(), 2, "{seq}");
            assert!(!connections[0].starts_at_syn && connections[1].starts_at_syn);
            assert_eq!(segments(&connections[0]), []);
            assert_eq!(connections[1].segments.len(), 1);
        }
    }

    /// Returns the result of the `decode` command for a capture, and its lines.
    fn decoded(frames: &[Vec<u8>]) -> (u32, String) {
        let mut out = Vec::new();
        let errors = run(&pcap(frames)[..], &DecodeOptions::default(), &mut out).unwrap();
        (errors, String::from_utf8(out).unwrap())
    }

    /// Returns a TPKT frame with this TPDU.
    fn tpkt(tpdu: &[u8]) -> Vec<u8> {
        let len = u8::try_from(tpdu.len()).unwrap().checked_add(4).unwrap();
        [&[3, 0, 0, len], tpdu].concat()
    }

    #[test]
    fn a_reset_at_the_last_acknowledgment_number_ends_a_connection() {
        let (request, confirm) = (tpkt(CR), tpkt(CC));
        assert_eq!((request.len(), confirm.len()), (22, 14));
        let first = [
            syn(),
            syn_ack(),
            from_client(100, &request),
            with_ack(122, from_server(500, &confirm)),
            frame(CLIENT, SERVER, 122, "FA", b""),
            // This data crosses the FIN, so it does not acknowledge it. The client has closed its
            // end, and it answers with a RST at the number that the server expects.
            with_ack(122, from_server(514, &confirm)),
        ];
        let reset = |seq| frame(CLIENT, SERVER, seq, "R", b"");
        // A later connection, with no SYN and no SYN ACK. One has lower sequence numbers, and one
        // has higher ones.
        for start in [10, 9_000] {
            let later = [0, 22, 44].map(|i| from_client(start + i, &request));
            let frames = [&first[..], &[reset(122)], &later].concat();
            let connections = connections(&frames);
            assert_eq!(connections.len(), 2, "{start}");
            assert!(!connections[1].starts_at_syn);
            let (errors, text) = decoded(&frames);
            assert_eq!((errors, text.lines().count()), (1, 4), "{text}");
            let last = text.lines().last().unwrap();
            assert!(last.starts_with("8 192.0.2.1:50000 > 192.0.2.2:102 LOST "));
        }
        // An older acknowledgment number does not count, and neither does a number far away.
        for seq in [100, 121, 124 + (1 << 20)] {
            let frames = [&first[..], &[reset(seq), from_client(9_000, b"x")]].concat();
            assert_eq!(connections(&frames).len(), 1, "{seq}");
        }
        // The number also counts if it comes before the packet that shows which end is the caller.
        let frames = [
            with_ack(100, from_server(500, b"")),
            from_client(100, b"one"),
            reset(100),
            from_client(9_000, b"x"),
        ];
        assert_eq!(connections(&frames).len(), 2);
        // With no SYN, the number also counts if the called side has no known octet.
        let frames = [
            from_client(100, b"one"),
            with_ack(101, from_server(500, b"")),
            reset(101),
            from_client(9_000, b"x"),
        ];
        assert_eq!(connections(&frames).len(), 2);
        // The number of the first SYN ACK counts.
        let frames = [
            syn(),
            syn_ack(),
            from_client(100, b"one"),
            reset(100),
            from_client(9_000, b"x"),
        ];
        assert_eq!(connections(&frames).len(), 2);
        // The last number counts, and not the largest one.
        let frames = [
            syn(),
            syn_ack(),
            with_ack(1_500_000_000, from_server(500, b"")),
            with_ack(100, from_server(500, b"")),
            reset(1_500_000_000),
            from_client(100, b"one"),
        ];
        assert_eq!(connection(&frames).segments.len(), 1);
    }

    #[test]
    fn a_fin_before_the_syn_ack_is_from_an_older_connection() {
        const OLD: u32 = 1_500_000_000;
        let start = [
            syn(),
            with_ack(OLD, frame(SERVER, CLIENT, 7_000, "FA", b"")),
            frame(CLIENT, SERVER, OLD, "R", b""),
            syn(),
            syn_ack(),
            from_client(100, &tpkt(CR)),
            frame(CLIENT, SERVER, 122, "FA", b""),
        ];
        // The FIN of the client does not end the connection, because the server sent no FIN in it.
        let frames = [&start[..], &[from_server(500, &tpkt(CC))]].concat();
        check_cr_and_cc(&frames);
    }

    #[test]
    fn a_reset_for_the_payload_of_an_older_connection_ends_a_connection() {
        // The server sends data of the older connection, and the reader takes it for data of the
        // new one. The RST and the repeated SYN then start a connection with no old data.
        const OLD: u32 = 1_500_000_000;
        let frames = [
            syn(),
            with_ack(OLD, from_server(7_000, b"old")),
            frame(CLIENT, SERVER, OLD, "R", b""),
            syn(),
            syn_ack(),
            from_client(100, &tpkt(CR)),
            with_ack(122, from_server(500, &tpkt(CC))),
        ];
        let connections = connections(&frames);
        assert_eq!(connections.len(), 2);
        assert!(!connections[0].starts_at_syn && connections[1].starts_at_syn);
        let (errors, text) = decoded(&frames);
        assert_eq!((errors, text.lines().count()), (1, 3), "{text}");
        assert!(text.lines().next().unwrap().starts_with("2 "));
        let mut lines = text.lines().skip(1);
        assert!(lines.all(|line| line.contains(" COTP C")), "{text}");
    }

    /// A SYN, then an answer from a server that still has an older connection with the same ends,
    /// and then the RST of the client at the old acknowledgment number. The client continues to
    /// wait for the SYN ACK (RFC 9293, section 3.10.7.3).
    fn refused_answer(old: u32) -> [Vec<u8>; 3] {
        [
            syn(),
            with_ack(old, from_server(7_000, b"")),
            frame(CLIENT, SERVER, old, "R", b""),
        ]
    }

    /// Asserts that the packets are one connection, and that the `decode` command prints only its
    /// CR and its CC.
    fn check_cr_and_cc(frames: &[Vec<u8>]) {
        let (errors, text) = decoded(frames);
        assert_eq!((errors, text.lines().count()), (0, 2), "{text}");
        assert!(text.lines().all(|line| line.contains(" COTP C")), "{text}");
        assert!(connection(frames).starts_at_syn);
    }

    #[test]
    fn a_reset_for_an_older_connection_does_not_end_the_new_one() {
        let talk = [
            from_client(100, &tpkt(CR)),
            with_ack(122, from_server(500, &tpkt(CC))),
        ];
        // The old number is after the one of the SYN, or before it.
        for old in [1_500_000_000, 4_000_000_000] {
            let [syn, answer, reset] = refused_answer(old);
            let start = [syn.clone(), answer.clone(), reset.clone(), syn_ack()];
            check_cr_and_cc(&[&start[..], &talk].concat());
            let start = [syn, answer, syn_ack(), reset];
            check_cr_and_cc(&[&start[..], &talk].concat());
        }
    }

    #[test]
    fn a_repeated_syn_after_a_reset_for_an_older_connection_starts_no_connection() {
        for old in [1_500_000_000, 4_000_000_000] {
            let talk = [
                syn(),
                syn_ack(),
                from_client(100, &tpkt(CR)),
                with_ack(122, from_server(500, &tpkt(CC))),
            ];
            check_cr_and_cc(&[&refused_answer(old)[..], &talk].concat());
        }
    }

    #[test]
    fn a_repeated_syn_after_payload_of_an_older_connection_starts_a_connection() {
        // The payload was on its way when the RST ended the older connection. The client answers it
        // with a second RST, which the capture lost or has after the repeated SYN.
        for old in [1_500_000_000, 4_000_000_000] {
            let payload = with_ack(old, from_server(7_000, &tpkt(CC)));
            let start = [&refused_answer(old)[..], &[payload, syn()]].concat();
            let talk = [
                syn_ack(),
                from_client(100, &tpkt(CR)),
                with_ack(122, from_server(500, &tpkt(CC))),
            ];
            let reset = frame(CLIENT, SERVER, old, "R", b"");
            for late in [&[][..], &[reset]] {
                let frames = [&start[..], late, &talk].concat();
                let (errors, text) = decoded(&frames);
                assert_eq!((errors, text.lines().count()), (1, 3), "{text}");
                let lines: Vec<_> = text.lines().collect();
                assert!(lines[0].starts_with("4 192.0.2.2:102 > 192.0.2.1:50000 LOST "));
                assert!(lines[1].contains(" COTP CR"), "{text}");
                assert!(lines[2].contains(" COTP CC"), "{text}");
                let connections = connections(&frames);
                assert_eq!(connections.len(), 2);
                assert!(!connections[0].starts_at_syn && connections[1].starts_at_syn);
            }
        }
    }

    #[test]
    fn a_fin_before_the_first_payload_belongs_to_its_sender() {
        // With no SYN and no SYN ACK, the client is the caller, because it sends the first payload.
        let frames = [
            frame(SERVER, CLIENT, 500, "FA", b""),
            from_client(100, b"one"),
            frame(CLIENT, SERVER, 103, "FA", b""),
            from_client(9_000, b"new"),
        ];
        let connections = connections(&frames);
        assert_eq!(connections.len(), 2);
        assert_eq!(
            segments(&connections[0]),
            [(2, Side::Caller, 0, &b"one"[..])]
        );
        assert_eq!(
            segments(&connections[1]),
            [(4, Side::Caller, 0, &b"new"[..])]
        );
        // A second FIN of the server does not end the connection.
        let frames = [&frames[..1], &frames[..2], &[from_client(103, b"two")]].concat();
        assert_eq!(connection(&frames).segments.len(), 2);
    }

    #[test]
    fn a_fin_of_both_sides_ends_a_connection() {
        let from_client = frame(CLIENT, SERVER, 103, "FA", b"");
        let from_server = frame(SERVER, CLIENT, 506, "FA", b"");
        check_end(&[from_client.clone(), from_server.clone()]);
        check_end(&[from_server, from_client]);
    }

    #[test]
    fn a_fin_of_one_side_does_not_end_a_connection() {
        let cases = [
            (
                frame(CLIENT, SERVER, 100, "FA", b"one"),
                from_server(500, b"answer"),
            ),
            (
                frame(SERVER, CLIENT, 500, "FA", b"answer"),
                from_client(100, b"one"),
            ),
        ];
        for (fin, other) in cases {
            // A repeated FIN of the same side, and a late copy of the SYN.
            let frames = [syn(), syn_ack(), fin.clone(), fin, syn(), other];
            assert_eq!(order(&frames), [(3, 0), (6, 0)]);
        }
    }

    /// A connection with no end. The octets from 106 to 109 of the client are missing.
    fn open_connection() -> Vec<Vec<u8>> {
        vec![
            syn(),
            syn_ack(),
            from_client(100, b"one"),
            // A repeat of one octet.
            from_client(101, b"n"),
            from_client(103, b"two"),
            from_client(110, b"later"),
            from_server(500, b"answer"),
        ]
    }

    /// The FINs that end the [`open_connection`].
    fn two_fins() -> Vec<Vec<u8>> {
        vec![
            frame(CLIENT, SERVER, 115, "FA", b""),
            frame(SERVER, CLIENT, 506, "FA", b""),
        ]
    }

    #[test]
    fn a_syn_ack_after_the_end_starts_a_connection() {
        // It has the same numbers as the first one.
        let end = frame(CLIENT, SERVER, 100, "R", b"");
        let answer = from_server(500, b"answer");
        let connections = connections(&[syn(), syn_ack(), end, syn_ack(), answer]);
        assert_eq!(connections.len(), 2);
        assert!(connections[0].starts_at_syn && !connections[1].starts_at_syn);
        assert_eq!(segments(&connections[0]), []);
        assert_eq!(connections[1].called, address(SERVER));
        assert_eq!(
            segments(&connections[1]),
            [(5, Side::Called, 0, &b"answer"[..])]
        );
    }

    #[test]
    fn new_payload_after_the_end_starts_a_connection() {
        let reset = |from, to, seq| frame(from, to, seq, "R", b"");
        let ends = [
            vec![reset(CLIENT, SERVER, 115)],
            vec![reset(SERVER, CLIENT, 506)],
            two_fins(),
        ];
        let new = [
            // The same first octet as in the first connection, and then more octets.
            from_client(100, b"another one"),
            from_client(115, b"x"),
            from_client(7_000, b"x"),
            from_server(500, b"another answer"),
            // The capture did not hold this octet, so it is not a repeat.
            from_client(106, b"x"),
            from_client(110, b"later and more"),
            // The octets before and after the gap are repeats, but the ones in the gap are not.
            from_client(100, b"onetwo....later"),
        ];
        for end in &ends {
            let first = [open_connection(), end.clone()].concat();
            let expected = connection(&first);
            for packet in &new {
                let frames = [&first[..], slice::from_ref(packet)].concat();
                let connections = connections(&frames);
                assert_eq!(connections.len(), 2);
                assert_eq!(connections[0], expected);
                assert!(!connections[1].starts_at_syn);
                let segments = &connections[1].segments;
                assert_eq!((segments.len(), segments[0].missing), (1, 0));
                assert_eq!(segments[0].payload, packet[HEADERS_LEN..]);
            }
        }
    }

    #[test]
    fn a_repeat_after_the_end_adds_nothing() {
        let first = [open_connection(), two_fins()].concat();
        let expected = connection(&first);
        let repeats = [
            // No payload, also with other numbers.
            from_client(116, b""),
            with_ack(9_000, from_server(7_000, b"")),
            frame(CLIENT, SERVER, 7_000, "RA", b""),
            from_client(100, b"one"),
            // A part of two packets.
            from_client(101, b"netw"),
            // A segment that waited until the end.
            from_client(110, b"later"),
            from_client(111, b"ate"),
            frame(SERVER, CLIENT, 500, "FA", b"answer"),
        ];
        let frames = [&first[..], &repeats].concat();
        assert_eq!(connection(&frames), expected);
    }

    #[test]
    fn a_copy_of_a_cut_packet_after_the_end_adds_nothing() {
        let one = from_client(100, b"one");
        let end = frame(CLIENT, SERVER, 103, "R", b"");
        let packets = [
            (&syn(), HEADERS_LEN),
            (&one, HEADERS_LEN + 1),
            (&end, HEADERS_LEN),
            (&one, HEADERS_LEN + 3),
        ];
        let file = pcap_with(PcapHeader::default(), &packets);
        let connections = read_connections(&file[..], PORT).unwrap();
        assert_eq!(connections.len(), 1);
        assert_eq!(segments(&connections[0]), [(2, Side::Caller, 0, &b"o"[..])]);
    }

    #[test]
    fn a_syn_ack_for_another_syn_starts_a_connection() {
        let answer = syn_ack_with(899, 8_000);
        let frames = [
            syn(),
            syn_ack(),
            from_client(100, b"one"),
            answer.clone(),
            // A repeated SYN ACK starts no connection.
            answer,
            // The SYN ACK also gives the first octet of the caller.
            from_client(8_002, b"two"),
            from_server(900, b"answer"),
        ];
        let connections = connections(&frames);
        assert_eq!(connections.len(), 2);
        assert!(connections[0].starts_at_syn && !connections[1].starts_at_syn);
        assert_eq!(
            segments(&connections[0]),
            [(3, Side::Caller, 0, &b"one"[..])]
        );
        assert_eq!(connections[1].caller, address(CLIENT));
        assert_eq!(
            segments(&connections[1]),
            [
                (7, Side::Called, 0, &b"answer"[..]),
                (6, Side::Caller, 2, b"two"),
            ]
        );
    }

    #[test]
    fn a_syn_ack_of_the_caller_starts_a_connection() {
        let from_the_caller = with_ack(100, frame(CLIENT, SERVER, 99, "SA", b""));
        let connections = connections(&[syn(), from_the_caller]);
        assert_eq!(connections.len(), 2);
        assert_eq!(connections[1].called, address(CLIENT));
        assert!(!connections[1].starts_at_syn);
    }

    #[test]
    fn a_syn_can_come_after_its_syn_ack() {
        let frames = [
            syn_ack(),
            syn(),
            from_client(100, b"one"),
            from_server(500, b"answer"),
        ];
        let connection = connection(&frames);
        assert!(connection.starts_at_syn);
        assert_eq!(connection.caller, address(CLIENT));
        assert_eq!(connection.segments.len(), 2);
    }

    #[test]
    fn a_sequence_number_wraps_at_32_bits() {
        let frames = [
            frame(CLIENT, SERVER, u32::MAX - 3, "S", b""),
            from_client(u32::MAX - 2, b"abc"),
            // It starts after the wrap, and the next one contains the wrap.
            from_client(3, b"g"),
            from_client(0, b"def"),
            from_client(u32::MAX, b"cdef"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (2, Side::Caller, 0, &b"abc"[..]),
                (4, Side::Caller, 0, b"def"),
                (3, Side::Caller, 0, b"g"),
            ]
        );
    }

    #[test]
    fn a_syn_and_a_fin_take_one_sequence_number() {
        let frames = [
            frame(CLIENT, SERVER, 99, "S", b"early"),
            frame(CLIENT, SERVER, 105, "FA", b"last"),
            // Not a correct stream. It shows that the FIN has the number 109.
            from_client(110, b"x"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [
                (1, Side::Caller, 0, &b"early"[..]),
                (2, Side::Caller, 0, b"last"),
                (3, Side::Caller, 0, b"x"),
            ]
        );
    }

    #[test]
    fn a_fin_with_no_payload_does_not_give_the_start_of_a_stream() {
        let frames = [
            frame(CLIENT, SERVER, 103, "FA", b""),
            from_client(100, b"one"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [(2, Side::Caller, 0, &b"one"[..])]
        );
    }

    #[test]
    fn the_data_of_a_reset_is_not_in_the_stream() {
        let frames = [
            syn(),
            from_client(100, b"one"),
            frame(CLIENT, SERVER, 103, "R", b"reason"),
        ];
        assert_eq!(
            segments(&connection(&frames)),
            [(2, Side::Caller, 0, &b"one"[..])]
        );
    }

    #[test]
    fn a_connection_with_no_payload_has_no_segments() {
        // The SYN or the SYN ACK shows which end is the caller.
        for start in [syn(), syn_ack()] {
            let connection = connection(&[start, from_client(100, b"")]);
            assert_eq!(connection.caller, address(CLIENT));
            assert_eq!(segments(&connection), []);
        }
        // Without them and with no payload, no end is the caller.
        assert_eq!(connections(&[from_client(100, b"")]), []);
    }

    #[test]
    fn the_caller_sends_the_syn() {
        let connection = connection(&[syn(), from_server(500, b"answer")]);
        assert_eq!(connection.caller, address(CLIENT));
        assert_eq!(connection.called, address(SERVER));
        assert_eq!(connection.segments[0].side, Side::Called);
    }

    #[test]
    fn starts_at_syn_needs_the_syn_and_the_syn_ack() {
        let one = from_client(100, b"one");
        let answer = from_server(500, b"answer");
        let starts = |frames: &[&Vec<u8>]| {
            let frames: Vec<_> = frames.iter().copied().cloned().collect();
            connection(&frames).starts_at_syn
        };
        assert!(starts(&[&syn(), &syn_ack(), &one, &answer]));
        assert!(!starts(&[&syn(), &one, &answer]));
        assert!(!starts(&[&syn_ack(), &one, &answer]));
        assert!(!starts(&[&one, &answer]));
        // The SYN ACK comes after the first payload of its side, which starts at 500 or later.
        assert!(starts(&[&syn(), &answer, &syn_ack()]));
        let later = from_server(501, b"later");
        assert!(!starts(&[&syn(), &later, &syn_ack()]));
        // Two answers with different starts. A repeated answer is not a problem.
        let other = syn_ack_with(899, 100);
        assert!(!starts(&[&syn(), &syn_ack(), &other, &syn_ack(), &one]));
        assert!(starts(&[&syn(), &syn_ack(), &syn_ack(), &one]));
    }

    #[test]
    fn with_no_syn_the_sender_of_the_syn_ack_is_the_called_side() {
        let frames = [
            syn_ack(),
            from_server(500, b"answer"),
            from_client(100, b"one"),
        ];
        let connection = connection(&frames);
        assert_eq!(connection.caller, address(CLIENT));
        assert_eq!(connection.called, address(SERVER));
        assert!(!connection.starts_at_syn);
        assert_eq!(
            segments(&connection),
            [
                (2, Side::Called, 0, &b"answer"[..]),
                (3, Side::Caller, 0, b"one"),
            ]
        );
    }

    #[test]
    fn with_no_syn_and_no_syn_ack_the_caller_sends_the_first_payload() {
        let frames = [
            // A keep-alive segment has the number of an old octet, so it says nothing about a gap.
            from_client(99, b""),
            from_server(501, b"answer"),
            from_client(100, b"one"),
        ];
        let connection = connection(&frames);
        assert_eq!(connection.caller, address(SERVER));
        assert_eq!(connection.called, address(CLIENT));
        assert!(!connection.starts_at_syn);
        assert_eq!(
            segments(&connection),
            [
                (2, Side::Caller, 0, &b"answer"[..]),
                (3, Side::Called, 0, b"one"),
            ]
        );
    }

    #[test]
    fn a_packet_that_the_capture_cuts_gives_its_captured_octets() {
        let one = from_client(100, b"abcdef");
        let two = from_client(106, b"gh");
        let three = from_client(108, b"ij");
        let packets = [
            (&syn(), HEADERS_LEN),
            (&one, HEADERS_LEN + 2),
            // The capture holds no octet of this payload.
            (&two, HEADERS_LEN),
            (&three, HEADERS_LEN + 2),
            // The second copy is complete, but its place in the stream is in the past.
            (&one, HEADERS_LEN + 6),
        ];
        let file = pcap_with(PcapHeader::default(), &packets);
        let connections = read_connections(&file[..], PORT).unwrap();
        assert_eq!(
            segments(&connections[0]),
            [
                (2, Side::Caller, 0, &b"ab"[..]),
                (4, Side::Caller, 6, b"ij"),
            ]
        );
    }

    /// Reads a capture with one connection. Returns the packet and the count of the octets that are
    /// missing at the end of each side.
    fn missing_ends(packets: &[(&Vec<u8>, usize)]) -> [Option<(u32, u64)>; 2] {
        let file = pcap_with(PcapHeader::default(), packets);
        let connections = read_connections(&file[..], PORT).unwrap();
        assert_eq!(connections.len(), 1);
        let ends = [
            connections[0].caller_missing_end,
            connections[0].called_missing_end,
        ];
        ends.map(|end| end.map(|end| (end.packet, end.count)))
    }

    #[test]
    fn counts_the_octets_that_are_missing_at_the_end_of_a_side() {
        let ends = |frames: &[Vec<u8>]| {
            let packets: Vec<_> = frames.iter().map(|frame| (frame, frame.len())).collect();
            missing_ends(&packets)
        };
        let one = from_client(100, b"one");
        let fin = |seq, payload: &[u8]| frame(CLIENT, SERVER, seq, "FA", payload);
        let ack = |ack| with_ack(ack, from_server(500, b""));
        let start = [syn(), syn_ack(), one.clone()];
        let with = |more: &[Vec<u8>]| ends(&[&start[..], more].concat());

        // Nothing is missing.
        assert_eq!(with(&[]), [None, None]);
        assert_eq!(with(&[ack(103)]), [None, None]);
        assert_eq!(with(&[fin(103, b""), ack(104)]), [None, None]);
        assert_eq!(with(&[fin(103, b"two"), ack(107)]), [None, None]);
        let last = frame(SERVER, CLIENT, 500, "FA", b"");
        assert_eq!(with(&[fin(103, b""), ack(104), last]), [None, None]);
        // An acknowledgment that comes before its data.
        assert_eq!(with(&[ack(106), from_client(103, b"two")]), [None, None]);
        assert_eq!(ends(&start[..2]), [None, None]);

        // A FIN shows the octets, and then an acknowledgment does.
        assert_eq!(with(&[fin(136, b"")]), [Some((4, 33)), None]);
        assert_eq!(with(&[fin(136, b""), ack(137)]), [Some((4, 33)), None]);
        assert_eq!(with(&[ack(103), ack(109), ack(106)]), [Some((5, 6)), None]);
        // An acknowledgment also counts a FIN that is not in the capture.
        assert_eq!(with(&[ack(104)]), [Some((4, 1)), None]);
        // The acknowledgment of a FIN can come before the FIN.
        assert_eq!(with(&[ack(128), fin(127, b"")]), [Some((4, 24)), None]);
        assert_eq!(with(&[ack(104), fin(103, b"")]), [None, None]);
        assert_eq!(with(&[ack(107), fin(103, b"two")]), [None, None]);
        assert_eq!(with(&[ack(109), fin(109, b"")]), [Some((4, 6)), None]);
        // This number is not the one of the FIN, so the count stays.
        assert_eq!(with(&[ack(109), fin(103, b"")]), [Some((4, 5)), None]);
        // The other side, which has no segment.
        let answer = with_ack(520, from_client(103, b""));
        assert_eq!(with(&[answer]), [None, Some((4, 20))]);
        // The octets before a segment are in the count of that segment.
        let later = from_client(110, b"later");
        assert_eq!(with(&[later.clone(), ack(117)]), [Some((5, 2)), None]);
        assert_eq!(with(&[later]), [None, None]);
        // Without a SYN or payload of a side, there is no place to count from.
        assert_eq!(ends(&[one.clone(), ack(103)]), [None, None]);
        // With no SYN, an acknowledgment counts also if its sender has no known octet.
        assert_eq!(ends(&[one, ack(109)]), [Some((2, 6)), None]);
        let answer = with_ack(520, from_client(100, b""));
        assert_eq!(ends(&[syn_ack(), answer]), [None, Some((2, 20))]);
        assert_eq!(
            ends(&[from_server(500, b"x"), with_ack(501, from_client(100, b""))]),
            [None, None]
        );
    }

    #[test]
    fn an_acknowledgment_of_an_older_connection_counts_nothing() {
        // The client starts again and uses the same port. The server still has the old connection,
        // so its answer to the SYN has an old number. The client sends a RST and then the SYN
        // again. The RST ends only the old connection.
        const OLD: u32 = 1_500_000_000;
        let old_answer = with_ack(OLD, from_server(7_000, b""));
        let reset = frame(CLIENT, SERVER, OLD, "R", b"");
        let talk = [
            syn(),
            syn_ack(),
            from_client(100, &tpkt(CR)),
            with_ack(122, from_server(500, &tpkt(CC))),
            with_ack(514, frame(CLIENT, SERVER, 122, "FA", b"")),
            with_ack(123, frame(SERVER, CLIENT, 514, "FA", b"")),
        ];
        let start = [syn(), old_answer, reset];
        // The capture can also lose the RST.
        for start in [&start[..], &start[..2]] {
            let frames = [start, &talk].concat();
            assert_eq!(connection(&frames).caller_missing_end, None);
            let (errors, text) = decoded(&frames);
            assert_eq!((errors, text.lines().count()), (0, 2), "{text}");
            assert!(text.lines().all(|line| line.contains(" COTP C")), "{text}");
        }
    }

    #[test]
    fn counts_the_octets_that_the_capture_cuts_at_the_end_of_a_side() {
        let one = from_client(100, b"abcdef");
        let two = from_client(106, b"gh");
        let fin = frame(CLIENT, SERVER, 108, "FA", b"");
        for more in [&[][..], &[(&fin, HEADERS_LEN)]] {
            for (captured, missing) in [
                ((6, 2), None),
                ((6, 1), Some((3, 1))),
                ((6, 0), Some((3, 2))),
                ((4, 0), Some((3, 4))),
                ((0, 0), Some((3, 8))),
                ((0, 2), None),
            ] {
                let packets = [
                    (&syn(), HEADERS_LEN),
                    (&one, HEADERS_LEN + captured.0),
                    (&two, HEADERS_LEN + captured.1),
                ];
                assert_eq!(
                    missing_ends(&[&packets[..], more].concat()),
                    [missing, None],
                    "{captured:?}"
                );
            }
        }
    }

    #[test]
    fn counts_more_than_2_gib_that_the_capture_cuts() {
        const LEN: u32 = 65_535 - 40;
        let mut frames = vec![syn()];
        let mut headers = from_client(100, b"");
        headers[14 + 2..14 + 4].fill(0xFF);
        for i in 0..40_000 {
            let seq = 100 + i * LEN;
            headers[14 + 20 + 4..14 + 20 + 8].clone_from_slice(&seq.to_be_bytes());
            frames.push(headers.clone());
        }
        frames.push(from_client(100 + 40_000 * LEN, b"end"));
        assert_eq!(
            segments(&connection(&frames)),
            [(40_002, Side::Caller, 40_000 * LEN, &b"end"[..])]
        );
    }

    #[test]
    fn another_packet_can_have_the_octets_that_the_capture_cuts() {
        let early = from_client(103, b"def");
        let cut = from_client(100, b"abcdefgh");
        let copy = from_client(100, b"abcdefg");
        let next = from_client(108, b"ij");
        let packets = [
            (&syn(), HEADERS_LEN),
            (&early, HEADERS_LEN + 3),
            (&cut, HEADERS_LEN + 2),
            (&copy, HEADERS_LEN + 7),
            (&next, HEADERS_LEN + 2),
        ];
        let file = pcap_with(PcapHeader::default(), &packets);
        let connections = read_connections(&file[..], PORT).unwrap();
        assert_eq!(
            segments(&connections[0]),
            [
                (3, Side::Caller, 0, &b"ab"[..]),
                // No packet that arrived until here has the octet `c`.
                (2, Side::Caller, 1, b"def"),
                (4, Side::Caller, 0, b"g"),
                (5, Side::Caller, 1, b"ij"),
            ]
        );
    }

    /// Asserts that the reader finds this payload in a frame, or that it skips the frame.
    fn check_payload(frame: Vec<u8>, payload: Option<&[u8]>) {
        let connection = connection(&[syn(), frame]);
        let segments: Vec<_> = connection.segments.iter().map(|s| &s.payload[..]).collect();
        assert_eq!(segments, Vec::from_iter(payload));
    }

    #[test]
    fn reads_a_packet_with_vlan_tags() {
        const TAG: [u8; 4] = [0x81, 0x00, 0x00, 0x05];
        let mut frame = from_client(100, b"one");
        for _ in 0..2 {
            // The tag comes after the two addresses.
            frame.splice(12..12, TAG);
            check_payload(frame.clone(), Some(b"one"));
        }
    }

    /// Reads the packets of [`ip_frames`]. The capture cuts two payload octets of the first one.
    fn check_ip(frames: &[Vec<u8>; 4]) -> Connection {
        // The first frame can have octets after the IP packet, which the capture cuts too.
        let mut with_trailer = frames.clone();
        with_trailer[0].extend([0xEE; 4]);
        read_ip(&with_trailer, 6);
        read_ip(frames, 2)
    }

    /// Reads the packets of [`ip_frames`], with a cut at the end of the first frame.
    fn read_ip(frames: &[Vec<u8>; 4], cut: usize) -> Connection {
        let mut packets = frames.each_ref().map(|frame| (frame, frame.len()));
        packets[0].1 = packets[0].1.saturating_sub(cut);
        let snaplen = u32::try_from(packets[0].1).unwrap();
        let mut files = vec![pcap_with(PcapHeader::default(), &packets)];
        // A pcapng file for each type of packet block.
        for block in 0..3 {
            let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
            let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, snaplen);
            writer.write_pcapng_block(interface).unwrap();
            for (frame, captured) in packets {
                let original_len = u32::try_from(frame.len()).unwrap();
                let data = frame[..captured].into();
                let block = match block {
                    0 => Block::EnhancedPacket(EnhancedPacketBlock {
                        original_len,
                        data,
                        ..EnhancedPacketBlock::default()
                    }),
                    1 => Block::SimplePacket(SimplePacketBlock { original_len, data }),
                    _ => Block::Packet(PacketBlock {
                        interface_id: 0,
                        drop_count: 0,
                        timestamp: Duration::ZERO,
                        original_len,
                        data,
                        options: Vec::new(),
                    }),
                };
                writer.write_block(&block).unwrap();
            }
            files.push(writer.into_inner());
        }
        let connections = files
            .iter()
            .map(|file| read_connections(&file[..], PORT).unwrap());
        let connections: Vec<_> = connections.collect();
        assert!(connections.iter().all(|other| *other == connections[0]));
        // The third packet fills the gap before the second one. If the reader has a wrong length of
        // the first one, it takes the second one too early, or it takes the third one too late.
        assert_eq!(
            segments(&connections[0][0]),
            [
                (1, Side::Caller, 0, &b"ab"[..]),
                (3, Side::Caller, 2, b"ef"),
                (2, Side::Caller, 0, b"gh"),
                (4, Side::Called, 0, b"ok"),
            ]
        );
        connections[0][0].clone()
    }

    /// Makes the packets with a function that takes the direction, the sequence number, and the
    /// payload.
    fn ip_frames(frame: impl Fn(bool, u32, &[u8]) -> Vec<u8>) -> [Vec<u8>; 4] {
        [
            frame(true, 100, b"abcd"),
            frame(true, 106, b"gh"),
            frame(true, 104, b"ef"),
            frame(false, 500, b"ok"),
        ]
    }

    #[test]
    fn reads_a_packet_with_ipv4() {
        let mut frames = ip_frames(|is_client, seq, payload| {
            if is_client {
                from_client(seq, payload)
            } else {
                from_server(seq, payload)
            }
        });
        check_ip(&frames);

        // An authentication header, which has 12 octets.
        frames[0].splice(14 + 20..14 + 20, [6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        frames[0][14 + 9] = 51;
        frames[0][14 + 3] += 12;
        check_ip(&frames);

        // The network card of the sender sets the total length of a packet that it splits.
        frames[0][14 + 2..14 + 4].fill(0);
        read_ip(&frames, 2);
    }

    #[test]
    fn reads_a_packet_with_ipv6() {
        let address = |last| [0x20, 1, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last];
        let (client, server) = ((address(1), CLIENT.1), (address(2), SERVER.1));
        let mut frames = ip_frames(|is_client, seq, payload| {
            let (from, to) = if is_client {
                (client, server)
            } else {
                (server, client)
            };
            let builder = PacketBuilder::ethernet2([2; 6], [4; 6])
                .ipv6(from.0, to.0, 64)
                .tcp(from.1, to.1, seq, 1_024);
            let mut frame = vec![0; builder.size(payload.len())];
            builder.write_to_slice(&mut frame, payload).unwrap();
            frame
        });
        let connection = check_ip(&frames);
        assert_eq!(connection.caller, client.into());
        assert_eq!(connection.called, server.into());

        // An extension header with destination options, which has 8 octets.
        frames[0].splice(14 + 40..14 + 40, [6, 0, 1, 4, 0, 0, 0, 0]);
        frames[0][14 + 6] = 60;
        frames[0][14 + 5] += 8;
        check_ip(&frames);

        // The payload length of a packet that the network card splits.
        frames[0][14 + 5] = 0;
        read_ip(&frames, 2);
    }

    #[test]
    fn the_padding_of_a_frame_is_not_payload() {
        let mut frame = from_client(100, b"one");
        frame.resize(60, 0xEE);
        check_payload(frame, Some(b"one"));
    }

    #[test]
    fn skips_a_packet_that_is_not_a_whole_tcp_segment_on_the_port() {
        // Each change is to one field of a frame that the reader accepts.
        let change = |position: usize, octets: &[u8]| {
            let mut frame = from_client(100, b"one");
            frame.splice(position..position + octets.len(), octets.iter().copied());
            frame
        };
        check_payload(change(0, &[]), Some(b"one"));
        let arp = change(12, &[0x08, 0x06]);
        let udp = change(14 + 9, &[17]);
        let first_fragment = change(14 + 6, &[0x20, 0x00]);
        let last_fragment = change(14 + 6, &[0x00, 0x01]);
        let too_short = change(14 + 2, &[0x00, 0x13]);
        for frame in [arp, udp, first_fragment, last_fragment, too_short] {
            check_payload(frame, None);
        }
        let other_port = frame(CLIENT, (SERVER.0, 103), 100, "A", b"one");
        assert_eq!(connections(&[other_port]), []);
    }

    #[test]
    fn a_total_length_of_zero_means_the_rest_of_the_frame() {
        let mut frame = from_client(100, b"one");
        frame[14 + 2..14 + 4].fill(0);
        check_payload(frame, Some(b"one"));
    }

    #[test]
    fn skips_and_counts_a_link_type_that_is_not_ethernet() {
        let header = PcapHeader {
            datalink: DataLink::RAW,
            ..PcapHeader::default()
        };
        let one = from_client(100, b"one");
        let file = pcap_with(header, &[(&one, one.len()); 3]);
        assert_eq!(read_connections(&file[..], PORT).unwrap(), []);
        let capture = read_capture(&file[..], PORT).unwrap();
        assert_eq!(capture.connections, []);
        assert_eq!(
            capture.incomplete,
            ["3 packets have a link type other than Ethernet"]
        );

        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        for link in [DataLink::RAW, DataLink::ETHERNET] {
            let interface = InterfaceDescriptionBlock::new(link, 0);
            writer.write_pcapng_block(interface).unwrap();
        }
        for interface_id in [0, 1] {
            let packet = EnhancedPacketBlock {
                interface_id,
                ..enhanced_packet(&one)
            };
            writer.write_pcapng_block(packet).unwrap();
        }
        // One packet of each interface.
        let file = writer.into_inner();
        let capture = read_capture(&file[..], PORT).unwrap();
        assert_eq!(
            capture.incomplete,
            ["1 packets have a link type other than Ethernet"]
        );
        // The packet of the first interface has a number too.
        assert_eq!(
            segments(&capture.connections[0]),
            [(2, Side::Caller, 0, &b"one"[..])]
        );
        assert_eq!(
            read_connections(&file[..], PORT).unwrap(),
            capture.connections
        );
        // Each reason is in the list.
        let capture = read_capture(&file[..file.len() - 1], PORT).unwrap();
        assert_eq!(
            capture.incomplete,
            [
                "the file ends in the middle of a record, after packet 1",
                "1 packets have a link type other than Ethernet",
            ]
        );
    }

    #[test]
    fn a_packet_has_the_number_that_wireshark_shows() {
        let one = from_client(100, b"one");
        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 0);
        writer.write_pcapng_block(interface).unwrap();
        // Three of these blocks have a number. The last one is of a type that is not known.
        for type_ in [
            SYSTEMD_JOURNAL_EXPORT_BLOCK,
            CUSTOM_BLOCK_COPIABLE,
            CUSTOM_BLOCK_NON_COPIABLE,
            0x77,
        ] {
            let block = RawBlock {
                type_,
                initial_len: 16,
                body: (&[0; 4]).into(),
                trailer_len: 16,
            };
            writer.write_raw_block(&block).unwrap();
        }
        writer.write_pcapng_block(enhanced_packet(&one)).unwrap();
        let capture = read_capture(&writer.into_inner()[..], PORT).unwrap();
        assert_eq!(
            segments(&capture.connections[0]),
            [(4, Side::Caller, 0, &b"one"[..])]
        );
        // These blocks are not packets, so their link type is not another one.
        assert_eq!(capture.incomplete, Vec::<String>::new());
    }

    #[test]
    fn each_file_format_gives_the_same_connections() {
        let frames = [syn(), from_client(100, b"one"), from_client(103, b"two")];
        let packets: Vec<_> = frames.iter().map(|frame| (frame, frame.len())).collect();
        let expected = connections(&frames);
        assert_eq!(expected[0].segments.len(), 2);

        let mut files = Vec::new();
        for endianness in [Endianness::Big, Endianness::Little] {
            for ts_resolution in [PcapTsResolution::MicroSecond, PcapTsResolution::NanoSecond] {
                let header = PcapHeader {
                    endianness,
                    ts_resolution,
                    ..PcapHeader::default()
                };
                files.push(pcap_with(header, &packets));
            }
            files.push(pcapng(endianness, &frames));
        }
        // The two other types of packet blocks.
        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 0);
        writer.write_pcapng_block(interface).unwrap();
        for frame in &frames[..2] {
            let packet = SimplePacketBlock {
                original_len: u32::try_from(frame.len()).unwrap(),
                data: frame.into(),
            };
            writer.write_pcapng_block(packet).unwrap();
        }
        let packet = PacketBlock {
            interface_id: 0,
            drop_count: 0,
            timestamp: Duration::ZERO,
            original_len: u32::try_from(frames[2].len()).unwrap(),
            data: (&frames[2]).into(),
            options: Vec::new(),
        };
        writer.write_pcapng_block(packet).unwrap();
        files.push(writer.into_inner());

        for file in files {
            assert_eq!(read_connections(&file[..], PORT).unwrap(), expected);
            let compressed = gzip(&file);
            assert_eq!(read_connections(&compressed[..], PORT).unwrap(), expected);
        }
        // A gzip file can have more than one member.
        let file = pcap(&frames);
        let (start, end) = file.split_at_checked(100).unwrap();
        let members = [gzip(start), gzip(end)].concat();
        assert_eq!(read_connections(&members[..], PORT).unwrap(), expected);
    }

    #[test]
    fn a_truncated_file_gives_what_it_holds() {
        let frames = [syn(), from_client(100, b"one"), from_client(103, b"two")];
        let expected = connections(&frames[..2]);
        for (whole, start) in [
            (pcap(&frames), pcap(&frames[..2])),
            (
                pcapng(Endianness::Big, &frames),
                pcapng(Endianness::Big, &frames[..2]),
            ),
        ] {
            for cut in start.len()..whole.len() {
                assert_eq!(read_connections(&whole[..cut], PORT).unwrap(), expected);
            }
        }
        // The last eight octets of a gzip file are a checksum and a length.
        let packed = gzip(&pcap(&frames));
        let cut = &packed[..packed.len() - 8];
        assert_eq!(read_connections(cut, PORT).unwrap(), connections(&frames));
    }

    /// Returns the count of packets with payload, and each reason for an incomplete result.
    fn read_part(input: &[u8]) -> (usize, Vec<String>) {
        let capture = read_capture(input, PORT).unwrap();
        let connections = &capture.connections;
        let count = connections.first().map_or(0, |c| c.segments.len());
        (count, capture.incomplete)
    }

    #[test]
    fn a_cut_file_gives_a_reason_except_at_the_end_of_a_packet() {
        type Write = fn(&[Vec<u8>]) -> Vec<u8>;
        let frames = [(100, b"one"), (103, b"two"), (106, b"end")];
        let frames = frames.map(|(seq, payload)| from_client(seq, payload));
        let write: [Write; 3] = [
            pcap,
            |frames| pcapng(Endianness::Big, frames),
            |frames| pcapng(Endianness::Little, frames),
        ];
        for write in write {
            let ends = [0, 1, 2, 3].map(|count| write(&frames[..count]).len());
            let whole = write(&frames);
            for cut in ends[0]..=whole.len() {
                let count = ends.iter().filter(|&&end| end <= cut).count() - 1;
                let reason = "the file ends in the middle of a record, after packet";
                let reasons = if ends.contains(&cut) {
                    vec![]
                } else {
                    vec![format!("{reason} {count}")]
                };
                assert_eq!(read_part(&whole[..cut]), (count, reasons), "{cut}");
            }
        }
    }

    #[test]
    fn a_cut_gzip_file_gives_a_reason_at_each_octet() {
        let frames: Vec<_> = (0_u8..40)
            .map(|i| from_client(100 + u32::from(i), &[i.wrapping_mul(97)]))
            .collect();
        let packed = gzip(&pcap(&frames));
        let mut counts = Vec::new();
        for cut in 0..packed.len() {
            // Without the header of the capture file, there is no result.
            if let Ok(capture) = read_capture(&packed[..cut], PORT) {
                let reasons = capture.incomplete;
                assert_eq!(reasons.len(), 1, "{cut}");
                let reason = "the compressed data is not complete, after packet ";
                let count = reasons[0].strip_prefix(reason).unwrap();
                counts.push(count.parse::<usize>().unwrap());
            }
        }
        // The checksum and the length after the last octet of the data have eight octets.
        assert!(counts.is_sorted());
        assert!(counts.ends_with(&[40; 8]), "{counts:?}");
        assert_eq!(read_part(&packed), (40, vec![]));
    }

    #[test]
    fn damaged_data_after_the_start_gives_the_packets_before_it() {
        let frames = [from_client(100, b"one"), from_client(103, b"two")];
        // The length at the end of the last block is not the one at its start.
        let mut file = pcapng(Endianness::Big, &frames);
        let len = file.len();
        file[len - 1] ^= 4;
        let (count, reasons) = read_part(&file);
        assert_eq!((count, reasons.len()), (1, 1));
        assert!(reasons[0].starts_with("after packet 1: "), "{reasons:?}");
        assert_eq!(format_error(&file), reasons[0]);

        // The packet has an interface that the file does not describe.
        let mut file = pcapng(Endianness::Big, &frames);
        let block = pcapng(Endianness::Big, &frames[..1]).len();
        file[block + 8 + 3] = 1;
        let (count, reasons) = read_part(&file);
        assert_eq!((count, reasons.len()), (1, 1), "{reasons:?}");
        assert_eq!(format_error(&file), reasons[0]);

        // The checksum of the compressed data.
        let mut packed = gzip(&pcap(&frames));
        let len = packed.len();
        packed[len - 8] ^= 1;
        let (count, reasons) = read_part(&packed);
        assert_eq!((count, reasons.len()), (2, 1));
        assert_eq!(format_error(&packed), reasons[0]);

        // The captured length of the second record of a pcap file is above its limit.
        let long = vec![0; 9_000_000];
        let packets = [(&frames[0], frames[0].len()), (&long, long.len())];
        let file = pcap_with(PcapHeader::default(), &packets);
        assert_eq!(
            read_part(&file),
            (
                1,
                vec!["after packet 1: a packet or a block is longer than 8 MB".into()]
            )
        );
    }

    #[test]
    fn a_file_that_is_not_a_capture_is_a_format_error() {
        for input in [&b""[..], b"\xA1", b"not a capture file", &[0; 100]] {
            for input in [input, &gzip(input)] {
                let error = "it does not start like a pcap or pcapng file";
                assert_eq!(format_error(input), error);
            }
        }
        // The magic number is correct, and then the file ends or has other data.
        for magic in [PCAP_MAGICS[0], PCAPNG_MAGIC] {
            format_error(&magic);
            format_error(&gzip(&magic));
        }
        format_error(&[&PCAPNG_MAGIC[..], &[0xFF; 40]].concat());
        format_error(&[&GZIP_MAGIC[..], &[0xFF; 40]].concat());
    }

    #[test]
    fn damaged_data_after_the_start_is_a_format_error() {
        let one = from_client(100, b"one");
        let mut file = pcapng(Endianness::Big, &[one.clone(), one.clone()]);
        let len = file.len();
        // The length at the end of the last block is not the one at its start.
        file[len - 1] ^= 4;
        assert!(format_error(&file).contains("after packet 1"));

        let mut packed = gzip(&pcap(&[one]));
        let len = packed.len();
        // The checksum of the data.
        packed[len - 8] ^= 1;
        format_error(&packed);
    }

    #[test]
    fn more_data_than_the_limit_is_a_format_error() {
        let file = pcap(&[syn(), from_client(100, b"one")]);
        let len = u64::try_from(file.len()).unwrap();
        for input in [&file, &gzip(&file)] {
            let read = |data_len| {
                let limits = ReaderLimits { data_len, ..LIMITS };
                read_with_limits(&input[..], PORT, limits)
            };
            assert_eq!(read(len).unwrap().len(), 1);
            assert_eq!(
                read(len - 1).unwrap_err().to_string(),
                "cannot decode the capture file: more than 1 GiB of capture data \
                 (filter the capture by address, and decode each part)"
            );
        }
    }

    #[test]
    fn a_limit_is_not_a_reason_for_an_incomplete_result() {
        // The file is longer than the buffer of `pcap-file`, so the reader gets the first packets
        // before the data passes the limit.
        let block = vec![0xAB; 60_000];
        let frames: Vec<_> = (0..200)
            .map(|i| from_client(100 + i * 60_000, &block))
            .collect();
        let file = pcap(&frames);
        let limits = ReaderLimits {
            data_len: u64::try_from(file.len()).unwrap() - 1,
            ..LIMITS
        };
        for input in [&file, &gzip(&file)] {
            assert_eq!(read_part(input), (200, vec![]));
            assert!(read_flows(&input[..], PORT, limits).is_err());
        }
    }

    #[test]
    fn more_connections_than_the_limit_are_a_format_error() {
        // Each SYN comes from another port or another address.
        let mut frames: Vec<_> = (0..=u16::MAX)
            .map(|i| frame(([10, 0, 0, 1], i), SERVER, 99, "S", b""))
            .collect();
        assert_eq!(connections(&frames).len(), 65_536);
        frames.push(syn());
        let file = pcap(&frames);
        let error = "more than 65,536 connections \
                     (filter the capture by address, and decode each part)";
        assert_eq!(format_error(&file), error);
        // The limit is not a reason for an incomplete result.
        assert!(matches!(
            read_capture(&file[..], PORT),
            Err(CaptureError::Format(text)) if text == error
        ));

        let read = |connections| {
            let limits = ReaderLimits {
                connections,
                ..LIMITS
            };
            read_with_limits(&pcap(&frames[..3])[..], PORT, limits)
        };
        assert_eq!(read(3).unwrap().len(), 3);
        assert_eq!(
            read(2).unwrap_err().to_string(),
            format!("cannot decode the capture file: {error}")
        );
    }

    #[test]
    fn a_packet_that_is_too_long_is_not_the_end_of_the_file() {
        let one = from_client(100, b"one");
        let long = vec![0; 8_000_000];
        let packets = [(&one, one.len()), (&long, long.len()), (&one, one.len())];
        let file = pcap_with(PcapHeader::default(), &packets);
        assert_eq!(
            format_error(&file),
            "after packet 1: a packet or a block is longer than 8 MB"
        );
        // The same packet, but the file ends in it.
        let connections = read_connections(&file[..file.len() - 100], PORT).unwrap();
        assert_eq!(connections.len(), 1);
    }

    #[test]
    fn more_interface_descriptions_than_the_limit_are_a_format_error() {
        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        // Each one has eight octets, with no options.
        let interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 0);
        for _ in 0..3 {
            writer.write_pcapng_block(interface.clone()).unwrap();
        }
        let one = from_client(100, b"one");
        writer.write_pcapng_block(enhanced_packet(&one)).unwrap();
        let section = writer.into_inner();
        // A new section starts a new count.
        for file in [section.clone(), section.repeat(2)] {
            let read = |interfaces_len| {
                let limits = ReaderLimits {
                    interfaces_len,
                    ..LIMITS
                };
                read_with_limits(&file[..], PORT, limits)
            };
            assert_eq!(read(24).unwrap().len(), 1);
            assert_eq!(
                read(23).unwrap_err().to_string(),
                "cannot decode the capture file: more than 1 MiB of interface descriptions"
            );
        }
    }

    #[test]
    fn each_capture_error_has_its_text() {
        let broken = || io::Error::other("no disk");
        let cases = [
            (
                CaptureError::Io(broken()),
                "cannot read the capture file: no disk",
            ),
            (
                CaptureError::Format("a reason".into()),
                "cannot decode the capture file: a reason",
            ),
            (
                CaptureError::Output(broken()),
                "cannot write the output: no disk",
            ),
            (
                CaptureError::Incomplete("a reason".into()),
                "the output is not complete: a reason",
            ),
            // An error of a format has the text of each of its causes.
            (
                CaptureError::Format(format_message(&CaptureError::Io(broken()), 3)),
                "cannot decode the capture file: after packet 3: cannot read the capture file: \
                 no disk: no disk",
            ),
        ];
        for (error, text) in cases {
            assert_eq!(error.to_string(), text);
        }
    }

    /// Gives its octets, then an interrupted call, and then an error.
    struct Broken<'a> {
        octets: &'a [u8],
        is_interrupted: bool,
    }

    impl Read for Broken<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.octets.read(buf) {
                Ok(0) if !self.is_interrupted => {
                    self.is_interrupted = true;
                    Err(ErrorKind::Interrupted.into())
                }
                Ok(0) => Err(ErrorKind::PermissionDenied.into()),
                result => result,
            }
        }
    }

    #[test]
    fn an_error_of_the_input_is_an_io_error_with_its_source() {
        let file = pcap(&[syn(), from_client(100, b"one")]);
        for octets in [&file[..], &file[..file.len() - 1], &[]] {
            let input = Broken {
                octets,
                is_interrupted: false,
            };
            let error = read_connections(input, PORT).unwrap_err();
            let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
            assert_eq!(source.kind(), ErrorKind::PermissionDenied);
        }
    }

    /// Frames with a segment that waits, and with one that fills the gap and repeats octets.
    fn few_frames() -> [Vec<u8>; 3] {
        [
            syn(),
            from_client(103, b"two!"),
            from_client(100, b"onetwo"),
        ]
    }

    /// A small pcap file. The capture cuts the last packet.
    fn small_pcap() -> Vec<u8> {
        let frames = few_frames();
        let captured = |frame: &Vec<u8>| frame.len().min(HEADERS_LEN + 4);
        let packets: Vec<_> = frames.iter().map(|f| (f, captured(f))).collect();
        pcap_with(PcapHeader::default(), &packets)
    }

    /// A small pcapng file with options.
    fn small_pcapng() -> Vec<u8> {
        let mut writer = PcapNgWriter::with_endianness(Vec::new(), Endianness::Little).unwrap();
        let interface = InterfaceDescriptionBlock {
            options: vec![
                InterfaceDescriptionOption::IfName("a".into()),
                InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
                InterfaceDescriptionOption::IfTsOffset(-1),
            ],
            ..InterfaceDescriptionBlock::new(DataLink::ETHERNET, 0)
        };
        writer.write_pcapng_block(interface).unwrap();
        for frame in few_frames() {
            let packet = EnhancedPacketBlock {
                options: vec![EnhancedPacketOption::DropCount(1)],
                ..enhanced_packet(&frame)
            };
            writer.write_pcapng_block(packet).unwrap();
        }
        writer.into_inner()
    }

    /// Reads each truncation of a file, and the file with each change of one octet.
    fn read_with_changes(mut file: Vec<u8>) {
        let connections = read_connections(&file[..], PORT).unwrap();
        assert_eq!(connections[0].segments.len(), 2);
        for cut in 0..file.len() {
            let _ = read_connections(&file[..cut], PORT);
        }
        for position in 0..file.len() {
            let original = file[position];
            for change in 1..=u8::MAX {
                file[position] = original ^ change;
                let _ = read_connections(&file[..], PORT);
            }
            file[position] = original;
        }
    }

    #[test]
    fn no_change_to_a_pcap_file_makes_the_reader_panic() {
        read_with_changes(small_pcap());
    }

    #[test]
    fn no_change_to_a_pcapng_file_makes_the_reader_panic() {
        read_with_changes(small_pcapng());
    }

    #[test]
    fn no_change_to_a_gzip_file_makes_the_reader_panic() {
        read_with_changes(gzip(&small_pcap()));
    }

    /// Sends parts of one stream. Asserts that the segments have each octet of the parts one time,
    /// and that the count of the missing octets is correct.
    fn check_stream(parts: &[Range<u8>], first: u32) {
        let mut frames = vec![frame(CLIENT, SERVER, first.wrapping_sub(1), "S", b"")];
        // The value of an octet is its position.
        let mut expected = vec![None; 256];
        for part in parts {
            let octets: Vec<u8> = part.clone().collect();
            for &octet in &octets {
                expected[usize::from(octet)] = Some(octet);
            }
            let seq = first.wrapping_add(part.start.into());
            frames.push(from_client(seq, &octets));
        }
        while let Some(None) = expected.last() {
            expected.pop();
        }
        let mut actual = Vec::new();
        for segment in connection(&frames).segments {
            actual.extend((0..segment.missing).map(|_| None));
            actual.extend(segment.payload.into_iter().map(Some));
        }
        assert_eq!(actual, expected);
    }

    /// A random packet of one side of a connection. The first payload octet of each side has the
    /// sequence number 100.
    fn arb_packet() -> impl Strategy<Value = (Vec<u8>, usize)> {
        let payload = (100_u8..140, 100_u8..140);
        let fields = (any::<bool>(), 0..12, payload, 0_usize..40, 100_u32..230);
        fields.prop_map(|(is_client, kind, (a, b), captured, ack)| {
            let (from, to) = if is_client {
                (CLIENT, SERVER)
            } else {
                (SERVER, CLIENT)
            };
            // The value of each octet is its sequence number.
            let start = u32::from(a.min(b));
            let payload: Vec<u8> = (a.min(b)..a.max(b)).collect();
            let frame = match kind {
                0 => frame(from, to, 99, "S", b""),
                1 => with_ack(100, frame(from, to, 99, "SA", b"")),
                2 => with_ack(ack, frame(from, to, start, "RA", &payload)),
                // It comes after the last octet that a packet can have.
                3 => with_ack(ack, frame(from, to, 200, "FA", b"")),
                _ => with_ack(ack, frame(from, to, start, "A", &payload)),
            };
            let captured = HEADERS_LEN.saturating_add(captured).min(frame.len());
            (frame, captured)
        })
    }

    proptest! {
        #[test]
        fn the_count_of_missing_octets_is_exact_for_random_packets(
            packets in vec(arb_packet(), 1..60),
        ) {
            let packets: Vec<_> = packets.iter().map(|(frame, len)| (frame, *len)).collect();
            let file = pcap_with(PcapHeader::default(), &packets);
            for connection in read_connections(&file[..], PORT).unwrap() {
                let mut ends = [connection.starts_at_syn.then_some(100_u32); 2];
                for segment in connection.segments {
                    let octets = segment.payload.iter().copied().map(u32::from);
                    let octets: Vec<_> = octets.collect();
                    let end = &mut ends[usize::from(segment.side == Side::Called)];
                    if let Some(end) = end {
                        let start = end.saturating_add(segment.missing);
                        let expected: Vec<_> = (start..).take(octets.len()).collect();
                        prop_assert_eq!(&octets, &expected);
                    }
                    *end = octets.last().map(|octet| octet.saturating_add(1));
                }
            }
        }

        #[test]
        fn no_input_makes_the_reader_panic(
            start in select(vec![
                Vec::new(),
                GZIP_MAGIC.to_vec(),
                PCAP_MAGICS[0].to_vec(),
                PCAPNG_MAGIC.to_vec(),
                pcap(&[]),
                pcapng(Endianness::Big, &[]),
            ]),
            octets in vec(any::<u8>(), 0..=512),
            is_packed in any::<bool>(),
        ) {
            let mut input = [start, octets].concat();
            if is_packed {
                input = gzip(&input);
            }
            let _ = read_connections(&input[..], PORT);
        }

        #[test]
        fn random_segments_never_repeat_or_lose_an_octet(
            ends in vec((0_u8..100, 0_u8..100), 1..30),
            first in any::<u32>(),
        ) {
            let parts: Vec<_> = ends.into_iter().map(|(a, b)| a.min(b)..a.max(b)).collect();
            check_stream(&parts, first);
        }

        #[test]
        fn a_cut_packet_does_not_move_the_other_octets(
            parts in vec((0_u8..100, 0_u8..100, 0_usize..=100), 1..30),
        ) {
            let parts = parts.into_iter().map(|(a, b, len)| {
                // The value of an octet is its position.
                let octets: Vec<u8> = (a.min(b)..a.max(b)).collect();
                let captured = HEADERS_LEN.saturating_add(len);
                (from_client(100_u32.saturating_add(a.min(b).into()), &octets), captured)
            });
            let parts: Vec<_> = parts.collect();
            let syn = syn();
            let packets = parts.iter().map(|(frame, len)| (frame, frame.len().min(*len)));
            let packets: Vec<_> = [(&syn, HEADERS_LEN)].into_iter().chain(packets).collect();
            let file = pcap_with(PcapHeader::default(), &packets);
            let connections = read_connections(&file[..], PORT).unwrap();
            let end = packets[1..].iter().filter(|(frame, _)| frame.len() > HEADERS_LEN);
            // The value of the last octet of each packet is its position.
            let end = end.map(|(frame, _)| u32::from(*frame.last().unwrap()) + 1).max();
            let mut position = 0;
            for segment in &connections[0].segments {
                position = segment.missing.saturating_add(position);
                for octet in &segment.payload {
                    prop_assert_eq!(u32::from(*octet), position);
                    position = position.saturating_add(1);
                }
            }
            let missing = connections[0].caller_missing_end.map_or(0, |end| end.count);
            prop_assert_eq!(missing.checked_add(position.into()), Some(end.unwrap_or(0).into()));
        }
    }
}
