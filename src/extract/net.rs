//! Packet captures, shared by the network extractors.
//!
//! [`scan`] visits the frames of a pcap or pcapng file. It puts fragmented IP
//! datagrams together, so a visitor sees each datagram in one frame. The end
//! of a capture is often cut in the middle of a packet, which ends the scan
//! without an error once a frame was read.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{BUDGET_EXCEEDED, ExtractError, Probe, ReadAt};

const LINKTYPE_NULL: u32 = 0;
const LINKTYPE_ETHERNET: u32 = 1;
const LINKTYPE_PPP: u32 = 9;
const LINKTYPE_RAW_BSD: [u32; 2] = [12, 14];
const LINKTYPE_PPP_HDLC: u32 = 50;
const LINKTYPE_PPP_ETHER: u32 = 51;
const LINKTYPE_RAW: u32 = 101;
const LINKTYPE_IEEE802_11: u32 = 105;
const LINKTYPE_LOOP: u32 = 108;
const LINKTYPE_LINUX_SLL: u32 = 113;
const LINKTYPE_PRISM: u32 = 119;
const LINKTYPE_RADIOTAP: u32 = 127;
const LINKTYPE_TZSP: u32 = 128;
const LINKTYPE_AVS: u32 = 163;
const LINKTYPE_PPI: u32 = 192;
const LINKTYPE_PPP_WITH_DIR: u32 = 204;
const LINKTYPE_IPV4: u32 = 228;
const LINKTYPE_IPV6: u32 = 229;
const LINKTYPE_LINUX_SLL2: u32 = 276;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_PPPOE_SESSION: u16 = 0x8864;

pub(crate) const PROTOCOL_TCP: u8 = 6;
pub(crate) const PROTOCOL_UDP: u8 = 17;

const MAX_PACKET: u64 = 262_144;
const MAX_BLOCK: u64 = 64 * 1024 * 1024;
const PCAPNG_MAGIC: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

fn truncated() -> ExtractError {
    ExtractError::Invalid("truncated packet capture".to_owned())
}

/// Byte order and timestamp units per second of a classic capture.
fn classic(magic: [u8; 4]) -> Option<(bool, u64)> {
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => Some((false, 1_000_000)),
        [0xa1, 0xb2, 0xc3, 0xd4] => Some((true, 1_000_000)),
        [0x4d, 0x3c, 0xb2, 0xa1] => Some((false, 1_000_000_000)),
        [0xa1, 0xb2, 0x3c, 0x4d] => Some((true, 1_000_000_000)),
        _ => None,
    }
}

/// Returns whether the artifact starts with a supported capture signature.
pub(crate) fn is_capture(source: &dyn ReadAt) -> bool {
    let mut magic = [0u8; 4];
    source.read_exact_at(0, &mut magic).is_ok()
        && (magic == PCAPNG_MAGIC || classic(magic).is_some())
}

/// How a scan ended, for the message when it found nothing.
#[derive(Debug, Default)]
pub(crate) struct End {
    /// The file ends inside a packet or a damaged record.
    cut: bool,
    /// The probe's read budget ended before the file did.
    budget: bool,
    /// Link types of frames that are not decoded.
    unread_links: BTreeSet<u32>,
}

impl End {
    /// The answer of a probe that found nothing.
    pub(crate) fn probe(&self) -> Probe {
        if self.budget {
            Probe::maybe(BUDGET_EXCEEDED)
        } else if self.cut {
            Probe::maybe("truncated packet capture")
        } else {
            Probe::No
        }
    }

    /// The error of an extraction that found nothing.
    pub(crate) fn error(&self, reason: &str) -> ExtractError {
        if self.cut {
            return truncated();
        }
        if self.unread_links.is_empty() {
            return ExtractError::Unsupported(reason.to_owned());
        }
        let links: Vec<String> = self.unread_links.iter().map(u32::to_string).collect();
        ExtractError::Unsupported(format!(
            "{reason}; frames of link type {} are not read",
            links.join(", ")
        ))
    }
}

/// One captured frame.
pub(crate) struct Frame<'a> {
    pub(crate) link_type: u32,
    pub(crate) data: &'a [u8],
    /// Position in the capture, from 1.
    pub(crate) index: u64,
    /// Microseconds, when the record has a timestamp.
    pub(crate) time: Option<u64>,
}

/// Why reading a record stopped the scan.
enum Stop {
    Cut,
    Budget,
    Failed(ExtractError),
}

fn stop(error: &io::Error) -> Stop {
    if error.to_string().contains(BUDGET_EXCEEDED) {
        Stop::Budget
    } else if error.kind() == io::ErrorKind::UnexpectedEof {
        Stop::Cut
    } else {
        Stop::Failed(ExtractError::Invalid(format!(
            "cannot read packet capture: {error}"
        )))
    }
}

struct Reader<'a, F> {
    source: &'a dyn ReadAt,
    visit: F,
    fragments: Fragments,
    index: u64,
    unread_links: BTreeSet<u32>,
}

impl<F: FnMut(&Frame<'_>)> Reader<'_, F> {
    fn bytes<const N: usize>(&self, offset: u64) -> Result<[u8; N], Stop> {
        let mut out = [0; N];
        self.source
            .read_exact_at(offset, &mut out)
            .map_err(|error| stop(&error))?;
        Ok(out)
    }

    fn deliver(
        &mut self,
        link_type: u32,
        offset: u64,
        captured: u64,
        time: Option<u64>,
    ) -> Result<(), Stop> {
        if captured > MAX_PACKET {
            self.index += 1;
            return Ok(());
        }
        let data = self
            .source
            .read_vec(offset, captured)
            .map_err(|error| stop(&error))?;
        self.index += 1;
        if !is_link_read(link_type) {
            self.unread_links.insert(link_type);
        }
        match self.fragments.add(link_type, &data) {
            Fragment::Whole => (self.visit)(&Frame {
                link_type,
                data: &data,
                index: self.index,
                time,
            }),
            Fragment::Joined(data) => (self.visit)(&Frame {
                link_type: LINKTYPE_RAW,
                data: &data,
                index: self.index,
                time,
            }),
            Fragment::Held => {}
        }
        Ok(())
    }

    fn classic(&mut self, big_endian: bool, units: u64) -> Result<(), Stop> {
        let word = |bytes: &[u8]| word(bytes, big_endian);
        let link_type = word(&self.bytes::<4>(20)?) & 0x0fff_ffff;
        let mut offset = 24;
        while offset < self.source.len() {
            let header = self.bytes::<16>(offset)?;
            let [seconds, fraction, captured] =
                [0, 4, 8].map(|at| u64::from(word(&header[at..at + 4])));
            let time = seconds * 1_000_000 + fraction * 1_000_000 / units;
            self.deliver(link_type, offset + 16, captured, Some(time))?;
            offset += 16 + captured;
            if offset > self.source.len() {
                return Err(Stop::Cut);
            }
        }
        Ok(())
    }

    fn next_generation(&mut self) -> Result<(), Stop> {
        let mut big_endian = false;
        // Link type and timestamp units per second of each interface.
        let mut interfaces: Vec<(u32, u64)> = Vec::new();
        let mut offset = 0;
        while offset < self.source.len() {
            let header = self.bytes::<8>(offset)?;
            if header[..4] == PCAPNG_MAGIC {
                // A new section can have another byte order and starts its
                // own list of interfaces.
                big_endian = match self.bytes::<4>(offset + 8)? {
                    [0x1a, 0x2b, 0x3c, 0x4d] => true,
                    [0x4d, 0x3c, 0x2b, 0x1a] => false,
                    _ if offset == 0 => {
                        return Err(Stop::Failed(ExtractError::Invalid(
                            "invalid pcapng byte-order magic".to_owned(),
                        )));
                    }
                    _ => return Err(Stop::Cut),
                };
                interfaces.clear();
            }
            let word = |bytes: &[u8]| word(bytes, big_endian);
            let total = u64::from(word(&header[4..]));
            if !(12..=MAX_BLOCK).contains(&total)
                || offset.saturating_add(total) > self.source.len()
            {
                return Err(Stop::Cut);
            }
            let (start, length) = (offset + 8, total - 12);
            match word(&header[..4]) {
                1 if length >= 8 => {
                    let body = self
                        .source
                        .read_vec(start, length.min(MAX_PACKET))
                        .map_err(|error| stop(&error))?;
                    interfaces.push((
                        u32::from(half(&body, big_endian)),
                        timestamp_units(&body[8..], big_endian),
                    ));
                }
                kind @ (2 | 6) if length >= 20 => {
                    let body = self.bytes::<20>(start)?;
                    let interface = if kind == 6 {
                        word(&body[..4])
                    } else {
                        u32::from(half(&body, big_endian))
                    };
                    let captured = u64::from(word(&body[12..16]));
                    if let Some((link_type, units)) = usize::try_from(interface)
                        .ok()
                        .and_then(|index| interfaces.get(index).copied())
                        && captured <= length - 20
                    {
                        let ticks =
                            u128::from(word(&body[4..8])) << 32 | u128::from(word(&body[8..12]));
                        let time = u64::try_from(ticks * 1_000_000 / u128::from(units)).ok();
                        self.deliver(link_type, start + 20, captured, time)?;
                    }
                }
                3 if length >= 4 => {
                    let original = u64::from(word(&self.bytes::<4>(start)?));
                    if let Some((link_type, _)) = interfaces.first().copied() {
                        self.deliver(link_type, start + 4, original.min(length - 4), None)?;
                    }
                }
                _ => {}
            }
            offset += total;
        }
        Ok(())
    }
}

fn word(bytes: &[u8], big_endian: bool) -> u32 {
    let bytes = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if big_endian {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    }
}

fn half(bytes: &[u8], big_endian: bool) -> u16 {
    if big_endian {
        u16::from_be_bytes([bytes[0], bytes[1]])
    } else {
        u16::from_le_bytes([bytes[0], bytes[1]])
    }
}

/// The `if_tsresol` option of an interface, or its default of microseconds.
fn timestamp_units(mut options: &[u8], big_endian: bool) -> u64 {
    const TIMESTAMP_RESOLUTION: u16 = 9;
    const DEFAULT: u64 = 1_000_000;
    while options.len() >= 4 {
        let code = half(options, big_endian);
        let length = usize::from(half(&options[2..], big_endian));
        let Some(value) = options.get(4..4 + length) else {
            break;
        };
        if code == TIMESTAMP_RESOLUTION
            && let Some(value) = value.first()
        {
            let power = u32::from(value & 0x7f);
            let base: u64 = if value & 0x80 == 0 { 10 } else { 2 };
            return base.checked_pow(power).unwrap_or(DEFAULT);
        }
        options = options
            .get(4 + length.next_multiple_of(4)..)
            .unwrap_or_default();
    }
    DEFAULT
}

/// Visits every frame of a capture.
pub(crate) fn scan_frames<F>(source: &dyn ReadAt, visit: F) -> Result<End, ExtractError>
where
    F: FnMut(&Frame<'_>),
{
    let mut magic = [0u8; 4];
    let not_capture = || ExtractError::Unsupported("not a packet capture".to_owned());
    source
        .read_exact_at(0, &mut magic)
        .map_err(|_| not_capture())?;
    let mut reader = Reader {
        source,
        visit,
        fragments: Fragments::default(),
        index: 0,
        unread_links: BTreeSet::new(),
    };
    let result = if magic == PCAPNG_MAGIC {
        reader.next_generation()
    } else {
        let (big_endian, units) = classic(magic).ok_or_else(not_capture)?;
        reader.classic(big_endian, units)
    };
    let mut end = End::default();
    match result {
        Ok(()) => {}
        Err(Stop::Budget) => end.budget = true,
        Err(Stop::Cut) if reader.index == 0 => return Err(truncated()),
        Err(Stop::Cut) => end.cut = true,
        Err(Stop::Failed(error)) => return Err(error),
    }
    for data in reader.fragments.incomplete() {
        reader.index += 1;
        (reader.visit)(&Frame {
            link_type: LINKTYPE_RAW,
            data: &data,
            index: reader.index,
            time: None,
        });
    }
    end.unread_links = reader.unread_links;
    Ok(end)
}

/// Visits every frame of a capture with its link type.
pub(crate) fn scan<F>(source: &dyn ReadAt, mut visit: F) -> Result<End, ExtractError>
where
    F: FnMut(u32, &[u8]),
{
    scan_frames(source, |frame| visit(frame.link_type, frame.data))
}

fn is_link_read(link_type: u32) -> bool {
    LINKTYPE_RAW_BSD.contains(&link_type)
        || matches!(
            link_type,
            LINKTYPE_NULL
                | LINKTYPE_ETHERNET
                | LINKTYPE_PPP
                | LINKTYPE_PPP_HDLC
                | LINKTYPE_PPP_ETHER
                | LINKTYPE_RAW
                | LINKTYPE_IEEE802_11
                | LINKTYPE_LOOP
                | LINKTYPE_LINUX_SLL
                | LINKTYPE_PRISM
                | LINKTYPE_RADIOTAP
                | LINKTYPE_TZSP
                | LINKTYPE_AVS
                | LINKTYPE_PPI
                | LINKTYPE_PPP_WITH_DIR
                | LINKTYPE_IPV4
                | LINKTYPE_IPV6
                | LINKTYPE_LINUX_SLL2
        )
}

/// Strips the header a monitor-mode capture puts before an 802.11 frame.
pub(crate) fn dot11(link_type: u32, frame: &[u8]) -> Option<&[u8]> {
    const PRISM_HEADER: usize = 144;
    const AVS_MAGIC: [u8; 3] = [0x80, 0x21, 0x10];
    match link_type {
        LINKTYPE_IEEE802_11 => Some(frame),
        LINKTYPE_RADIOTAP => frame.get(usize::from(le_u16(frame, 2)?)..),
        // Drivers write the AVS header under the Prism link type too.
        LINKTYPE_PRISM | LINKTYPE_AVS => {
            if frame.starts_with(&AVS_MAGIC) || frame.get(..2) == Some(&[0x80, 0x21]) {
                let length = u32::from_be_bytes(frame.get(4..8)?.try_into().ok()?);
                frame.get(usize::try_from(length).ok()?..)
            } else {
                frame.get(PRISM_HEADER..)
            }
        }
        LINKTYPE_PPI => {
            let inner = u32::from_le_bytes(frame.get(4..8)?.try_into().ok()?);
            let frame = frame.get(usize::from(le_u16(frame, 2)?)..)?;
            match inner {
                LINKTYPE_IEEE802_11 => Some(frame),
                LINKTYPE_RADIOTAP | LINKTYPE_PRISM | LINKTYPE_AVS => dot11(inner, frame),
                _ => None,
            }
        }
        LINKTYPE_TZSP => tzsp(frame),
        _ => None,
    }
}

/// The 802.11 frame of a monitor-mode capture, also of one that a remote
/// sensor streams in TZSP packets over UDP.
pub(crate) fn monitor_frame(link_type: u32, frame: &[u8]) -> Option<&[u8]> {
    const TZSP_PORT: u16 = 37008;
    if let Some(frame) = dot11(link_type, frame) {
        return Some(frame);
    }
    let ip = ip_packet(link_type, frame).filter(|ip| ip.protocol == PROTOCOL_UDP)?;
    let (_, destination, payload) = udp(ip.payload)?;
    (destination == TZSP_PORT).then(|| tzsp(payload)).flatten()
}

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        data.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

/// The 802.11 frame in a TaZmen Sniffer Protocol packet: a header, then tags
/// up to the end tag.
fn tzsp(packet: &[u8]) -> Option<&[u8]> {
    const ENCAPSULATES_802_11: u16 = 18;
    const TAG_PADDING: u8 = 0;
    const TAG_END: u8 = 1;
    if *packet.first()? != 1 || be_u16(packet, 2)? != ENCAPSULATES_802_11 {
        return None;
    }
    let mut offset = 4;
    loop {
        match *packet.get(offset)? {
            TAG_PADDING => offset += 1,
            TAG_END => return packet.get(offset + 1..),
            _ => offset += 2 + usize::from(*packet.get(offset + 1)?),
        }
    }
}

/// Returns the 802.11 MAC header length, including QoS and address fields.
pub(crate) fn dot11_header_len(frame: &[u8]) -> Option<usize> {
    let control = le_u16(frame, 0)?;
    if control & 0x0003 != 0 {
        return None;
    }
    let kind = (control >> 2) & 0x3;
    let subtype = (control >> 4) & 0xf;
    let flags = (control >> 8) as u8;
    let mut length = 24;
    if kind == 2 && flags & 0x03 == 0x03 {
        length += 6;
    }
    let quality_of_service = kind == 2 && subtype >= 8;
    if quality_of_service {
        length += 2;
    }
    if flags & 0x80 != 0 && (quality_of_service || kind == 0) {
        length += 4;
    }
    (frame.len() >= length).then_some(length)
}

/// The EtherType and payload of a link-layer frame. PPP frames, also those
/// in a PPPoE session, give the type of the IP packet they carry.
fn network(link_type: u32, frame: &[u8]) -> Option<(u16, &[u8])> {
    let raw = |frame| -> Option<(u16, &[u8])> {
        match *<[u8]>::first(frame)? >> 4 {
            4 => Some((ETHERTYPE_IPV4, frame)),
            6 => Some((ETHERTYPE_IPV6, frame)),
            _ => None,
        }
    };
    if let Some(ppp) = ppp(link_type, frame) {
        return match ppp.protocol {
            0x0021 => Some((ETHERTYPE_IPV4, ppp.payload)),
            0x0057 => Some((ETHERTYPE_IPV6, ppp.payload)),
            _ => None,
        };
    }
    match link_type {
        // An address family in the byte order of the capturing host; its
        // value for IPv6 depends on the system, the IP version does not.
        LINKTYPE_NULL | LINKTYPE_LOOP => raw(frame.get(4..)?),
        LINKTYPE_RAW | LINKTYPE_IPV4 | LINKTYPE_IPV6 => raw(frame),
        _ if LINKTYPE_RAW_BSD.contains(&link_type) => raw(frame),
        _ => link_payload(link_type, frame),
    }
}

/// The EtherType and payload of frames that name one.
fn link_payload(link_type: u32, frame: &[u8]) -> Option<(u16, &[u8])> {
    let (mut ethertype, mut payload) = match link_type {
        LINKTYPE_ETHERNET => (be_u16(frame, 12)?, frame.get(14..)?),
        LINKTYPE_LINUX_SLL => (be_u16(frame, 14)?, frame.get(16..)?),
        LINKTYPE_LINUX_SLL2 => (be_u16(frame, 0)?, frame.get(20..)?),
        _ => {
            let frame = dot11(link_type, frame)?;
            if frame.first()? >> 2 & 0x3 != 2 {
                return None;
            }
            let body = frame.get(dot11_header_len(frame)?..)?;
            let body = body.strip_prefix(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00])?;
            (be_u16(body, 0)?, body.get(2..)?)
        }
    };
    while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
        ethertype = be_u16(payload, 2)?;
        payload = payload.get(4..)?;
    }
    Some((ethertype, payload))
}

/// One PPP frame and the ends of its link, as far as the capture tells them.
pub(crate) struct Ppp<'a> {
    pub(crate) protocol: u16,
    pub(crate) payload: &'a [u8],
    /// What tells one link and direction from others: addresses and session.
    pub(crate) from: Vec<u8>,
    pub(crate) to: Vec<u8>,
}

fn ppp_frame(data: &[u8], from: Vec<u8>, to: Vec<u8>) -> Option<Ppp<'_>> {
    let data = data.strip_prefix(&[0xff, 0x03]).unwrap_or(data);
    // An odd first byte is a protocol number compressed to one byte.
    let (protocol, payload) = if data.first()? & 1 == 1 {
        (u16::from(data[0]), &data[1..])
    } else {
        (be_u16(data, 0)?, &data[2..])
    };
    Some(Ppp {
        protocol,
        payload,
        from,
        to,
    })
}

/// The PPP frame of a PPP link or a PPPoE session.
fn ppp(link_type: u32, frame: &[u8]) -> Option<Ppp<'_>> {
    let pppoe = |packet: &'_ [u8], from: &[u8], to: &[u8]| {
        // Version, type and code, the session, and the payload's length.
        let session = packet.get(2..4)?.to_vec();
        let length = usize::from(be_u16(packet, 4)?);
        let end = (6 + length).min(packet.len());
        Some((session, 6..end, from.to_vec(), to.to_vec()))
    };
    let (packet, ends) = match link_type {
        LINKTYPE_PPP | LINKTYPE_PPP_HDLC => return ppp_frame(frame, Vec::new(), Vec::new()),
        LINKTYPE_PPP_WITH_DIR => {
            let (direction, frame) = frame.split_first()?;
            let sent = u8::from(*direction != 0);
            return ppp_frame(frame, vec![sent], vec![1 - sent]);
        }
        LINKTYPE_PPP_ETHER => (frame, pppoe(frame, &[], &[])?),
        _ => {
            let (ethertype, packet) = link_payload(link_type, frame)?;
            if ethertype != ETHERTYPE_PPPOE_SESSION {
                return None;
            }
            let (from, to) = match link_type {
                LINKTYPE_ETHERNET => (&frame[6..12], &frame[..6]),
                _ => (&[][..], &[][..]),
            };
            (packet, pppoe(packet, from, to)?)
        }
    };
    let (session, range, mut from, mut to) = ends;
    from.extend(&session);
    to.extend(&session);
    ppp_frame(&packet[range], from, to)
}

/// The PPP frame of any link or tunnel: PPP and PPPoE, PPTP's GRE, and L2TP.
pub(crate) fn tunneled_ppp(link_type: u32, frame: &[u8]) -> Option<Ppp<'_>> {
    const PROTOCOL_GRE: u8 = 47;
    const L2TP_PORT: u16 = 1701;
    if let Some(ppp) = ppp(link_type, frame) {
        return Some(ppp);
    }
    let ip = ip_packet(link_type, frame)?;
    // Each side numbers its half of a tunnel, so only the addresses tell
    // which response belongs to a challenge.
    let (from, to) = (ip.source.to_vec(), ip.destination.to_vec());
    match ip.protocol {
        PROTOCOL_GRE => {
            // Enhanced GRE (RFC 2637, section 4.1) with a key, and an
            // optional sequence and acknowledgement number.
            let flags = be_u16(ip.payload, 0)?;
            if flags & 0x2007 != 0x2001 || be_u16(ip.payload, 2)? != 0x880b {
                return None;
            }
            let length = usize::from(be_u16(ip.payload, 4)?);
            let start = 8
                + if flags & 0x1000 != 0 { 4 } else { 0 }
                + if flags & 0x0080 != 0 { 4 } else { 0 };
            let end = (start + length).min(ip.payload.len());
            ppp_frame(ip.payload.get(start..end)?, from, to)
        }
        PROTOCOL_UDP => {
            let (source, destination, data) = udp(ip.payload)?;
            if source != L2TP_PORT && destination != L2TP_PORT {
                return None;
            }
            // A version 2 data message (RFC 2661, section 3.1).
            let flags = be_u16(data, 0)?;
            if flags & 0x800f != 0x0002 {
                return None;
            }
            let mut start = 6;
            if flags & 0x4000 != 0 {
                start += 2;
            }
            if flags & 0x0800 != 0 {
                start += 4;
            }
            if flags & 0x0200 != 0 {
                start += 2 + usize::from(be_u16(data, start)?);
            }
            ppp_frame(data.get(start..)?, from, to)
        }
        _ => None,
    }
}

/// One decoded IP packet.
pub(crate) struct Ip<'a> {
    pub(crate) version: u8,
    /// Zero padded for IPv4.
    pub(crate) source: [u8; 16],
    /// Zero padded for IPv4.
    pub(crate) destination: [u8; 16],
    pub(crate) protocol: u8,
    pub(crate) payload: &'a [u8],
    /// Whether the capture holds the whole packet, which a hash over it needs.
    pub(crate) whole: bool,
}

impl Ip<'_> {
    fn address(&self, address: &[u8; 16]) -> IpAddr {
        if self.version == 4 {
            Ipv4Addr::new(address[0], address[1], address[2], address[3]).into()
        } else {
            Ipv6Addr::from(*address).into()
        }
    }

    pub(crate) fn source_address(&self) -> IpAddr {
        self.address(&self.source)
    }

    fn destination_address(&self) -> IpAddr {
        self.address(&self.destination)
    }
}

/// Where a fragment belongs in its datagram.
struct Piece {
    id: u32,
    offset: usize,
    more: bool,
}

fn ip_packet(link_type: u32, frame: &[u8]) -> Option<Ip<'_>> {
    let (ip, piece) = ip_piece(link_type, frame)?;
    piece.is_none().then_some(ip)
}

fn ip_piece(link_type: u32, frame: &[u8]) -> Option<(Ip<'_>, Option<Piece>)> {
    let (ethertype, data) = network(link_type, frame)?;
    match ethertype {
        ETHERTYPE_IPV4 => {
            if data.len() < 20 || data[0] >> 4 != 4 {
                return None;
            }
            let header = usize::from(data[0] & 0x0f) * 4;
            // A host that leaves segmentation to its network card captures
            // its own packets before the length is filled in.
            let total = match usize::from(be_u16(data, 2)?) {
                0 => data.len(),
                total => total,
            };
            if header < 20 || total < header {
                return None;
            }
            let payload = data.get(header..total.min(data.len()))?;
            let mut source = [0; 16];
            source[..4].copy_from_slice(&data[12..16]);
            let mut destination = [0; 16];
            destination[..4].copy_from_slice(&data[16..20]);
            let fragment = be_u16(data, 6)?;
            let piece = (fragment & 0x3fff != 0).then(|| Piece {
                id: u32::from(u16::from_be_bytes([data[4], data[5]])),
                offset: usize::from(fragment & 0x1fff) * 8,
                more: fragment & 0x2000 != 0,
            });
            let ip = Ip {
                version: 4,
                source,
                destination,
                protocol: data[9],
                payload,
                whole: total <= data.len(),
            };
            Some((ip, piece))
        }
        ETHERTYPE_IPV6 => {
            if data.len() < 40 || data[0] >> 4 != 6 {
                return None;
            }
            let total = match usize::from(be_u16(data, 4)?) {
                0 => data.len(),
                length => 40 + length,
            };
            let mut next = data[6];
            let mut rest = data.get(40..total.min(data.len()))?;
            let mut piece = None;
            loop {
                match next {
                    0 | 43 | 60 => {
                        let header = (usize::from(*rest.get(1)?) + 1) * 8;
                        next = *rest.first()?;
                        rest = rest.get(header..)?;
                    }
                    44 if piece.is_none() => {
                        let header = rest.get(..8)?;
                        let fragment = u16::from_be_bytes([header[2], header[3]]);
                        piece = Some(Piece {
                            id: word(&header[4..], true),
                            offset: usize::from(fragment & 0xfff8),
                            more: fragment & 1 != 0,
                        });
                        next = header[0];
                        rest = &rest[8..];
                        // The headers after it are in the first piece only.
                        break;
                    }
                    _ => break,
                }
            }
            let ip = Ip {
                version: 6,
                source: data[8..24].try_into().ok()?,
                destination: data[24..40].try_into().ok()?,
                protocol: next,
                payload: rest,
                whole: total <= data.len(),
            };
            let piece = piece.filter(|piece| piece.offset != 0 || piece.more);
            Some((ip, piece))
        }
        _ => None,
    }
}

type DatagramKey = (u8, [u8; 16], [u8; 16], u8, u32);

/// Pieces of one datagram by offset, and its length once the last is seen.
#[derive(Default)]
struct Datagrams {
    pieces: BTreeMap<usize, Vec<u8>>,
    length: Option<usize>,
}

#[derive(Default)]
struct Fragments {
    datagrams: BTreeMap<DatagramKey, Datagrams>,
    /// Keys in the order they were first seen.
    order: Vec<DatagramKey>,
}

enum Fragment {
    /// The frame is not a fragment.
    Whole,
    /// A raw IP packet of the whole datagram.
    Joined(Vec<u8>),
    Held,
}

const MAX_DATAGRAM: usize = 65_535 - 40;
/// Datagrams waiting for pieces. Older ones give way to new ones.
const MAX_WAITING: usize = 256;

impl Fragments {
    fn add(&mut self, link_type: u32, frame: &[u8]) -> Fragment {
        let Some((ip, Some(piece))) = ip_piece(link_type, frame) else {
            return Fragment::Whole;
        };
        if piece.offset + ip.payload.len() > MAX_DATAGRAM {
            return Fragment::Held;
        }
        let key = (
            ip.version,
            ip.source,
            ip.destination,
            // Only the first IPv6 piece names the protocol after extension
            // headers, and the id is unique without it.
            if ip.version == 4 { ip.protocol } else { 0 },
            piece.id,
        );
        if !self.datagrams.contains_key(&key) {
            if self.order.len() >= MAX_WAITING {
                self.datagrams.remove(&self.order.remove(0));
            }
            self.order.push(key);
        }
        let datagram = self.datagrams.entry(key).or_default();
        if !piece.more && ip.whole {
            datagram.length = Some(piece.offset + ip.payload.len());
        }
        datagram
            .pieces
            .entry(piece.offset)
            .or_insert_with(|| ip.payload.to_vec());
        let start = datagram.start();
        if datagram.length != Some(start.len()) {
            return Fragment::Held;
        }
        self.datagrams.remove(&key);
        self.order.retain(|waiting| *waiting != key);
        Fragment::Joined(ip_header(&key, ip.protocol, start.len(), &start))
    }

    /// The start of each datagram that lacks a later piece. The length of its
    /// header says that more follows.
    fn incomplete(&mut self) -> Vec<Vec<u8>> {
        let datagrams = std::mem::take(&mut self.datagrams);
        std::mem::take(&mut self.order)
            .iter()
            .filter_map(|key| {
                let start = datagrams.get(key)?.start();
                (!start.is_empty() && key.0 == 4)
                    .then(|| ip_header(key, key.3, start.len() + 1, &start))
            })
            .collect()
    }
}

impl Datagrams {
    /// The bytes from the beginning up to the first gap.
    fn start(&self) -> Vec<u8> {
        let mut data = Vec::new();
        for (offset, piece) in &self.pieces {
            let Some(known) = data.len().checked_sub(*offset) else {
                break;
            };
            data.extend_from_slice(piece.get(known..).unwrap_or_default());
        }
        data
    }
}

/// Builds a packet without fragmentation or extension headers.
fn ip_header(key: &DatagramKey, protocol: u8, length: usize, payload: &[u8]) -> Vec<u8> {
    let (version, source, destination, ..) = key;
    let size = |length: usize| u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes();
    let mut packet;
    if *version == 4 {
        packet = vec![0; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&size(20 + length));
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&source[..4]);
        packet[16..20].copy_from_slice(&destination[..4]);
    } else {
        packet = vec![0; 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&size(length));
        packet[6] = protocol;
        packet[7] = 64;
        packet[8..24].copy_from_slice(source);
        packet[24..40].copy_from_slice(destination);
    }
    packet.extend_from_slice(payload);
    packet
}

/// Visits every IP packet of a capture.
pub(crate) fn scan_ip<F>(source: &dyn ReadAt, mut visit: F) -> Result<End, ExtractError>
where
    F: FnMut(&Ip<'_>),
{
    scan(source, |link_type, frame| {
        if let Some(ip) = ip_packet(link_type, frame) {
            visit(&ip);
        }
    })
}

/// Splits a UDP datagram into source port, destination port and payload. One
/// that the capture cut keeps the bytes that are there.
pub(crate) fn udp(data: &[u8]) -> Option<(u16, u16, &[u8])> {
    let length = usize::from(be_u16(data, 4)?);
    let payload = data.get(8..)?;
    // The length is 0 when it was left to the network card.
    let end = match length {
        0 => payload.len(),
        1..8 => return None,
        length => (length - 8).min(payload.len()),
    };
    Some((be_u16(data, 0)?, be_u16(data, 2)?, &payload[..end]))
}

/// Splits a TCP segment into header and payload.
pub(crate) fn tcp(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let header = usize::from(*data.get(12)? >> 4) * 4;
    if header < 20 {
        return None;
    }
    data.split_at_checked(header)
}

/// Returns the payload of a Kerberos (TCP/UDP port 88) packet.
pub(crate) fn kerberos_payload(link_type: u32, frame: &[u8]) -> Option<&[u8]> {
    const KERBEROS: u16 = 88;
    let ip = ip_packet(link_type, frame)?;
    let (source, destination, payload) = match ip.protocol {
        PROTOCOL_UDP => udp(ip.payload)?,
        PROTOCOL_TCP => {
            let (header, payload) = tcp(ip.payload)?;
            // The length that precedes a message in a stream.
            let payload = match payload.split_at_checked(4) {
                Some((length, message)) if word(length, true) as usize == message.len() => message,
                _ => payload,
            };
            (be_u16(header, 0)?, be_u16(header, 2)?, payload)
        }
        _ => return None,
    };
    (source == KERBEROS || destination == KERBEROS).then_some(payload)
}

/// Transport protocol of a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    Udp,
    Tcp,
}

/// A UDP datagram, or the next bytes of a TCP stream.
pub(crate) struct Datagram<'a> {
    /// One-based packet index in capture order.
    pub(crate) index: u64,
    pub(crate) source: SocketAddr,
    pub(crate) destination: SocketAddr,
    pub(crate) protocol: Protocol,
    pub(crate) payload: &'a [u8],
    /// The bytes do not continue the ones before them: a connection starts,
    /// or the capture lacks a segment.
    pub(crate) restart: bool,
}

/// Bytes a stream may hold back while an earlier segment is missing.
const MAX_HELD: usize = 256 << 10;

#[derive(Default)]
struct Stream {
    next: Option<u32>,
    /// Segments after a gap, in the order they arrived.
    held: Vec<(u32, Vec<u8>)>,
}

impl Stream {
    /// Takes a segment and passes on the bytes that are next in the stream.
    fn push(
        &mut self,
        sequence: u32,
        syn: bool,
        payload: &[u8],
        out: &mut impl FnMut(&[u8], bool),
    ) {
        if syn {
            let first = sequence.wrapping_add(1);
            // A repeated SYN does not start the connection again.
            if self.next != Some(first) {
                self.flush(out);
                self.next = Some(first);
                out(&[], true);
            }
            if payload.is_empty() {
                return;
            }
            self.accept(first, payload, out);
        } else {
            if self.next.is_none() {
                self.next = Some(sequence);
            }
            self.accept(sequence, payload, out);
        }
        self.release(out);
        if self.held.iter().map(|(_, data)| data.len()).sum::<usize>() > MAX_HELD {
            self.flush(out);
        }
    }

    /// Bytes of a segment that lie before the next expected one, or `None`
    /// when it starts after it.
    fn known(&self, sequence: u32) -> Option<usize> {
        let behind = self.next.unwrap_or(sequence).wrapping_sub(sequence);
        (behind < 1 << 31).then_some(behind as usize)
    }

    fn accept(&mut self, sequence: u32, payload: &[u8], out: &mut impl FnMut(&[u8], bool)) {
        match self.known(sequence) {
            None => self.held.push((sequence, payload.to_vec())),
            Some(known) => {
                let Some(new) = payload.get(known..).filter(|new| !new.is_empty()) else {
                    return;
                };
                self.next = Some(self.next.unwrap_or(sequence).wrapping_add(new.len() as u32));
                out(new, false);
            }
        }
    }

    fn release(&mut self, out: &mut impl FnMut(&[u8], bool)) {
        while let Some(index) = self
            .held
            .iter()
            .position(|(sequence, _)| self.known(*sequence).is_some())
        {
            let (sequence, payload) = self.held.remove(index);
            self.accept(sequence, &payload, out);
        }
    }

    /// Gives up on the missing segments and passes on what was held.
    fn flush(&mut self, out: &mut impl FnMut(&[u8], bool)) {
        while let Some(next) = self.next {
            let Some(first) = self
                .held
                .iter()
                .map(|(sequence, _)| sequence.wrapping_sub(next))
                .min()
            else {
                break;
            };
            self.next = Some(next.wrapping_add(first));
            out(&[], true);
            self.release(out);
        }
    }
}

/// Visits every UDP datagram, and the bytes of every TCP stream in order and
/// once, whatever the capture repeats or reorders.
pub(crate) fn scan_datagrams<F>(source: &dyn ReadAt, mut visit: F) -> Result<End, ExtractError>
where
    F: FnMut(&Datagram<'_>),
{
    const SYN: u8 = 0x02;
    let mut streams: BTreeMap<(SocketAddr, SocketAddr), Stream> = BTreeMap::new();
    let mut last = 0;
    let end = scan_frames(source, |frame| {
        last = frame.index;
        let Some(ip) = ip_packet(frame.link_type, frame.data) else {
            return;
        };
        let ends = |source, destination| {
            (
                SocketAddr::new(ip.source_address(), source),
                SocketAddr::new(ip.destination_address(), destination),
            )
        };
        match ip.protocol {
            PROTOCOL_UDP => {
                let Some((source, destination, payload)) = udp(ip.payload) else {
                    return;
                };
                let (source, destination) = ends(source, destination);
                visit(&Datagram {
                    index: frame.index,
                    source,
                    destination,
                    protocol: Protocol::Udp,
                    payload,
                    restart: false,
                });
            }
            PROTOCOL_TCP => {
                let Some((header, payload)) = tcp(ip.payload) else {
                    return;
                };
                let ports = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
                let (source, destination) = ends(ports(0), ports(2));
                let syn = header[13] & SYN != 0;
                if payload.is_empty() && !syn {
                    return;
                }
                let sequence = word(&header[4..], true);
                streams.entry((source, destination)).or_default().push(
                    sequence,
                    syn,
                    payload,
                    &mut |payload, restart| {
                        visit(&Datagram {
                            index: frame.index,
                            source,
                            destination,
                            protocol: Protocol::Tcp,
                            payload,
                            restart,
                        });
                    },
                );
            }
            _ => {}
        }
    })?;
    for ((source, destination), mut stream) in streams {
        stream.flush(&mut |payload, restart| {
            visit(&Datagram {
                index: last,
                source,
                destination,
                protocol: Protocol::Tcp,
                payload,
                restart,
            });
        });
    }
    Ok(end)
}
