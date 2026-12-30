//! TCP streams and UDP datagrams of a packet capture, by connection.

use std::collections::HashMap;

use super::wpa_pmkid::net;
use super::{ExtractError, ReadAt};

/// Segments held back until an earlier one arrives. The capture may have lost
/// that one, so a stream that holds more goes on without it.
const MAX_HELD: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct Endpoint {
    pub(super) address: [u8; 16],
    pub(super) port: u16,
}

/// One direction of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Flow {
    pub(super) protocol: u8,
    pub(super) source: Endpoint,
    pub(super) destination: Endpoint,
}

impl Flow {
    pub(super) fn reversed(self) -> Self {
        Self {
            source: self.destination,
            destination: self.source,
            ..self
        }
    }

    pub(super) fn has_port(&self, port: u16) -> bool {
        self.source.port == port || self.destination.port == port
    }

    /// The same value for both directions.
    pub(super) fn connection(self) -> Self {
        if self.source <= self.destination {
            self
        } else {
            self.reversed()
        }
    }
}

/// How a piece of data relates to the data of its flow before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Start {
    /// It follows the piece before it.
    Continues,
    /// It is the first piece, or something before it is missing.
    Fresh,
    /// It stands for itself: a datagram, or a segment sent again.
    Alone,
}

pub(super) struct Piece<'a> {
    /// The flow, or `None` for a frame that is not TCP or UDP over IP.
    pub(super) flow: Option<Flow>,
    /// Number of the frame that carried the end of the data.
    pub(super) frame: usize,
    pub(super) start: Start,
    pub(super) data: &'a [u8],
}

struct Packet<'a> {
    flow: Flow,
    sequence: u32,
    syn: bool,
    payload: &'a [u8],
}

const TCP: u8 = 6;
const UDP: u8 = 17;

fn packet(link_type: u32, frame: &[u8]) -> Option<Packet<'_>> {
    let (ethertype, ip) = net::ethertype_payload(link_type, frame)?;
    let (protocol, data) = net::ip_payload(ethertype, ip)?;
    let mut addresses = [[0u8; 16]; 2];
    let (from, length) = if ethertype == 0x0800 {
        (12, 4)
    } else {
        (8, 16)
    };
    for (index, address) in addresses.iter_mut().enumerate() {
        let at = from + index * length;
        address[..length].copy_from_slice(ip.get(at..at + length)?);
    }
    let port = |offset: usize| Some(u16::from_be_bytes(*data.get(offset..)?.first_chunk()?));
    let flow = Flow {
        protocol,
        source: Endpoint {
            address: addresses[0],
            port: port(0)?,
        },
        destination: Endpoint {
            address: addresses[1],
            port: port(2)?,
        },
    };
    match protocol {
        TCP => {
            let header = usize::from(data.get(12)? >> 4) * 4;
            Some(Packet {
                flow,
                sequence: u32::from_be_bytes(*data.get(4..)?.first_chunk()?),
                syn: data.get(13)? & 0x02 != 0,
                payload: data.get(header.max(20)..)?,
            })
        }
        UDP => Some(Packet {
            flow,
            sequence: 0,
            syn: false,
            payload: data.get(8..)?,
        }),
        _ => None,
    }
}

struct Held {
    sequence: u32,
    frame: usize,
    data: Vec<u8>,
}

#[derive(Default)]
struct Stream {
    /// Sequence number after the last data passed on.
    next: Option<u32>,
    /// Whether the next piece follows data that is missing.
    broken: bool,
    held: Vec<Held>,
}

impl Stream {
    /// Passes on the held segments that follow the data so far. With `skip` it
    /// first goes over one gap.
    fn release(&mut self, mut skip: bool, emit: &mut impl FnMut(usize, Start, &[u8])) {
        while let Some(next) = self.next {
            let ahead = |held: &Held| held.sequence.wrapping_sub(next) as i32;
            let Some((index, distance)) = self
                .held
                .iter()
                .map(ahead)
                .enumerate()
                .min_by_key(|(_, distance)| *distance)
            else {
                return;
            };
            if distance > 0 && !std::mem::take(&mut skip) {
                return;
            }
            let Held {
                sequence,
                frame,
                data,
            } = self.held.swap_remove(index);
            let known = distance.min(0).unsigned_abs() as usize;
            let Some(new) = data.get(known..).filter(|new| !new.is_empty()) else {
                continue;
            };
            self.next = Some(sequence.wrapping_add(data.len() as u32));
            let start = if std::mem::take(&mut self.broken) || distance > 0 {
                Start::Fresh
            } else {
                Start::Continues
            };
            emit(frame, start, new);
        }
    }

    fn push(
        &mut self,
        packet: &Packet<'_>,
        frame: usize,
        emit: &mut impl FnMut(usize, Start, &[u8]),
    ) {
        if packet.syn {
            while !self.held.is_empty() {
                self.release(true, emit);
            }
            self.next = Some(packet.sequence.wrapping_add(1));
            self.broken = true;
        }
        if packet.payload.is_empty() {
            return;
        }
        let sequence = packet.sequence.wrapping_add(u32::from(packet.syn));
        let Some(next) = self.next else {
            self.next = Some(sequence.wrapping_add(packet.payload.len() as u32));
            emit(frame, Start::Fresh, packet.payload);
            return;
        };
        let end = sequence.wrapping_add(packet.payload.len() as u32);
        if end.wrapping_sub(next) as i32 <= 0 {
            emit(frame, Start::Alone, packet.payload);
            return;
        }
        self.held.push(Held {
            sequence,
            frame,
            data: packet.payload.to_vec(),
        });
        self.release(self.held.len() > MAX_HELD, emit);
    }
}

/// Visits the TCP data of a capture in stream order and its UDP datagrams, for
/// the flows that `wanted` accepts. Frames that are neither are passed whole
/// when `wanted` accepts `None`.
///
/// Pieces of different flows can come out of the order of their frames.
pub(super) fn scan(
    source: &dyn ReadAt,
    wanted: impl Fn(Option<&Flow>) -> bool,
    mut visit: impl FnMut(&Piece<'_>),
) -> Result<(), ExtractError> {
    let mut streams: HashMap<Flow, Stream> = HashMap::new();
    let mut order = Vec::new();
    let mut number = 0;
    let scanned = net::scan(source, |link_type, frame| {
        number += 1;
        let Some(packet) = packet(link_type, frame) else {
            if wanted(None) {
                visit(&Piece {
                    flow: None,
                    frame: number,
                    start: Start::Alone,
                    data: frame,
                });
            }
            return;
        };
        if !wanted(Some(&packet.flow)) {
            return;
        }
        let flow = Some(packet.flow);
        if packet.flow.protocol == UDP {
            visit(&Piece {
                flow,
                frame: number,
                start: Start::Alone,
                data: packet.payload,
            });
            return;
        }
        let stream = streams.entry(packet.flow).or_insert_with(|| {
            order.push(packet.flow);
            Stream::default()
        });
        stream.push(&packet, number, &mut |frame, start, data| {
            visit(&Piece {
                flow,
                frame,
                start,
                data,
            });
        });
    });
    for flow in order {
        let Some(mut stream) = streams.remove(&flow) else {
            continue;
        };
        while !stream.held.is_empty() {
            stream.release(true, &mut |frame, start, data| {
                visit(&Piece {
                    flow: Some(flow),
                    frame,
                    start,
                    data,
                });
            });
        }
    }
    scanned
}

/// Largest Kerberos message put together from TCP segments.
const MAX_KERBEROS: usize = 1 << 20;

/// Collects the Kerberos 5 messages of a capture in the order of their frames.
/// Over TCP each message follows its length in four bytes.
pub(super) fn kerberos(source: &dyn ReadAt) -> Result<Vec<(Flow, Vec<u8>)>, ExtractError> {
    let mut buffers: HashMap<Flow, Vec<u8>> = HashMap::new();
    let mut messages = Vec::new();
    scan(
        source,
        |flow| flow.is_some_and(|flow| flow.has_port(88)),
        |piece| {
            let Some(flow) = piece.flow else {
                return;
            };
            if piece.start == Start::Alone {
                let mut data = piece.data.to_vec();
                split_kerberos(&mut data, |message| {
                    messages.push((piece.frame, flow, message));
                });
                return;
            }
            let buffer = buffers.entry(flow).or_default();
            if piece.start == Start::Fresh {
                buffer.clear();
            }
            buffer.extend_from_slice(piece.data);
            split_kerberos(buffer, |message| {
                messages.push((piece.frame, flow, message));
            });
        },
    )?;
    messages.sort_by_key(|(frame, _, _)| *frame);
    Ok(messages
        .into_iter()
        .map(|(_, flow, message)| (flow, message))
        .collect())
}

/// Takes the complete messages off the start of `data`. Data without a
/// plausible length is one message by itself, as in a datagram.
fn split_kerberos(data: &mut Vec<u8>, mut found: impl FnMut(Vec<u8>)) {
    loop {
        let Some(length) = data.first_chunk().map(|bytes| u32::from_be_bytes(*bytes)) else {
            return;
        };
        let length = length as usize;
        let framed =
            (1..=MAX_KERBEROS).contains(&length) && data.get(4).is_none_or(|tag| tag >> 5 == 0b011);
        if !framed {
            found(std::mem::take(data));
            return;
        }
        if data.len() < 4 + length {
            return;
        }
        let rest = data.split_off(4 + length);
        found(std::mem::replace(data, rest).split_off(4));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(sequence: u32, syn: bool, payload: &[u8]) -> Packet<'_> {
        let endpoint = Endpoint {
            address: [0; 16],
            port: 88,
        };
        Packet {
            flow: Flow {
                protocol: TCP,
                source: endpoint,
                destination: endpoint,
            },
            sequence,
            syn,
            payload,
        }
    }

    fn pieces(segments: &[(u32, bool, &[u8])]) -> Vec<(usize, Start, Vec<u8>)> {
        let mut stream = Stream::default();
        let mut out = Vec::new();
        let mut emit = |frame, start, data: &[u8]| out.push((frame, start, data.to_vec()));
        for (frame, (sequence, syn, payload)) in segments.iter().enumerate() {
            stream.push(&segment(*sequence, *syn, payload), frame, &mut emit);
        }
        while !stream.held.is_empty() {
            stream.release(true, &mut emit);
        }
        out
    }

    #[test]
    fn segments_come_out_in_order_across_the_wrap() {
        let near = u32::MAX - 2;
        assert_eq!(
            pieces(&[
                (near, true, b""),
                (near.wrapping_add(5), false, b"ef"),
                (near.wrapping_add(1), false, b"abcd"),
                (near.wrapping_add(6), false, b"fg"),
            ]),
            [
                (2, Start::Fresh, b"abcd".to_vec()),
                (1, Start::Continues, b"ef".to_vec()),
                (3, Start::Continues, b"g".to_vec()),
            ]
        );
    }

    #[test]
    fn a_lost_segment_starts_the_stream_afresh() {
        assert_eq!(
            pieces(&[(1, false, b"ab"), (10, false, b"cd"), (12, false, b"ef")]),
            [
                (0, Start::Fresh, b"ab".to_vec()),
                (1, Start::Fresh, b"cd".to_vec()),
                (2, Start::Continues, b"ef".to_vec()),
            ]
        );
    }

    #[test]
    fn a_repeated_segment_stands_alone() {
        assert_eq!(
            pieces(&[(1, false, b"ab"), (1, false, b"ab")]),
            [
                (0, Start::Fresh, b"ab".to_vec()),
                (1, Start::Alone, b"ab".to_vec()),
            ]
        );
    }

    #[test]
    fn kerberos_messages_split_at_their_lengths() {
        let mut data = vec![0, 0, 0, 2, 0x6b, 0, 0, 0, 0, 3, 0x6d, 1];
        let mut found = Vec::new();
        split_kerberos(&mut data, |message| found.push(message));
        assert_eq!(found, [vec![0x6b, 0]]);
        data.push(9);
        split_kerberos(&mut data, |message| found.push(message));
        assert_eq!(found[1], [0x6d, 1, 9]);
    }
}
