//! VNC challenge-response extraction.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use super::net::{self, Protocol};
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Vnc;
use crate::{HashType, HashValue};

const BANNER: &[u8] = b"RFB ";
const BANNER_LEN: usize = 12;
const CHALLENGE: usize = 16;
/// The handshake up to the response is far shorter.
const MAX_HANDSHAKE: usize = 4096;

/// The start of what each side of one connection sent.
struct Handshake {
    server: SocketAddr,
    from_server: Vec<u8>,
    from_client: Vec<u8>,
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.data.split_at_checked(length)?;
        self.data = rest;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|byte| byte[0])
    }

    fn word(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    /// The protocol version of a banner, such as `RFB 003.008\n`.
    fn version(&mut self) -> Option<(u16, u16)> {
        let banner = std::str::from_utf8(self.take(BANNER_LEN)?).ok()?;
        let (major, minor) = banner.strip_prefix("RFB ")?.trim_end().split_once('.')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    }
}

impl Handshake {
    /// Follows the handshake (RFC 6143, section 7.1) to the challenge and the
    /// response. TightVNC first sends lists of tunnels and of authentication
    /// methods.
    fn record(&self) -> Option<Vnc> {
        const VNC: u8 = 2;
        const TIGHT: u8 = 16;
        const CAPABILITY: usize = 16;
        let mut server = Reader {
            data: &self.from_server,
        };
        let mut client = Reader {
            data: &self.from_client,
        };
        server.version()?;
        // The client answers with the version both use.
        if client.version()? < (3, 7) {
            if server.word()? != u32::from(VNC) {
                return None;
            }
        } else {
            let types = server.byte()?;
            server.take(usize::from(types))?;
            match client.byte()? {
                VNC => {}
                TIGHT => {
                    let tunnels = usize::try_from(server.word()?).ok()?;
                    server.take(tunnels.checked_mul(CAPABILITY)?)?;
                    if tunnels > 0 {
                        client.word()?;
                    }
                    let methods = usize::try_from(server.word()?).ok()?;
                    server.take(methods.checked_mul(CAPABILITY)?)?;
                    if methods == 0 || client.word()? != u32::from(VNC) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        Some(Vnc {
            challenge: server.take(CHALLENGE)?.try_into().ok()?,
            response: client.take(CHALLENGE)?.try_into().ok()?,
        })
    }
}

fn records(artifact: &Artifact) -> Result<(Vec<Vnc>, net::End), ExtractError> {
    let mut connections: BTreeMap<(SocketAddr, SocketAddr), Handshake> = BTreeMap::new();
    let mut values: Vec<Vnc> = Vec::new();
    let mut keep = |handshake: &Handshake| {
        if let Some(value) = handshake.record()
            && !values.contains(&value)
        {
            values.push(value);
        }
    };
    let end = net::scan_datagrams(artifact.primary(), |datagram| {
        if datagram.protocol != Protocol::Tcp {
            return;
        }
        let (source, destination) = (datagram.source, datagram.destination);
        let key = (source.min(destination), source.max(destination));
        let banner = datagram.payload.starts_with(BANNER) && datagram.payload.len() >= BANNER_LEN;
        let known = connections.get(&key);
        // The server speaks first, on whatever port it listens.
        let starts = banner
            && known.is_none_or(|known| known.server == source || !known.from_client.is_empty());
        if starts {
            let handshake = Handshake {
                server: source,
                from_server: datagram.payload.to_vec(),
                from_client: Vec::new(),
            };
            if let Some(previous) = connections.insert(key, handshake) {
                keep(&previous);
            }
            return;
        }
        if datagram.restart {
            if let Some(previous) = connections.remove(&key) {
                keep(&previous);
            }
            return;
        }
        if let Some(handshake) = connections.get_mut(&key) {
            let sent = if handshake.server == source {
                &mut handshake.from_server
            } else {
                &mut handshake.from_client
            };
            let room = MAX_HANDSHAKE.saturating_sub(sent.len());
            sent.extend_from_slice(&datagram.payload[..datagram.payload.len().min(room)]);
        }
    })?;
    connections.values().for_each(&mut keep);
    Ok((values, end))
}

pub struct VncExtractor;

impl Extractor for VncExtractor {
    fn slug(&self) -> &'static str {
        Vnc::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match records(artifact) {
            Ok((values, _)) if !values.is_empty() => Probe::yes("VNC challenge-response exchange"),
            Ok((_, end)) => end.probe(),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (values, end) = records(artifact)?;
        if values.is_empty() {
            return Err(end.error("no VNC challenge-response pair found"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
