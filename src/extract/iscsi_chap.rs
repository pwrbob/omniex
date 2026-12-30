//! iSCSI CHAP MD5 extraction from packet captures.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::net::{self, Protocol};
use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe};
use crate::types::{Chap, IscsiChap};
use crate::{HashType, HashValue, ModeCompat};

const ISCSI_PORT: u16 = 3260;
const CHAP_ALGORITHM_MD5: &str = "5";
const MAX_STREAM: usize = 1024 * 1024;
/// The longest challenge a tool reads.
const MAX_CHALLENGE: usize = Chap::MAX_CHALLENGE;

/// One side of a connection: the bytes of the next PDU, and the challenge this
/// side sent, which the other side answers.
#[derive(Default)]
struct Direction {
    buffer: Vec<u8>,
    challenge: Option<(u8, Vec<u8>)>,
    /// The hash algorithm this side chose, when it is not MD5.
    algorithm: Option<String>,
}

/// A binary value (RFC 7143, section 6.1), in hexadecimal or base64.
pub(crate) fn decode_binary(text: &str) -> Option<Vec<u8>> {
    match text.get(..2) {
        Some("0b" | "0B") => STANDARD.decode(&text[2..]).ok(),
        _ => decode_hex(text),
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        out.push((high << 4) | low);
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn text_keys(data: &[u8]) -> BTreeMap<String, String> {
    let mut keys = BTreeMap::new();
    for entry in data.split(|byte| *byte == 0) {
        let Ok(text) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some((key, value)) = text.split_once('=') {
            keys.insert(key.trim().to_ascii_uppercase(), value.trim().to_owned());
        }
    }
    keys
}

/// One login: the target's or the initiator's challenge and its answer.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Login {
    pub(crate) response: [u8; 16],
    pub(crate) challenge: Vec<u8>,
    pub(crate) id: u8,
}

impl From<Login> for IscsiChap {
    fn from(login: Login) -> Self {
        Self {
            digest: login.response,
            challenge: login.challenge,
            chap_id: vec![login.id],
        }
    }
}

/// Extracts iSCSI CHAP MD5 exchanges from a packet capture.
pub struct IscsiChapExtractor;

struct Found {
    logins: BTreeSet<Login>,
    left_out: LeftOut,
    /// Whether any iSCSI traffic was seen.
    seen: bool,
    end: net::End,
}

fn scan(artifact: &Artifact) -> Result<Found, ExtractError> {
    let source = artifact.primary();
    if !net::is_capture(source) {
        return Err(ExtractError::Unsupported(
            "not an iSCSI CHAP capture".to_owned(),
        ));
    }
    let mut directions: BTreeMap<(SocketAddr, SocketAddr), Direction> = BTreeMap::new();
    let mut logins = BTreeSet::new();
    let mut left_out = LeftOut::default();
    let mut seen = false;
    let end = net::scan_datagrams(source, |datagram| {
        let (source, destination) = (datagram.source, datagram.destination);
        if datagram.protocol != Protocol::Tcp
            || source.port() != ISCSI_PORT && destination.port() != ISCSI_PORT
        {
            return;
        }
        seen = true;
        let direction = directions.entry((source, destination)).or_default();
        if datagram.restart {
            *direction = Direction::default();
        }
        let mut buffer = std::mem::take(&mut direction.buffer);
        buffer.extend_from_slice(datagram.payload);
        while let Some(pdu) = next_pdu(&mut buffer) {
            let fields = text_keys(&pdu);
            // The target names one algorithm of those the initiator offered.
            if let Some(algorithm) = fields.get("CHAP_A").filter(|list| !list.contains(',')) {
                directions
                    .entry((source, destination))
                    .or_default()
                    .algorithm = (algorithm != CHAP_ALGORITHM_MD5).then(|| algorithm.clone());
            }
            if let Some(response) = fields.get("CHAP_R") {
                let peer = directions.get(&(destination, source));
                // Either side may be the target that named it.
                let algorithm = [peer, directions.get(&(source, destination))]
                    .into_iter()
                    .flatten()
                    .find_map(|direction| direction.algorithm.as_deref());
                let response = decode_binary(response).map(<[u8; 16]>::try_from);
                match (
                    algorithm,
                    response,
                    peer.and_then(|peer| peer.challenge.clone()),
                ) {
                    (Some(algorithm), ..) => left_out.add(format!(
                        "iSCSI CHAP logins with hash algorithm {algorithm} instead of MD5"
                    )),
                    (None, Some(Ok(response)), Some((id, challenge))) => {
                        logins.insert(Login {
                            id,
                            challenge,
                            response,
                        });
                    }
                    (None, Some(Ok(_)), None) => {}
                    _ => left_out.add("iSCSI CHAP logins with a damaged value"),
                }
            }
            if let (Some(challenge), Some(id)) = (fields.get("CHAP_C"), fields.get("CHAP_I")) {
                // RFC 7143, section 12.1.3, allows 1024 bytes, John 128. A copy
                // goes into each login.
                let challenge = decode_binary(challenge)
                    .filter(|challenge| (1..=MAX_CHALLENGE).contains(&challenge.len()))
                    .zip(id.parse().ok());
                if challenge.is_none() {
                    left_out.add("iSCSI CHAP challenges that are damaged or over 128 bytes");
                }
                directions
                    .entry((source, destination))
                    .or_default()
                    .challenge = challenge.map(|(challenge, id)| (id, challenge));
            }
        }
        directions.entry((source, destination)).or_default().buffer = buffer;
    })?;
    Ok(Found {
        logins,
        left_out,
        seen,
        end,
    })
}

/// Takes the data segment of the next PDU (RFC 7143, section 11.2) once the
/// buffer holds all of it.
fn next_pdu(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    const HEADER: usize = 48;
    let header = buffer.get(..HEADER)?;
    let start = HEADER + usize::from(header[4]) * 4;
    let length = u32::from_be_bytes([0, header[5], header[6], header[7]]) as usize;
    let total = (start + length).next_multiple_of(4);
    if total > MAX_STREAM {
        buffer.clear();
        return None;
    }
    if buffer.len() < total {
        return None;
    }
    let pdu: Vec<u8> = buffer.drain(..total).collect();
    Some(pdu[start..start + length].to_vec())
}

/// The logins this extractor finds, for `chap`, which reads the same ones.
pub(crate) fn logins(artifact: &Artifact) -> (BTreeSet<Login>, LeftOut) {
    scan(artifact)
        .map(|found| (found.logins, found.left_out))
        .unwrap_or_default()
}

/// Whether hashcat loads one of the logins.
pub(crate) fn is_loaded(artifact: &Artifact) -> bool {
    logins(artifact)
        .0
        .into_iter()
        .any(|login| !IscsiChap::from(login).modes().is_empty())
}

impl Extractor for IscsiChapExtractor {
    fn slug(&self) -> &'static str {
        IscsiChap::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match scan(artifact) {
            Ok(_) if is_loaded(artifact) => Probe::yes("iSCSI CHAP MD5 login exchange"),
            Ok(found) if !found.logins.is_empty() => {
                Probe::maybe("iSCSI CHAP challenges of a length only `chap` writes")
            }
            Ok(found) if !found.left_out.is_empty() => {
                match found.left_out.report(artifact, false) {
                    Err(reason) => Probe::unsupported(reason.to_string()),
                    Ok(()) => Probe::No,
                }
            }
            Ok(found) if found.seen => {
                Probe::Maybe("iSCSI capture without a complete CHAP exchange".to_owned())
            }
            Ok(found) => found.end.probe(),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let found = scan(artifact)?;
        let mut values = Vec::new();
        let mut left_out = found.left_out;
        for login in found.logins {
            let value = IscsiChap::from(login);
            if value.modes().is_empty() {
                left_out.add(
                    "iSCSI CHAP logins whose challenge is not 16 bytes, which `--type chap` \
                     extracts for John",
                );
            } else {
                values.push(Box::new(value) as Box<dyn HashValue>);
            }
        }
        left_out.report(artifact, !values.is_empty())?;
        if values.is_empty() {
            return Err(found.end.error("no iSCSI CHAP exchanges"));
        }
        Ok(values)
    }
}
