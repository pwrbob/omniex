//! TCP MD5 signature extraction from packet captures.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, net};
use crate::types::TCP_MD5_MAX_PACKET as MAX_PACKET;
use crate::types::TcpMd5;
use crate::{HashType, HashValue};

fn tcp_option_md5(header: &[u8]) -> Option<[u8; 16]> {
    let mut offset = 20;
    while offset < header.len() {
        let kind = header[offset];
        if kind == 0 {
            return None;
        }
        if kind == 1 {
            offset += 1;
            continue;
        }
        let length = usize::from(*header.get(offset + 1)?);
        if length < 2 || offset + length > header.len() {
            return None;
        }
        if kind == 19 {
            if length != 18 {
                return None;
            }
            return header[offset + 2..offset + 18].try_into().ok();
        }
        offset += length;
    }
    None
}

struct Found {
    values: Vec<TcpMd5>,
    left_out: LeftOut,
    end: net::End,
}

/// The bytes the signature covers (RFC 2385, section 2.0) before the key: a
/// pseudo-header, the header without its options and checksum, and the data.
fn signed(ip: &net::Ip<'_>, header: &[u8], payload: &[u8]) -> Vec<u8> {
    let total = header.len() + payload.len();
    let mut data = Vec::with_capacity(60 + payload.len());
    if ip.version == 4 {
        data.extend_from_slice(&ip.source[..4]);
        data.extend_from_slice(&ip.destination[..4]);
        data.extend_from_slice(&[0, ip.protocol]);
        data.extend_from_slice(&(total as u16).to_be_bytes());
    } else {
        // RFC 8200, section 8.1.
        data.extend_from_slice(&ip.source);
        data.extend_from_slice(&ip.destination);
        data.extend_from_slice(&(total as u32).to_be_bytes());
        data.extend_from_slice(&[0, 0, 0, ip.protocol]);
    }
    data.extend_from_slice(&header[..16]);
    data.extend_from_slice(&[0; 4]);
    data.extend_from_slice(payload);
    data
}

fn scan_records(artifact: &Artifact) -> Result<Found, ExtractError> {
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    let mut left_out = LeftOut::default();
    let end = net::scan_ip(artifact.primary(), |ip| {
        if ip.protocol != net::PROTOCOL_TCP {
            return;
        }
        let Some((header, payload)) = net::tcp(ip.payload) else {
            return;
        };
        let Some(digest) = tcp_option_md5(header) else {
            return;
        };
        if !ip.whole {
            left_out.add("TCP segments that the capture cut");
            return;
        }
        let packet = signed(ip, header, payload);
        if seen.insert((packet.clone(), digest)) {
            values.push(TcpMd5 { packet, digest });
        }
    })?;
    Ok(Found {
        values,
        left_out,
        end,
    })
}

/// Separates the records the tools read from the number that are too long.
fn split_too_long(values: Vec<TcpMd5>) -> (Vec<TcpMd5>, usize) {
    let found = values.len();
    let too_long = |value: &TcpMd5| value.packet.len() > MAX_PACKET;
    let values: Vec<_> = values
        .into_iter()
        .filter(|value| !too_long(value))
        .collect();
    let skipped = found - values.len();
    (values, skipped)
}

fn probe_records(artifact: &Artifact) -> Probe {
    match scan_records(artifact) {
        Ok(found) if !found.values.is_empty() => Probe::yes("TCP MD5 signature records"),
        Ok(found) => found.end.probe(),
        Err(ExtractError::Unsupported(_)) => Probe::No,
        Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
    }
}

/// Extractor for TCP MD5 signatures.
pub struct TcpMd5Extractor;

impl Extractor for TcpMd5Extractor {
    fn slug(&self) -> &'static str {
        TcpMd5::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe_records(artifact)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let found = scan_records(artifact)?;
        let (values, too_long) = split_too_long(found.values);
        let mut left_out = found.left_out;
        for _ in 0..too_long {
            left_out.add(format!(
                "TCP segments longer than the {MAX_PACKET} bytes the tools read"
            ));
        }
        left_out.report(artifact, !values.is_empty())?;
        if values.is_empty() {
            return Err(found.end.error("no TCP MD5 signature records"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
