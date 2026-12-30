//! EIGRP MD5 and HMAC-SHA-256 authentication extraction.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, net};
use crate::types::EIGRP_MAX_PACKET as MAX_PACKET;
use crate::types::Eigrp;
use crate::{HashType, HashValue};

const PROTOCOL_EIGRP: u8 = 88;

/// What the MD5 digest covers after the key: the TLVs that follow the
/// authentication TLV, without the last 20 bytes. This holds for hellos with
/// and without a sequence or peer topology TLV, whose shortened copies
/// pcap2john.py lists one by one, and for updates.
fn extra_salt(data: &[u8]) -> Option<Vec<u8>> {
    const AFTER_AUTHENTICATION: usize = 60;
    const UNSIGNED: usize = 20;
    let end = data.len().checked_sub(UNSIGNED)?;
    data.get(AFTER_AUTHENTICATION..end)
        .filter(|extra| !extra.is_empty())
        .map(<[u8]>::to_vec)
}

fn zero_occurrences(data: &mut [u8], needle: &[u8]) {
    if needle.is_empty() || needle.len() > data.len() {
        return;
    }
    for start in 0..=data.len() - needle.len() {
        if &data[start..start + needle.len()] == needle {
            data[start..start + needle.len()].fill(0);
        }
    }
}

fn record(ip: &net::Ip<'_>) -> Option<Eigrp> {
    let data = ip.payload;
    if data.len() < 40 || data[0] != 2 {
        return None;
    }
    let opcode = data[1];
    let flags = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if opcode == 1 && flags == 1 {
        return None;
    }
    if u16::from_be_bytes([data[20], data[21]]) != 2 {
        return None;
    }
    let algorithm = u16::from_be_bytes([data[24], data[25]]);
    if algorithm != 2 && algorithm != 3 {
        return None;
    }
    let hash_length = usize::from(u16::from_be_bytes([data[26], data[27]]));
    if !matches!(hash_length, 16 | 32) || data.len() < 44 + hash_length {
        return None;
    }
    let hash = &data[44..44 + hash_length];

    let mut frame = Vec::new();
    if algorithm == 2 {
        frame.extend_from_slice(&data[..2]);
        frame.extend_from_slice(&[0u8; 4]);
        frame.extend_from_slice(&data[6..44]);
    } else {
        frame.extend_from_slice(&data[..2]);
        frame.extend_from_slice(&[0u8; 4]);
        frame.extend_from_slice(&data[6..]);
        zero_occurrences(&mut frame, hash);
    }

    // HMAC-SHA-256 covers the whole packet instead.
    let extra = (algorithm == 2).then(|| extra_salt(data)).flatten();
    Some(Eigrp {
        algorithm: algorithm as u8,
        packet: frame,
        extra,
        // Only HMAC-SHA-256 uses the address, and John splits a line at the
        // colons of an IPv6 one.
        address: (ip.version == 4).then(|| ip.source_address().to_string()),
        digest: hash.to_vec(),
    })
}

struct Found {
    values: Vec<Eigrp>,
    left_out: LeftOut,
    end: net::End,
}

fn scan_records(artifact: &Artifact) -> Result<Found, ExtractError> {
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    let mut left_out = LeftOut::default();
    let end = net::scan_ip(artifact.primary(), |ip| {
        if ip.protocol != PROTOCOL_EIGRP {
            return;
        }
        let Some(value) = record(ip) else {
            return;
        };
        if !ip.whole {
            left_out.add("EIGRP packets that the capture cut");
        } else if value.algorithm == 3 && value.address.is_none() {
            left_out
                .add("EIGRP packets with HMAC-SHA-256 over IPv6, whose address John cannot read");
        } else if seen.insert(value.john()) {
            values.push(value);
        }
    })?;
    Ok(Found {
        values,
        left_out,
        end,
    })
}

/// Separates the records the tools read from the number that are too long.
fn split_too_long(values: Vec<Eigrp>) -> (Vec<Eigrp>, usize) {
    let found = values.len();
    let too_long = |value: &Eigrp| {
        value.packet.len() > MAX_PACKET
            || value
                .extra
                .as_ref()
                .is_some_and(|extra| extra.len() > MAX_PACKET)
    };
    let values: Vec<_> = values
        .into_iter()
        .filter(|value| !too_long(value))
        .collect();
    let skipped = found - values.len();
    (values, skipped)
}

fn probe_records(artifact: &Artifact) -> Probe {
    match scan_records(artifact) {
        Ok(found) if !found.values.is_empty() => Probe::yes("EIGRP authentication records"),
        Ok(found) => found.end.probe(),
        Err(ExtractError::Unsupported(_)) => Probe::No,
        Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
    }
}

/// Extractor for EIGRP authentication hashes.
pub struct EigrpExtractor;

impl Extractor for EigrpExtractor {
    fn slug(&self) -> &'static str {
        Eigrp::SLUG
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
                "EIGRP packets longer than the {MAX_PACKET} bytes the tools read"
            ));
        }
        left_out.report(artifact, !values.is_empty())?;
        if values.is_empty() {
            return Err(found.end.error("no EIGRP authentication records"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
