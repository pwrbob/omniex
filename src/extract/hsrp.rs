//! HSRP, HSRPv2, GLBP and VRRP MD5 authentication extraction.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, net};
use crate::types::HSRP_MAX_PACKET as MAX_PACKET;
use crate::types::Hsrp;
use crate::{HashType, HashValue};

const HSRP_PORT: u16 = 1985;
const HSRP_IPV6_PORT: u16 = 2029;
const GLBP_PORT: u16 = 3222;
const PROTOCOL_VRRP: u8 = 112;

fn version_one(data: &[u8]) -> Option<Hsrp> {
    if data.len() < 50 || data[0] > 1 || data[20] != 4 {
        return None;
    }
    let length = usize::from(data[21]);
    if length < 16 {
        return None;
    }
    let end = 20usize.checked_add(2)?.checked_add(length)?;
    if end > data.len() {
        return None;
    }
    let start = end - 16;
    let digest: [u8; 16] = data[start..end].try_into().ok()?;
    let mut salt = data[..start].to_vec();
    salt.resize(start + 16, 0);
    Some(Hsrp {
        packet: salt,
        digest,
    })
}

fn version_two(data: &[u8]) -> Option<Hsrp> {
    let mut offset = 0;
    let mut salt = Vec::new();
    let mut digest = None;
    let mut saw_group = false;
    while offset + 2 <= data.len() {
        let kind = data[offset];
        let length = usize::from(data[offset + 1]);
        let total = length.checked_add(2)?;
        if total < 2 || offset + total > data.len() {
            break;
        }
        match kind {
            1 => {
                salt.extend_from_slice(&data[offset..offset + total]);
                saw_group = true;
            }
            4 => {
                if length < 16 {
                    return None;
                }
                let value = &data[offset..offset + total];
                let start = value.len() - 16;
                digest = Some(<[u8; 16]>::try_from(&value[start..]).ok()?);
                salt.extend_from_slice(&value[..start]);
                salt.extend_from_slice(&[0u8; 16]);
            }
            _ => break,
        }
        offset += total;
    }
    if !saw_group {
        return None;
    }
    Some(Hsrp {
        packet: salt,
        digest: digest?,
    })
}

fn record(data: &[u8]) -> Option<Hsrp> {
    version_one(data).or_else(|| version_two(data))
}

/// Reads a GLBP packet whose first TLV is an MD5 key-chain authentication, as
/// pcap2john.py does. The digest covers the IPv4 source address, padded to its
/// own size, in its place, and the TLVs after it.
fn glbp(data: &[u8], source: &[u8]) -> Option<Hsrp> {
    const HEADER: usize = 20;
    const AFTER_DIGEST: usize = HEADER + 16;
    if data.len() < 40 || data[0] != 1 || data[12] != 3 || data[14..16] != [3, 20] {
        return None;
    }
    let mut packet = data[..HEADER].to_vec();
    packet.extend_from_slice(source);
    packet.extend_from_slice(&[0; 12]);
    let mut offset = AFTER_DIGEST;
    while let Some([1 | 2 | 4, length]) = data.get(offset..offset + 2) {
        let length = usize::from(*length);
        let Some(value) = data.get(offset..offset + length).filter(|_| length >= 2) else {
            break;
        };
        packet.extend_from_slice(value);
        offset += length;
    }
    Some(Hsrp {
        packet,
        digest: data[HEADER..AFTER_DIGEST].try_into().ok()?,
    })
}

/// Whether a VRRP packet is of version 2 with Cisco's MD5 authentication.
fn is_vrrp_md5(data: &[u8]) -> bool {
    data.first() == Some(&0x21) && data.get(4) == Some(&254)
}

/// Reads a VRRP packet as John's vrrp2john.py did: the digest is at the end and
/// covers the header, the address and the empty authentication data, with the
/// checksum zeroed. pcap2john.py, which replaced it, leaves the digest in the
/// salt, so its lines never crack. How several addresses are covered is not
/// known.
fn vrrp(data: &[u8]) -> Option<Hsrp> {
    const COVERED: usize = 20;
    const CHECKSUM: std::ops::Range<usize> = 6..8;
    const SHORTEST: usize = 40;
    if data.len() < SHORTEST || data[3] != 1 {
        return None;
    }
    let mut packet = data[..COVERED].to_vec();
    packet[CHECKSUM].fill(0);
    Some(Hsrp {
        packet,
        digest: *data.last_chunk()?,
    })
}

struct Found {
    values: Vec<Hsrp>,
    left_out: LeftOut,
    end: net::End,
}

fn scan_records(artifact: &Artifact) -> Result<Found, ExtractError> {
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    let mut left_out = LeftOut::default();
    let end = net::scan_ip(artifact.primary(), |ip| {
        let value = if ip.protocol == PROTOCOL_VRRP && is_vrrp_md5(ip.payload) {
            let value = vrrp(ip.payload);
            if value.is_none() && ip.whole {
                left_out.add("VRRP packets with MD5 authentication and not one address");
            }
            value
        } else if ip.protocol == net::PROTOCOL_UDP {
            let Some((source, destination, data)) = net::udp(ip.payload) else {
                return;
            };
            let uses = |port| source == port || destination == port;
            if uses(HSRP_PORT) || uses(HSRP_IPV6_PORT) {
                record(data)
            } else if uses(GLBP_PORT) && ip.version == 4 {
                glbp(data, &ip.source[..4])
            } else {
                None
            }
        } else {
            None
        };
        let Some(value) = value else {
            return;
        };
        if !ip.whole {
            left_out.add("HSRP packets that the capture cut");
        } else if seen.insert((value.packet.clone(), value.digest)) {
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
fn split_too_long(values: Vec<Hsrp>) -> (Vec<Hsrp>, usize) {
    let found = values.len();
    let too_long = |value: &Hsrp| value.packet.len() > MAX_PACKET;
    let values: Vec<_> = values
        .into_iter()
        .filter(|value| !too_long(value))
        .collect();
    let skipped = found - values.len();
    (values, skipped)
}

fn probe_records(artifact: &Artifact) -> Probe {
    match scan_records(artifact) {
        Ok(found) if !found.values.is_empty() => {
            Probe::yes("HSRP, GLBP or VRRP MD5 authentication records")
        }
        Ok(found) => found.end.probe(),
        Err(ExtractError::Unsupported(_)) => Probe::No,
        Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
    }
}

/// Extractor for HSRP MD5 authentication hashes.
pub struct HsrpExtractor;

impl Extractor for HsrpExtractor {
    fn slug(&self) -> &'static str {
        Hsrp::SLUG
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
                "HSRP packets longer than the {MAX_PACKET} bytes the tools read"
            ));
        }
        left_out.report(artifact, !values.is_empty())?;
        if values.is_empty() {
            return Err(found.end.error("no HSRP MD5 authentication records"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
