//! OSPFv2 and RIPv2 MD5 authentication extraction from packet captures.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, net};
use crate::types::OSPF_MD5_MAX_PACKET as MAX_PACKET;
use crate::types::OspfMd5;
use crate::{HashType, HashValue};

/// Why a signed packet is left out.
const HMAC: &str = "OSPFv2/RIPv2 packets signed with HMAC-SHA";
const CUT: &str = "OSPFv2/RIPv2 packets that the capture cut";

struct Found {
    values: Vec<OspfMd5>,
    left_out: LeftOut,
    end: net::End,
}

fn scan_records(artifact: &Artifact) -> Result<Found, ExtractError> {
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    let mut left_out = LeftOut::default();
    let end = net::scan_ip(artifact.primary(), |ip| {
        let record = match ip.protocol {
            PROTOCOL_OSPF => ospf(ip.payload),
            net::PROTOCOL_UDP => match net::udp(ip.payload) {
                Some((source, destination, data)) if source == 520 || destination == 520 => {
                    rip(data)
                }
                _ => None,
            },
            _ => None,
        };
        match record {
            _ if record.is_some() && !ip.whole => left_out.add(CUT),
            Some(Ok(value)) if seen.insert((value.packet.clone(), value.digest)) => {
                values.push(value);
            }
            Some(Err(reason)) => left_out.add(reason),
            _ => {}
        }
    })?;
    Ok(Found {
        values,
        left_out,
        end,
    })
}

/// Reads a signed OSPFv2 packet (RFC 2328, appendix D.3), whose header gives
/// the size of the digest after it.
fn ospf(data: &[u8]) -> Option<Result<OspfMd5, &'static str>> {
    if data.len() < 24 || data[0] != 2 || data[14..16] != [0, 2] {
        return None;
    }
    if usize::from(data[19]) != MD5_LEN {
        return Some(Err(HMAC));
    }
    let length = usize::from(u16::from_be_bytes([data[2], data[3]]));
    signed(data, length)
}

/// Reads a signed RIPv2 packet (RFC 4822, section 2). The authentication
/// length counts the digest, or as older routers do, its 4-byte header too.
fn rip(data: &[u8]) -> Option<Result<OspfMd5, &'static str>> {
    if data.len() < 24 || data[1] != 2 || data[4..8] != [0xff, 0xff, 0, 3] {
        return None;
    }
    if !matches!(usize::from(data[11]), MD5_LEN | 20) {
        return Some(Err(HMAC));
    }
    let length = usize::from(u16::from_be_bytes([data[8], data[9]]));
    if data
        .get(length..length + 4)
        .is_some_and(|trailer| trailer != [0xff, 0xff, 0, 1])
    {
        return None;
    }
    signed(data, length + 4)
}

const MD5_LEN: usize = 16;
const PROTOCOL_OSPF: u8 = 89;

/// The packet up to `length` and the digest after it.
fn signed(data: &[u8], length: usize) -> Option<Result<OspfMd5, &'static str>> {
    if length < 24 {
        return None;
    }
    let digest = data
        .get(length..length + MD5_LEN)
        .and_then(|digest| digest.try_into().ok());
    Some(match digest {
        Some(digest) => Ok(OspfMd5 {
            packet: data[..length].to_vec(),
            digest,
        }),
        None => Err(CUT),
    })
}

/// Separates the records the tools read from the number that are too long.
fn split_too_long(values: Vec<OspfMd5>) -> (Vec<OspfMd5>, usize) {
    let found = values.len();
    let too_long = |value: &OspfMd5| value.packet.len() > MAX_PACKET;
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
            Probe::yes("OSPFv2/RIPv2 MD5 authentication records")
        }
        Ok(found) => found.end.probe(),
        Err(ExtractError::Unsupported(_)) => Probe::No,
        Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
    }
}

/// Extractor for OSPFv2 and RIPv2 MD5 authentication hashes.
pub struct OspfMd5Extractor;

impl Extractor for OspfMd5Extractor {
    fn slug(&self) -> &'static str {
        OspfMd5::SLUG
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
                "OSPFv2/RIPv2 packets longer than the {MAX_PACKET} bytes the tools read"
            ));
        }
        left_out.report(artifact, !values.is_empty())?;
        if values.is_empty() {
            return Err(found
                .end
                .error("no OSPFv2/RIPv2 MD5 authentication records"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
