//! Microsoft SNTP (Timeroast) authentication extraction.

use std::collections::BTreeSet;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, net};
use crate::types::SntpMs;
use crate::{HashType, HashValue};

const NTP_PORT: u16 = 123;
const NTP_HEADER: usize = 48;
const TIMEROAST_PACKET: usize = 68;

/// One reply, and whether its key identifier can only be that of an account.
struct Reply {
    value: SntpMs,
    account: bool,
}

/// Reads a reply whose authenticator is a key identifier and 16 bytes. A
/// domain controller puts the account's RID there, little-endian (MS-SNTP,
/// section 2.2.1), with a flag in the top bit; NTP servers with symmetric keys
/// put a small key number there, big-endian. `None` for the latter, whose
/// digest is computed in another way.
fn record(data: &[u8]) -> Option<Reply> {
    const FIRST_ACCOUNT: u32 = 1000;
    if data.len() != TIMEROAST_PACKET {
        return None;
    }
    let mode = data[0] & 0x07;
    let version = (data[0] >> 3) & 0x07;
    if mode != 4 || !(3..=4).contains(&version) {
        return None;
    }
    let key: [u8; 4] = data[NTP_HEADER..NTP_HEADER + 4].try_into().ok()?;
    if key[..2] == [0, 0] {
        return None;
    }
    let rid = u32::from_le_bytes(key) & 0x7fff_ffff;
    let digest: [u8; 16] = data[TIMEROAST_PACKET - 16..].try_into().ok()?;
    Some(Reply {
        value: SntpMs {
            digest,
            data: data[..NTP_HEADER].to_vec(),
        },
        account: (FIRST_ACCOUNT..1 << 24).contains(&rid),
    })
}

fn scan_records(artifact: &Artifact) -> Result<(Vec<Reply>, net::End), ExtractError> {
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    let end = net::scan_ip(artifact.primary(), |ip| {
        if ip.protocol != net::PROTOCOL_UDP {
            return;
        }
        let Some((source, destination, data)) = net::udp(ip.payload) else {
            return;
        };
        if source != NTP_PORT && destination != NTP_PORT {
            return;
        }
        let Some(reply) = record(data) else {
            return;
        };
        if seen.insert((reply.value.data.clone(), reply.value.digest)) {
            values.push(reply);
        }
    })?;
    Ok((values, end))
}

fn probe_records(artifact: &Artifact) -> Probe {
    match scan_records(artifact) {
        Ok((replies, _)) if replies.iter().any(|reply| reply.account) => {
            Probe::yes("MS SNTP authentication records")
        }
        Ok((replies, _)) if !replies.is_empty() => {
            Probe::maybe("NTP replies whose key identifier is not a usual account RID")
        }
        Ok((_, end)) => end.probe(),
        Err(ExtractError::Unsupported(_)) => Probe::No,
        Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
    }
}

/// Extractor for Microsoft SNTP authentication hashes.
pub struct SntpMsExtractor;

impl Extractor for SntpMsExtractor {
    fn slug(&self) -> &'static str {
        SntpMs::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe_records(artifact)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (values, end) = scan_records(artifact)?;
        if values.is_empty() {
            return Err(end.error("no MS SNTP authentication records"));
        }
        Ok(values
            .into_iter()
            .map(|reply| Box::new(reply.value) as Box<dyn HashValue>)
            .collect())
    }
}
