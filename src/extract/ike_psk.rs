//! IKEv1 aggressive-mode pre-shared-key extraction, MD5 and SHA-1 alike.

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe};
use crate::types::IkePsk;
use crate::{HashType, HashValue};

pub(crate) mod ike {
    //! IKEv1 aggressive-mode payload decoding shared by the IKE extractors.

    use std::collections::BTreeMap;

    use crate::extract::{Artifact, ExtractError, net};

    const IKE_PORT: u16 = 500;
    const IKE_NAT_PORT: u16 = 4500;
    const IKEV1_AGGRESSIVE: u8 = 4;

    /// The longest value John reads.
    const MAX_PAYLOAD: usize = 2048;

    const PAYLOAD_SA: u8 = 1;
    const PAYLOAD_KE: u8 = 4;
    const PAYLOAD_ID: u8 = 5;
    const PAYLOAD_HASH: u8 = 8;
    const PAYLOAD_NONCE: u8 = 10;

    /// One complete aggressive-mode exchange.
    pub(crate) struct Exchange {
        /// Responder key-exchange value.
        pub(crate) g_xr: Vec<u8>,
        /// Initiator key-exchange value.
        pub(crate) g_xi: Vec<u8>,
        /// Responder cookie.
        pub(crate) cky_r: [u8; 8],
        /// Initiator cookie.
        pub(crate) cky_i: [u8; 8],
        /// Initiator SA payload body.
        pub(crate) sai_b: Vec<u8>,
        /// Responder identification payload body.
        pub(crate) idir_b: Vec<u8>,
        /// Initiator nonce payload body.
        pub(crate) ni_b: Vec<u8>,
        /// Responder nonce payload body.
        pub(crate) nr_b: Vec<u8>,
        /// Responder HASH payload body.
        pub(crate) hash_r: Vec<u8>,
    }

    struct Packet {
        cky_i: [u8; 8],
        cky_r: [u8; 8],
        sa: Option<Vec<u8>>,
        ke: Option<Vec<u8>>,
        nonce: Option<Vec<u8>>,
        id: Option<Vec<u8>>,
        hash: Option<Vec<u8>>,
    }

    fn payloads(data: &[u8]) -> Option<Packet> {
        if data.len() < 28 {
            return None;
        }
        let version = data[17];
        if version >> 4 != 1 || data[18] != IKEV1_AGGRESSIVE {
            return None;
        }
        let total =
            usize::try_from(u32::from_be_bytes([data[24], data[25], data[26], data[27]])).ok()?;
        if total < 28 || total > data.len() {
            return None;
        }
        let mut packet = Packet {
            cky_i: data[..8].try_into().ok()?,
            cky_r: data[8..16].try_into().ok()?,
            sa: None,
            ke: None,
            nonce: None,
            id: None,
            hash: None,
        };
        let mut next = data[16];
        let mut offset = 28;
        while next != 0 {
            if offset + 4 > total {
                return None;
            }
            let length = usize::from(u16::from_be_bytes([data[offset + 2], data[offset + 3]]));
            if length < 4 || offset + length > total {
                return None;
            }
            let body = &data[offset + 4..offset + length];
            // Longer ones load in no tool, and a copy goes into each exchange.
            if body.len() > MAX_PAYLOAD {
                return None;
            }
            let body = body.to_vec();
            match next {
                PAYLOAD_SA => packet.sa = Some(body),
                PAYLOAD_KE => packet.ke = Some(body),
                PAYLOAD_ID => packet.id = Some(body),
                PAYLOAD_HASH => packet.hash = Some(body),
                PAYLOAD_NONCE => packet.nonce = Some(body),
                _ => {}
            }
            next = data[offset];
            offset += length;
        }
        Some(packet)
    }

    fn ike_payload(port: u16, data: &[u8]) -> &[u8] {
        if port == IKE_NAT_PORT && data.len() >= 4 && data[..4] == [0, 0, 0, 0] {
            &data[4..]
        } else {
            data
        }
    }

    /// Scans a capture for complete IKEv1 aggressive-mode exchanges.
    ///
    /// The boolean reports whether any IKEv1 aggressive-mode packet was seen,
    /// even when no complete exchange could be assembled.
    pub(crate) fn scan(
        artifact: &Artifact,
    ) -> Result<(Vec<Exchange>, bool, net::End), ExtractError> {
        let mut initiators: BTreeMap<[u8; 8], Packet> = BTreeMap::new();
        let mut responders: BTreeMap<([u8; 8], [u8; 8]), Packet> = BTreeMap::new();
        let mut saw_ike = false;

        let end = net::scan_ip(artifact.primary(), |ip| {
            if ip.protocol != net::PROTOCOL_UDP {
                return;
            }
            let Some((source, destination, data)) = net::udp(ip.payload) else {
                return;
            };
            let port = if source == IKE_PORT || source == IKE_NAT_PORT {
                source
            } else if destination == IKE_PORT || destination == IKE_NAT_PORT {
                destination
            } else {
                return;
            };
            let Some(packet) = payloads(ike_payload(port, data)) else {
                return;
            };
            saw_ike = true;
            if packet.cky_r == [0; 8] {
                if packet.sa.is_some() && packet.ke.is_some() && packet.nonce.is_some() {
                    initiators.entry(packet.cky_i).or_insert(packet);
                }
            } else if packet.ke.is_some()
                && packet.nonce.is_some()
                && packet.id.is_some()
                && packet.hash.is_some()
            {
                responders
                    .entry((packet.cky_i, packet.cky_r))
                    .or_insert(packet);
            }
        })?;

        let mut exchanges = Vec::new();
        for ((cky_i, cky_r), responder) in responders {
            let Some(initiator) = initiators.get(&cky_i) else {
                continue;
            };
            let (Some(g_xi), Some(ni_b), Some(sai_b)) = (
                initiator.ke.clone(),
                initiator.nonce.clone(),
                initiator.sa.clone(),
            ) else {
                continue;
            };
            let (Some(g_xr), Some(nr_b), Some(idir_b), Some(hash_r)) = (
                responder.ke.clone(),
                responder.nonce.clone(),
                responder.id.clone(),
                responder.hash.clone(),
            ) else {
                continue;
            };
            exchanges.push(Exchange {
                g_xr,
                g_xi,
                cky_r,
                cky_i,
                sai_b,
                idir_b,
                ni_b,
                nr_b,
                hash_r,
            });
        }
        Ok((exchanges, saw_ike, end))
    }
}

const LONG_HASH: &str = "IKEv1 exchanges with a hash other than MD5 and SHA-1";

/// Whether the tools read the exchange's hash: MD5 or SHA-1.
fn is_read(exchange: &ike::Exchange) -> bool {
    matches!(exchange.hash_r.len(), 16 | 20)
}

fn probe_records(artifact: &Artifact) -> Probe {
    match ike::scan(artifact) {
        Ok((exchanges, ..)) if exchanges.iter().any(is_read) => {
            Probe::yes("IKEv1 aggressive-mode exchange")
        }
        Ok((exchanges, ..)) if !exchanges.is_empty() => Probe::maybe(LONG_HASH),
        Ok((_, true, _)) => {
            Probe::maybe("IKEv1 aggressive-mode packets without a complete exchange")
        }
        Ok((_, false, end)) => end.probe(),
        Err(ExtractError::Unsupported(_)) => Probe::No,
        Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
    }
}

/// Extractor for IKEv1 aggressive-mode PSK responses.
pub struct IkePskExtractor;

impl Extractor for IkePskExtractor {
    fn slug(&self) -> &'static str {
        IkePsk::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe_records(artifact)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (exchanges, _, end) = ike::scan(artifact)?;
        let mut values: Vec<IkePsk> = Vec::new();
        let mut left_out = LeftOut::default();
        for exchange in exchanges {
            if !is_read(&exchange) {
                left_out.add(LONG_HASH);
                continue;
            }
            let value = IkePsk {
                g_xr: exchange.g_xr,
                g_xi: exchange.g_xi,
                cky_r: exchange.cky_r.to_vec(),
                cky_i: exchange.cky_i.to_vec(),
                sai_b: exchange.sai_b,
                idir_b: exchange.idir_b,
                ni_b: exchange.ni_b,
                nr_b: exchange.nr_b,
                hash_r: exchange.hash_r,
                nortel: false,
            };
            if !values.contains(&value) {
                values.push(value);
            }
        }
        left_out.report(artifact, !values.is_empty())?;
        if values.is_empty() {
            return Err(end.error("no IKEv1 aggressive-mode exchanges"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
