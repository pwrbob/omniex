//! PPP MSCHAPv2 exchange extraction.

use std::collections::BTreeMap;

use pgp::crypto::hash::HashAlgorithm;

use super::chap::ppp;
use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, net};
use crate::types::Mschapv2;
use crate::{HashType, HashValue, Render, RenderOptions, Tool};

pub struct Mschapv2Extractor;

fn values(artifact: &Artifact) -> Result<(Vec<Mschapv2>, LeftOut, net::End), ExtractError> {
    let (exchanges, end) = ppp::exchanges(artifact)?;
    let mut records = BTreeMap::new();
    let mut left_out = LeftOut::default();
    for exchange in exchanges {
        if exchange.challenge.len() != 16 || exchange.response.len() != 49 {
            continue;
        }
        if exchange.response[16..24] != [0; 8] {
            left_out.add("MSCHAPv2 logins with a non-zero reserved field");
            continue;
        }
        let name = &exchange.name;
        // The response covers the name without its domain.
        let user = match name.iter().position(|byte| *byte == b'\\') {
            Some(separator) => &name[separator + 1..],
            None => name,
        };
        let text = std::str::from_utf8(name).ok().filter(|name| {
            !name.contains(|c: char| c == ':' || c.is_control())
                && user.len() <= Mschapv2::MAX_USERNAME
        });
        let truncated = |_| ExtractError::Invalid("truncated MSCHAPv2 exchange".to_owned());
        let server: [u8; 16] = exchange.challenge[..].try_into().map_err(truncated)?;
        let peer: [u8; 16] = exchange.response[..16].try_into().map_err(truncated)?;
        let nt_response = exchange.response[24..48].try_into().map_err(truncated)?;
        let value = match text.map(Mschapv2::split_account) {
            Some((domain, username)) => Mschapv2 {
                domain,
                username,
                server_challenge: Some(server),
                nt_response,
                peer_challenge: Some(peer),
                challenge_hash: None,
            },
            // A name the line cannot hold goes into the hash of the
            // challenges (RFC 2759, section 8.2).
            None => {
                let hash = HashAlgorithm::SHA1
                    .digest(&[&peer[..], &server, user].concat())
                    .map_err(|error| ExtractError::Invalid(error.to_string()))?;
                Mschapv2 {
                    domain: None,
                    username: String::new(),
                    server_challenge: None,
                    nt_response,
                    peer_challenge: None,
                    challenge_hash: Some(hash[..8].try_into().map_err(truncated)?),
                }
            }
        };
        let options = RenderOptions {
            tool: Tool::John,
            ..RenderOptions::default()
        };
        records.entry(value.render_value(&options)).or_insert(value);
    }
    let values = records.into_values().collect();
    Ok((values, left_out, end))
}

impl Extractor for Mschapv2Extractor {
    fn slug(&self) -> &'static str {
        Mschapv2::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match ppp::exchanges(artifact) {
            Ok((exchanges, _))
                if exchanges
                    .iter()
                    .any(|value| value.challenge.len() == 16 && value.response.len() == 49) =>
            {
                Probe::yes("PPP MSCHAPv2 challenge-response")
            }
            Ok((_, end)) => end.probe(),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (values, left_out, end) = values(artifact)?;
        left_out.report(artifact, !values.is_empty())?;
        if values.is_empty() {
            return Err(end.error("no PPP MSCHAPv2 exchanges"));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
