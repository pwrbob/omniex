//! PPP MSCHAPv2 exchange extraction.

use std::collections::BTreeSet;

use super::chap::ppp;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Mschapv2;
use crate::{HashType, HashValue};

pub struct Mschapv2Extractor;

fn values(artifact: &Artifact) -> Result<Vec<Mschapv2>, ExtractError> {
    let mut records = BTreeSet::new();
    for exchange in ppp::exchanges(artifact)? {
        if exchange.challenge.len() != 16 || exchange.response.len() != 49 {
            continue;
        }
        if exchange.response[16..24] != [0; 8] {
            return Err(ExtractError::Invalid(
                "MSCHAPv2 response has a non-zero reserved field".to_owned(),
            ));
        }
        let (domain, username) = Mschapv2::split_account(&exchange.name);
        if username.len() > Mschapv2::MAX_USERNAME || exchange.name.contains([':', '\r', '\n']) {
            return Err(ExtractError::Invalid(
                "MSCHAPv2 user name cannot be written as a hash line".to_owned(),
            ));
        }
        let truncated = |_| ExtractError::Invalid("truncated MSCHAPv2 exchange".to_owned());
        records.insert((
            domain,
            username,
            exchange.challenge[..].try_into().map_err(truncated)?,
            exchange.response[24..48].try_into().map_err(truncated)?,
            exchange.response[..16].try_into().map_err(truncated)?,
        ));
    }
    Ok(records
        .into_iter()
        .map(
            |(domain, username, server_challenge, nt_response, peer_challenge)| Mschapv2 {
                domain,
                username,
                server_challenge: Some(server_challenge),
                nt_response,
                peer_challenge: Some(peer_challenge),
                challenge_hash: None,
            },
        )
        .collect())
}

impl Extractor for Mschapv2Extractor {
    fn slug(&self) -> &'static str {
        Mschapv2::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match ppp::exchanges(artifact) {
            Ok(exchanges)
                if exchanges
                    .iter()
                    .any(|value| value.challenge.len() == 16 && value.response.len() == 49) =>
            {
                Probe::yes("PPP MSCHAPv2 challenge-response")
            }
            Ok(_) => Probe::No,
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let values = values(artifact)?;
        if values.is_empty() {
            return Err(ExtractError::Unsupported(
                "no PPP MSCHAPv2 exchanges".to_owned(),
            ));
        }
        Ok(values
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
