//! Dogechain.info wallet extraction.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, json};
use crate::types::Dogechain;
use crate::{HashType, HashValue};

pub struct DogechainExtractor;

/// Bytes hashcat reads; a wallet with one address has no more.
const PAYLOAD_SIZE: usize = 240;
const SALT_SIZE: usize = 16;

fn decode(map: &Map<String, Value>, field: &str) -> Result<Vec<u8>, ExtractError> {
    let text = map
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ExtractError::Invalid(format!("missing Dogechain `{field}`")))?;
    STANDARD
        .decode(text)
        .map_err(|_| ExtractError::Invalid(format!("invalid Dogechain `{field}` base64")))
}

fn record(value: &Value) -> Result<Option<Dogechain>, ExtractError> {
    let Some(map) = value
        .as_object()
        .filter(|map| map.contains_key("payload") && map.contains_key("salt"))
    else {
        return Ok(None);
    };
    if let Some(cipher) = map.get("cipher").and_then(Value::as_str)
        && cipher != "AES-CBC"
    {
        return Err(ExtractError::Unsupported(format!(
            "unsupported Dogechain cipher `{cipher}`"
        )));
    }
    let iterations = map
        .get("pbkdf2_iterations")
        .and_then(Value::as_u64)
        .ok_or_else(|| ExtractError::Invalid("missing Dogechain iterations".to_owned()))?;
    let iterations = u32::try_from(iterations)
        .map_err(|_| ExtractError::Invalid("Dogechain iterations are too large".to_owned()))?;
    if iterations == 0 {
        return Err(ExtractError::Invalid(
            "Dogechain iterations must be positive".to_owned(),
        ));
    }
    let mut data = decode(map, "payload")?;
    if data.len() < PAYLOAD_SIZE || !data.len().is_multiple_of(16) {
        return Err(ExtractError::Unsupported(
            "unsupported Dogechain payload size".to_owned(),
        ));
    }
    data.truncate(PAYLOAD_SIZE);
    let salt = decode(map, "salt")?;
    if salt.len() != SALT_SIZE {
        return Err(ExtractError::Invalid(
            "Dogechain salt must be 16 bytes".to_owned(),
        ));
    }
    Ok(Some(Dogechain {
        kind: 0,
        iterations,
        data,
        salt,
    }))
}

fn parse(artifact: &Artifact) -> Result<Vec<Dogechain>, ExtractError> {
    let document = json::document(artifact, "Dogechain wallet")?;
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    json::walk(&document, &mut |value| match record(value) {
        Ok(Some(hash)) if !hashes.contains(&hash) => hashes.push(hash),
        Ok(_) => {}
        Err(error) => left_out.add(format!(
            "Dogechain wallet records that cannot be used: {error}"
        )),
    });
    left_out.report(artifact, !hashes.is_empty())?;
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "not a Dogechain wallet".to_owned(),
        ));
    }
    Ok(hashes)
}

impl Extractor for DogechainExtractor {
    fn slug(&self) -> &'static str {
        Dogechain::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Dogechain wallet JSON"),
            Err(error) => json::probe_failure(artifact, &error, &["pbkdf2_iterations"]),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
