//! Stargazer Stellar wallet extraction.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, json};
use crate::types::Stellar;
use crate::{HashType, HashValue};

pub struct StellarExtractor;

const SALT_SIZE: usize = 16;
const IV_SIZE: usize = 12;
const CIPHERTEXT_SIZE: usize = 72;

fn record(value: &Value) -> Result<Option<Stellar>, ExtractError> {
    let Value::Array(fields) = value else {
        return Ok(None);
    };
    if fields.len() != 3 || fields[0].as_str() != Some("1") {
        return Ok(None);
    }
    let Value::Array(blob) = &fields[2] else {
        return Ok(None);
    };
    if blob.len() != 2 {
        return Ok(None);
    }
    let Some(salt) = fields[1].as_str() else {
        return Err(ExtractError::Invalid(
            "Stellar wallet salt is not a string".to_owned(),
        ));
    };
    let Some(iv) = blob[0].as_str() else {
        return Err(ExtractError::Invalid(
            "Stellar wallet IV is not a string".to_owned(),
        ));
    };
    let Some(ciphertext) = blob[1].as_str() else {
        return Err(ExtractError::Invalid(
            "Stellar wallet ciphertext is not a string".to_owned(),
        ));
    };
    let salt = STANDARD
        .decode(salt)
        .map_err(|_| ExtractError::Invalid("invalid Stellar wallet salt base64".to_owned()))?;
    let iv = STANDARD
        .decode(iv)
        .map_err(|_| ExtractError::Invalid("invalid Stellar wallet IV base64".to_owned()))?;
    let ciphertext = STANDARD.decode(ciphertext).map_err(|_| {
        ExtractError::Invalid("invalid Stellar wallet ciphertext base64".to_owned())
    })?;
    if salt.len() != SALT_SIZE {
        return Err(ExtractError::Invalid(
            "Stellar wallet salt must be 16 bytes".to_owned(),
        ));
    }
    if iv.len() != IV_SIZE {
        return Err(ExtractError::Invalid(
            "Stellar wallet IV must be 12 bytes".to_owned(),
        ));
    }
    if ciphertext.len() != CIPHERTEXT_SIZE {
        return Err(ExtractError::Invalid(
            "Stellar wallet ciphertext must be 72 bytes".to_owned(),
        ));
    }
    Ok(Some(Stellar {
        salt,
        iv,
        ciphertext,
    }))
}

fn parse(artifact: &Artifact) -> Result<Vec<Stellar>, ExtractError> {
    let document = json::document(artifact, "Stellar wallet")?;
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    json::walk(&document, &mut |value| match record(value) {
        Ok(Some(hash)) if !hashes.contains(&hash) => hashes.push(hash),
        Ok(_) => {}
        Err(error) => left_out.add(format!(
            "Stellar wallet records that cannot be used: {error}"
        )),
    });
    left_out.report(artifact, !hashes.is_empty())?;
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no Stargazer Stellar wallet found".to_owned(),
        ));
    }
    Ok(hashes)
}

impl Extractor for StellarExtractor {
    fn slug(&self) -> &'static str {
        Stellar::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Stargazer Stellar wallet"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
