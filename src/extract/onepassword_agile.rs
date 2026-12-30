//! 1Password agilekeychain key extraction.

use std::str;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe};
use crate::types::OnepasswordAgile;
use crate::{HashType, HashValue};

pub struct OnepasswordAgileExtractor;

fn decode_base64(value: &str) -> Option<Vec<u8>> {
    let value =
        value.trim_matches(|character: char| character.is_whitespace() || character == '\0');
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value.trim_end_matches('=')))
        .ok()
}

fn keys(artifact: &Artifact) -> Result<Vec<OnepasswordAgile>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let text = str::from_utf8(&data).map_err(|_| {
        ExtractError::Invalid("1Password encryptionKeys.js is not UTF-8".to_owned())
    })?;
    let document: Value = serde_json::from_str(text)
        .map_err(|error| ExtractError::Invalid(format!("invalid 1Password JSON: {error}")))?;
    let list = document
        .get("list")
        .and_then(Value::as_array)
        .ok_or_else(|| ExtractError::Unsupported("missing 1Password key list".to_owned()))?;
    if list.is_empty() {
        return Err(ExtractError::Unsupported(
            "1Password key list is empty".to_owned(),
        ));
    }

    let mut keys = Vec::with_capacity(list.len());
    let mut left_out = LeftOut::default();
    for entry in list {
        match key(entry) {
            Ok(key) => keys.push(key),
            Err(error) => left_out.add(format!("1Password keys that cannot be used: {error}")),
        }
    }
    left_out.report(artifact, !keys.is_empty())?;
    Ok(keys)
}

fn key(entry: &Value) -> Result<OnepasswordAgile, ExtractError> {
    let data = entry
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| ExtractError::Invalid("missing 1Password key data".to_owned()))?;
    let data = decode_base64(data)
        .ok_or_else(|| ExtractError::Invalid("invalid 1Password key data".to_owned()))?;
    let iterations = entry
        .get("iterations")
        .and_then(Value::as_u64)
        .unwrap_or(1000);
    let iterations = u32::try_from(iterations)
        .ok()
        .filter(|iterations| *iterations > 0)
        .ok_or_else(|| ExtractError::Invalid("invalid 1Password iteration count".to_owned()))?;
    let (salt, data) = data
        .strip_prefix(b"Salted__")
        .and_then(|data| data.split_first_chunk::<8>())
        .filter(|(_, data)| data.len() == OnepasswordAgile::DATA_LEN)
        .ok_or_else(|| {
            ExtractError::Unsupported(format!(
                "a 1Password key is not a salted {}-byte key, the only kind that can be attacked",
                OnepasswordAgile::DATA_LEN
            ))
        })?;
    Ok(OnepasswordAgile {
        iterations,
        salt: *salt,
        data: data.to_vec(),
    })
}

impl Extractor for OnepasswordAgileExtractor {
    fn slug(&self) -> &'static str {
        OnepasswordAgile::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match keys(artifact) {
            Ok(_) => Probe::yes("1Password agilekeychain key list"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(keys(artifact)?
            .into_iter()
            .map(|key| Box::new(key) as Box<dyn HashValue>)
            .collect())
    }
}
