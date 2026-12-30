//! Blockchain.com second-password wallet extraction.

use std::str;

use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, json};
use crate::types::BlockchainSecond;
use crate::{HashType, HashValue, Parse, ParseOptions};

pub struct BlockchainSecondExtractor;

fn uuid_bytes(text: &str) -> Option<[u8; 16]> {
    let parts: Vec<&str> = text.split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return None;
    }
    let joined = parts.concat();
    let bytes = hex::decode(joined).ok()?;
    bytes.as_slice().try_into().ok()
}

fn record(map: &Value) -> Result<Option<BlockchainSecond>, ExtractError> {
    let Some(digest) = map.get("dpasswordhash").and_then(Value::as_str) else {
        return Ok(None);
    };
    if map.get("double_encryption").and_then(Value::as_bool) == Some(false) {
        return Ok(None);
    }
    let digest = hex::decode(digest)
        .map_err(|_| ExtractError::Invalid("invalid Blockchain dpasswordhash".to_owned()))?;
    let shared_key = map
        .get("sharedKey")
        .and_then(Value::as_str)
        .ok_or_else(|| ExtractError::Invalid("missing Blockchain sharedKey".to_owned()))?;
    let salt = uuid_bytes(shared_key)
        .ok_or_else(|| ExtractError::Invalid("invalid Blockchain sharedKey UUID".to_owned()))?;
    let iterations = map
        .get("options")
        .and_then(|options| options.get("pbkdf2_iterations"))
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            ExtractError::Unsupported("missing Blockchain second-password iterations".to_owned())
        })?;
    let iterations = u32::try_from(iterations).map_err(|_| {
        ExtractError::Invalid("Blockchain second-password iterations are too large".to_owned())
    })?;
    if iterations == 0 {
        return Err(ExtractError::Unsupported(
            "Blockchain second-password iterations are unavailable".to_owned(),
        ));
    }
    let digest = digest.try_into().map_err(|_| {
        ExtractError::Invalid("Blockchain second-password digest must be 32 bytes".to_owned())
    })?;
    Ok(Some(BlockchainSecond::new(digest, salt, iterations)))
}

fn line_blobs(text: &str, hashes: &mut Vec<BlockchainSecond>) {
    for line in text.lines() {
        let line = line.trim_matches(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '{' | '}' | '[' | ']')
        });
        if line.len() != 80 || !line.starts_with("YnM6") {
            continue;
        }
        if let Ok(hash) = BlockchainSecond::parse(line, &ParseOptions::default())
            && hash.checksum == hash.expected_checksum()
        {
            hashes.push(hash);
        }
    }
}

fn parse(artifact: &Artifact) -> Result<Vec<BlockchainSecond>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let data = json::skip_bom(&data);
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    match serde_json::from_slice::<Value>(data) {
        Ok(document) => json::walk(&document, &mut |value| match record(value) {
            Ok(Some(hash)) if !hashes.contains(&hash) => hashes.push(hash),
            Ok(_) => {}
            Err(error) => left_out.add(format!(
                "Blockchain wallet records that cannot be used: {error}"
            )),
        }),
        Err(_) => {
            let text = str::from_utf8(data)
                .map_err(|_| ExtractError::Invalid("Blockchain wallet is not UTF-8".to_owned()))?;
            line_blobs(text, &mut hashes);
        }
    }
    left_out.report(artifact, !hashes.is_empty())?;
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no Blockchain second-password wallet found".to_owned(),
        ));
    }
    Ok(hashes)
}

impl Extractor for BlockchainSecondExtractor {
    fn slug(&self) -> &'static str {
        BlockchainSecond::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Blockchain second-password hash"),
            Err(error) => json::probe_failure(artifact, &error, &["dpasswordhash"]),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
