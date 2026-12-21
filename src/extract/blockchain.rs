//! Blockchain.com wallet extraction.

use std::str;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Blockchain;
use crate::{HashType, HashValue};

pub struct BlockchainExtractor;

/// A version 1 wallet: a 16-byte IV and AES-CBC ciphertext, stored raw or
/// as base64 text such as `wallet.aes.json`.
fn v1_blob(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    let text: String = std::str::from_utf8(data)
        .unwrap_or_default()
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let base64 = !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    let blob = if base64 {
        STANDARD.decode(text).ok()?
    } else {
        data.to_vec()
    };
    (blob.len() >= 32 && blob.len().is_multiple_of(16)).then_some((blob, base64))
}

enum Wallet {
    V2(Blockchain),
    V1(Blockchain, bool),
}

fn parse(artifact: &Artifact) -> Result<Wallet, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if let Ok(document) = serde_json::from_slice::<Value>(&data) {
        let (Some(version), Some(payload), Some(iterations)) = (
            document.get("version"),
            document.get("payload").and_then(Value::as_str),
            document.get("pbkdf2_iterations").and_then(Value::as_u64),
        ) else {
            return Err(ExtractError::Unsupported(
                "JSON is not an encrypted Blockchain wallet".to_owned(),
            ));
        };
        if !matches!(version.as_str(), Some("2" | "3" | "4"))
            && !matches!(version.as_u64(), Some(2..=4))
        {
            return Err(ExtractError::Unsupported(
                "unsupported Blockchain wallet version".to_owned(),
            ));
        }
        let payload = STANDARD
            .decode(payload)
            .map_err(|_| ExtractError::Invalid("invalid Blockchain payload base64".to_owned()))?;
        return Ok(Wallet::V2(Blockchain {
            version: "v2".to_owned(),
            iterations: u32::try_from(iterations).map_err(|_| {
                ExtractError::Invalid("Blockchain iterations are too large".to_owned())
            })?,
            length: u32::try_from(payload.len())
                .map_err(|_| ExtractError::Invalid("Blockchain payload is too large".to_owned()))?,
            data: payload,
        }));
    }
    let (blob, base64) = v1_blob(&data)
        .ok_or_else(|| ExtractError::Unsupported("not a Blockchain.com wallet".to_owned()))?;
    let length = u32::try_from(blob.len())
        .map_err(|_| ExtractError::Invalid("Blockchain wallet is too large".to_owned()))?;
    Ok(Wallet::V1(
        Blockchain {
            version: "1".to_owned(),
            iterations: length,
            length,
            data: blob,
        },
        base64,
    ))
}

impl Extractor for BlockchainExtractor {
    fn slug(&self) -> &'static str {
        Blockchain::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(Wallet::V2(_)) => Probe::yes("Blockchain wallet JSON"),
            Ok(Wallet::V1(_, true)) => {
                Probe::maybe("possible base64 Blockchain version 1 wallet; use `--type blockchain`")
            }
            Ok(Wallet::V1(_, false)) | Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (Wallet::V2(wallet) | Wallet::V1(wallet, _)) = parse(artifact)?;
        Ok(vec![Box::new(wallet) as Box<dyn HashValue>])
    }
}
