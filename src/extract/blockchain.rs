//! Blockchain.com wallet extraction.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, json};
use crate::types::Blockchain;
use crate::{HashType, HashValue};

pub struct BlockchainExtractor;

/// A version 1 wallet: a 16-byte IV and AES ciphertext, stored raw or as
/// base64 text such as `wallet.aes.json`. Old ones use OFB mode without
/// padding and have any length.
fn v1_blob(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    let text: Vec<u8> = json::skip_bom(data)
        .trim_ascii()
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    let base64 = !text.is_empty()
        && text
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    let blob = if base64 {
        STANDARD.decode(text).ok()?
    } else {
        data.to_vec()
    };
    let usable = blob.len() >= Blockchain::HASHCAT_MIN_DATA
        || (blob.len() >= 32 && blob.len().is_multiple_of(16));
    usable.then_some((blob, base64))
}

enum Wallets {
    V2(Vec<Blockchain>),
    V1(Blockchain, bool),
}

/// Keeps what the tools read of a payload longer than they accept: the IV and
/// the first blocks.
fn shorten(mut data: Vec<u8>, limit: usize) -> Result<(u32, Vec<u8>), ExtractError> {
    if data.len() > limit {
        data.truncate(Blockchain::READ_DATA);
    }
    let length = u32::try_from(data.len())
        .map_err(|_| ExtractError::Invalid("Blockchain payload is too large".to_owned()))?;
    Ok((length, data))
}

/// A wallet of version 2 to 4, on its own or inside the object in which the
/// service delivers it.
fn v2(value: &Value) -> Option<Result<Blockchain, ExtractError>> {
    let version = value.get("version")?;
    let payload = value.get("payload").and_then(Value::as_str)?;
    let iterations = value.get("pbkdf2_iterations").and_then(Value::as_u64)?;
    let read = || {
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
        let (length, data) = shorten(payload, Blockchain::JOHN_MAX_DATA)?;
        Ok(Blockchain {
            version: "v2".to_owned(),
            iterations: u32::try_from(iterations).map_err(|_| {
                ExtractError::Invalid("Blockchain iterations are too large".to_owned())
            })?,
            length,
            data,
        })
    };
    Some(read())
}

fn parse(artifact: &Artifact) -> Result<Wallets, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if let Ok(document) = serde_json::from_slice::<Value>(json::skip_bom(&data)) {
        let mut wallets = Vec::new();
        let mut left_out = LeftOut::default();
        json::walk(&document, &mut |value| match v2(value) {
            Some(Ok(wallet)) if !wallets.contains(&wallet) => wallets.push(wallet),
            Some(Err(error)) => {
                left_out.add(format!("Blockchain wallets that cannot be used: {error}"));
            }
            _ => {}
        });
        left_out.report(artifact, !wallets.is_empty())?;
        if wallets.is_empty() {
            return Err(ExtractError::Unsupported(
                "JSON is not an encrypted Blockchain wallet".to_owned(),
            ));
        }
        return Ok(Wallets::V2(wallets));
    }
    let (blob, base64) = v1_blob(&data)
        .ok_or_else(|| ExtractError::Unsupported("not a Blockchain.com wallet".to_owned()))?;
    let (length, data) = shorten(blob, Blockchain::HASHCAT_V1_MAX_DATA)?;
    Ok(Wallets::V1(
        Blockchain {
            version: "1".to_owned(),
            iterations: length,
            length,
            data,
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
            Ok(Wallets::V2(_)) => Probe::yes("Blockchain wallet JSON"),
            Ok(Wallets::V1(_, true)) => {
                Probe::maybe("possible base64 Blockchain version 1 wallet; use `--type blockchain`")
            }
            Ok(Wallets::V1(_, false)) => Probe::No,
            Err(error) => json::probe_failure(artifact, &error, &["\"pbkdf2_iterations\""]),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let wallets = match parse(artifact)? {
            Wallets::V2(wallets) => wallets,
            Wallets::V1(wallet, _) => vec![wallet],
        };
        Ok(wallets
            .into_iter()
            .map(|wallet| Box::new(wallet) as Box<dyn HashValue>)
            .collect())
    }
}
