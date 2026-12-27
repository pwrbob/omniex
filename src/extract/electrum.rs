//! Electrum wallet extraction.

use std::str;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Electrum;
use crate::{HashType, HashValue};

pub struct ElectrumExtractor;

/// Largest encrypted Electrum 2.8+ wallet John and hashcat take whole;
/// larger wallets use the truncated version 5 form.
const ECIES_FULL_LIMIT: usize = 16384;
const ECIES_TRUNCATED: usize = 1024;

fn invalid(message: &str) -> ExtractError {
    ExtractError::Invalid(format!("Electrum wallet: {message}"))
}

fn decode(value: &str) -> Result<Vec<u8>, ExtractError> {
    STANDARD
        .decode(value.trim())
        .map_err(|_| invalid("invalid key base64"))
}

/// Electrum 2.8+ encrypts the whole file: base64 of `BIE1`, a 33-byte
/// ephemeral public key, AES ciphertext and a 32-byte HMAC.
fn ecies(data: &[u8]) -> Option<Electrum> {
    let text: String = str::from_utf8(data)
        .ok()?
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let blob = STANDARD.decode(text).ok()?;
    if !blob.starts_with(b"BIE1") || blob.len() < 37 + 32 + 32 {
        return None;
    }
    let mac = blob[blob.len() - 32..].to_vec();
    let all_but_mac = &blob[..blob.len() - 32];
    let (version, payload) = if all_but_mac.len() > ECIES_FULL_LIMIT {
        let ciphertext = &all_but_mac[37..];
        (
            5,
            ciphertext[..ciphertext.len().min(ECIES_TRUNCATED)].to_vec(),
        )
    } else {
        (4, all_but_mac.to_vec())
    };
    Some(Electrum {
        version,
        iv: None,
        ephemeral_key: Some(blob[4..37].try_into().ok()?),
        data: payload,
        mac: Some(mac.try_into().ok()?),
    })
}

/// Electrum 1.x stores a 64-byte seed: a 16-byte IV, then the encrypted
/// seed, of which John needs the first block.
fn seed_hash(seed: &str) -> Result<Electrum, ExtractError> {
    let seed = decode(seed)?;
    if seed.len() != 64 {
        return Err(invalid("encrypted seed is not 64 bytes"));
    }
    block_hash(1, &seed[..32])
}

fn xprv_hash(xprv: &str) -> Result<Electrum, ExtractError> {
    let xprv = decode(xprv)?;
    if xprv.len() != 128 {
        return Err(invalid("encrypted master private key is not 128 bytes"));
    }
    block_hash(2, &xprv[..32])
}

/// An imported private key: 80 bytes whose last two blocks are the IV and
/// the final ciphertext block.
fn imported_hash(key: &str) -> Result<Electrum, ExtractError> {
    let key = decode(key)?;
    if key.len() != 80 {
        return Err(invalid("encrypted private key is not 80 bytes"));
    }
    block_hash(3, &key[48..])
}

/// Builds the hash of an IV and the ciphertext block after it.
fn block_hash(version: u8, blocks: &[u8]) -> Result<Electrum, ExtractError> {
    let (iv, data) = blocks
        .split_first_chunk()
        .ok_or_else(|| invalid("encrypted key is too short"))?;
    Ok(Electrum {
        version,
        iv: Some(*iv),
        ephemeral_key: None,
        data: data.to_vec(),
        mac: None,
    })
}

/// Electrum 1.x wallets are a Python dict literal rather than JSON.
fn legacy_literal(text: &str) -> Option<Result<Electrum, ExtractError>> {
    let text = text.trim();
    if !text.starts_with('{') || !text.contains("'seed_version'") {
        return None;
    }
    let value = |key: &str| {
        let start = text.find(&format!("'{key}'"))? + key.len() + 2;
        let rest = text[start..].trim_start().strip_prefix(':')?.trim_start();
        Some(rest)
    };
    if value("use_encryption").is_some_and(|rest| rest.starts_with("False")) {
        return Some(Err(ExtractError::Unsupported(
            "Electrum wallet is not encrypted".to_owned(),
        )));
    }
    let version = value("seed_version")?;
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    if digits != "4" {
        return Some(Err(ExtractError::Unsupported(format!(
            "unsupported Electrum 1.x seed version {digits}"
        ))));
    }
    let seed = value("seed")?.strip_prefix(['\'', '"'])?;
    let seed = &seed[..seed.find(['\'', '"'])?];
    Some(seed_hash(seed))
}

fn text(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn json_wallet(wallet: &Value) -> Result<Electrum, ExtractError> {
    if wallet.get("use_encryption").and_then(Value::as_bool) == Some(false) {
        return Err(ExtractError::Unsupported(
            "Electrum wallet is not encrypted".to_owned(),
        ));
    }
    let wallet_type = wallet.get("wallet_type").and_then(Value::as_str);
    if wallet_type == Some("old") {
        let seed = text(wallet.get("seed")).ok_or_else(|| invalid("missing seed"))?;
        return seed_hash(seed);
    }
    if let Some(keystore) = wallet.get("keystore") {
        match keystore.get("type").and_then(Value::as_str) {
            Some("bip32") => {
                if let Some(xprv) = text(keystore.get("xprv")) {
                    return xprv_hash(xprv);
                }
            }
            Some("old") => {
                if let Some(seed) = text(keystore.get("seed")) {
                    return seed_hash(seed);
                }
            }
            Some("imported") => {
                if let Some(key) = keystore
                    .get("keypairs")
                    .and_then(Value::as_object)
                    .and_then(|keys| keys.values().find_map(|key| text(Some(key))))
                {
                    return imported_hash(key);
                }
            }
            _ => {}
        }
    }
    for index in 1.. {
        let Some(keystore) = wallet.get(format!("x{index}/")) else {
            break;
        };
        if keystore.get("type").and_then(Value::as_str) == Some("bip32")
            && let Some(xprv) = text(keystore.get("xprv"))
        {
            return xprv_hash(xprv);
        }
    }
    if wallet_type == Some("imported")
        && let Some(imported) = wallet
            .pointer("/accounts/~1x/imported")
            .and_then(Value::as_object)
        && let Some(key) = imported.values().find_map(|entry| text(entry.get(1)))
    {
        return imported_hash(key);
    }
    if let Some(xprv) = wallet
        .get("master_private_keys")
        .and_then(Value::as_object)
        .and_then(|keys| keys.values().find_map(|key| text(Some(key))))
    {
        return xprv_hash(xprv);
    }
    Err(ExtractError::Unsupported(
        "no Electrum encrypted key found".to_owned(),
    ))
}

fn parse(artifact: &Artifact) -> Result<Electrum, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if let Some(wallet) = ecies(&data) {
        return Ok(wallet);
    }
    let text = str::from_utf8(&data)
        .map_err(|_| ExtractError::Unsupported("Electrum wallet is not UTF-8".to_owned()))?;
    match serde_json::from_str::<Value>(text) {
        Ok(wallet) => json_wallet(&wallet),
        Err(error) => legacy_literal(text).unwrap_or_else(|| {
            Err(ExtractError::Unsupported(format!(
                "not an Electrum wallet: {error}"
            )))
        }),
    }
}

impl Extractor for ElectrumExtractor {
    fn slug(&self) -> &'static str {
        Electrum::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("encrypted Electrum wallet"),
            _ => Probe::No,
        }
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
