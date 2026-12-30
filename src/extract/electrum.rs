//! Electrum wallet extraction.

use std::str;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, budget_exceeded, json};
use crate::types::Electrum;
use crate::{HashType, HashValue};

pub struct ElectrumExtractor;

/// Largest encrypted Electrum 2.8+ wallet John and hashcat take whole;
/// larger wallets use the truncated version 5 form.
const ECIES_FULL_LIMIT: usize = 16384;
const ECIES_TRUNCATED: usize = 1024;

const NOT_ENCRYPTED: &str = "the Electrum wallet is not encrypted";

fn not_encrypted() -> ExtractError {
    ExtractError::Unsupported(NOT_ENCRYPTED.to_owned())
}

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
    let text: String = str::from_utf8(json::skip_bom(data))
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
        master_key: None,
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

/// An encrypted master key. The kind of the public key next to it tells the
/// kind of the private one, which decides whether a tool can recognize it.
fn xprv_hash(xprv: &str, xpub: Option<&str>) -> Result<Electrum, ExtractError> {
    if xprv.get(1..4) == Some("prv") {
        return Err(not_encrypted());
    }
    let xprv = decode(xprv)?;
    if xprv.len() != 128 {
        return Err(invalid("encrypted master private key is not 128 bytes"));
    }
    let kind = xpub
        .and_then(|xpub| xpub.get(..4))
        .filter(|kind| kind.ends_with("pub"));
    Ok(Electrum {
        master_key: kind.map(|kind| format!("{}prv", &kind[..1])),
        ..block_hash(2, &xprv[..32])?
    })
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
        master_key: None,
    })
}

/// The text behind `key` and its colon in a Python dict literal. Strings
/// inside values, such as labels, do not count as keys.
fn literal_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut position = 0;
    while position < bytes.len() {
        match bytes[position] {
            b'{' | b'[' | b'(' => depth += 1,
            b'}' | b']' | b')' => depth = depth.saturating_sub(1),
            quote @ (b'\'' | b'"') => {
                let start = position + 1;
                position = start;
                while *bytes.get(position)? != quote {
                    position += 1 + usize::from(bytes[position] == b'\\');
                }
                if depth == 1
                    && text.get(start..position) == Some(key)
                    && let Some(value) = text[position + 1..].trim_start().strip_prefix(':')
                {
                    return Some(value.trim_start());
                }
            }
            _ => {}
        }
        position += 1;
    }
    None
}

/// Electrum 1.x wallets are a Python dict literal rather than JSON.
fn legacy_literal(text: &str) -> Option<Result<Electrum, ExtractError>> {
    let text = text.trim();
    if !text.starts_with('{') || !text.contains("'seed_version'") {
        return None;
    }
    let version = literal_value(text, "seed_version")?;
    if literal_value(text, "use_encryption").is_some_and(|rest| rest.starts_with("False")) {
        return Some(Err(not_encrypted()));
    }
    let digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    if digits != "4" {
        return Some(Err(ExtractError::Unsupported(format!(
            "unsupported Electrum 1.x seed version {digits}"
        ))));
    }
    let seed = literal_value(text, "seed")?.strip_prefix(['\'', '"'])?;
    let seed = &seed[..seed.find(['\'', '"'])?];
    Some(seed_hash(seed))
}

/// Reads the wallet and applies the JSON patches that Electrum 4.5 and later
/// append while they run and fold into the file when they close it.
fn patched_wallet(text: &str) -> serde_json::Result<Value> {
    let mut documents = serde_json::Deserializer::from_str(text).into_iter::<Value>();
    let mut wallet = match documents.next() {
        Some(wallet) => wallet?,
        None => return serde_json::from_str(text),
    };
    let mut rest = text[documents.byte_offset()..].trim_start();
    if !rest.is_empty() && !rest.starts_with(',') {
        return serde_json::from_str(text);
    }
    while let Some(next) = rest.strip_prefix(',') {
        let mut patches = serde_json::Deserializer::from_str(next).into_iter::<Value>();
        let Some(Ok(patch)) = patches.next() else {
            break;
        };
        rest = next[patches.byte_offset()..].trim_start();
        apply(&mut wallet, patch);
    }
    Ok(wallet)
}

fn apply(wallet: &mut Value, mut patch: Value) {
    let Some((parent, name)) = patch
        .get("path")
        .and_then(Value::as_str)
        .and_then(|path| path.rsplit_once('/'))
        .map(|(parent, name)| {
            (
                parent.to_owned(),
                name.replace("~1", "/").replace("~0", "~"),
            )
        })
    else {
        return;
    };
    let remove = patch.get("op").and_then(Value::as_str) == Some("remove");
    if let Some(parent) = wallet.pointer_mut(&parent).and_then(Value::as_object_mut) {
        if remove {
            parent.remove(&name);
        } else if let Some(value) = patch.get_mut("value") {
            parent.insert(name, value.take());
        }
    }
}

fn text(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn json_wallet(wallet: &Value) -> Result<Electrum, ExtractError> {
    if wallet.get("use_encryption").and_then(Value::as_bool) == Some(false) {
        return Err(not_encrypted());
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
                    return xprv_hash(xprv, text(keystore.get("xpub")));
                }
            }
            Some("hardware") => {
                return Err(ExtractError::Unsupported(
                    "the keys of the Electrum wallet are in a hardware wallet".to_owned(),
                ));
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
        let Some(keystore) = wallet
            .get(format!("x{index}/"))
            .or_else(|| wallet.get(format!("x{index}")))
        else {
            break;
        };
        if keystore.get("type").and_then(Value::as_str) == Some("bip32")
            && let Some(xprv) = text(keystore.get("xprv"))
        {
            return xprv_hash(xprv, text(keystore.get("xpub")));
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
        return xprv_hash(xprv, None);
    }
    Err(ExtractError::Unsupported(
        "no Electrum encrypted key found".to_owned(),
    ))
}

fn is_wallet(document: &Value) -> bool {
    document.get("wallet_type").is_some() && document.get("seed_version").is_some()
}

struct Found {
    /// Whether the file is an Electrum wallet, with or without a hash.
    wallet: bool,
    hash: Result<Electrum, ExtractError>,
}

fn parse(artifact: &Artifact) -> Result<Found, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if let Some(hash) = ecies(&data) {
        return Ok(Found {
            wallet: true,
            hash: Ok(hash),
        });
    }
    let text = str::from_utf8(json::skip_bom(&data))
        .map_err(|_| ExtractError::Unsupported("Electrum wallet is not UTF-8".to_owned()))?;
    match patched_wallet(text) {
        Ok(document) => Ok(Found {
            wallet: is_wallet(&document),
            hash: json_wallet(&document),
        }),
        Err(error) => legacy_literal(text)
            .map(|hash| Found { wallet: true, hash })
            .ok_or_else(|| ExtractError::Unsupported(format!("not an Electrum wallet: {error}"))),
    }
}

/// Whether a file too large to probe whole is an Electrum wallet.
fn large_wallet(artifact: &Artifact, error: &ExtractError) -> Probe {
    // Base64 of `BIE1`, whose last characters depend on the byte behind it.
    let mut head = [0; 5];
    if budget_exceeded(error)
        && artifact.primary().read_exact_at(0, &mut head).is_ok()
        && &head == b"QklFM"
    {
        return Probe::maybe("the start of a large encrypted Electrum file");
    }
    json::probe_failure(artifact, error, &["\"addr_history\"", "\"wallet_type\""])
}

impl Extractor for ElectrumExtractor {
    fn slug(&self) -> &'static str {
        Electrum::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(Found { hash: Ok(_), .. }) => Probe::yes("encrypted Electrum wallet"),
            Ok(Found {
                wallet: true,
                hash: Err(ExtractError::Unsupported(reason)),
            }) => Probe::unsupported(reason),
            Ok(_) => Probe::No,
            Err(error) => large_wallet(artifact, &error),
        }
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let hash = parse(artifact)?.hash?;
        if hash.version == 5 {
            artifact.note_skipped(
                "a check whether John can crack this file: behind the cut form of a file over \
                 16 KB it recognizes only the indented JSON of older Electrum versions; hashcat \
                 21800 also reads the newer form",
            );
        }
        Ok(vec![Box::new(hash) as Box<dyn HashValue>])
    }
}
