//! MetaMask browser-extension and mobile vault extraction.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{
    Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, budget_exceeded, json, leveldb,
};
use crate::types::{Metamask, MetamaskMobile};
use crate::{HashType, HashValue};

pub struct MetamaskExtractor;
pub struct MetamaskMobileExtractor;

/// A `vault` member: an object, or its JSON text.
fn vault(value: &Value) -> Option<Value> {
    let vault = value.get("vault")?;
    let vault = match vault {
        Value::String(text) => serde_json::from_str(text).ok()?,
        vault => vault.clone(),
    };
    is_vault(&vault).then_some(vault)
}

fn is_vault(value: &Value) -> bool {
    value.get("salt").is_some() && (value.get("data").is_some() || value.get("cipher").is_some())
}

fn json_vaults(document: &Value, vaults: &mut Vec<Value>) {
    json::walk(document, &mut |value| {
        if let Some(vault) = vault(value)
            && !vaults.contains(&vault)
        {
            vaults.push(vault);
        }
    });
}

/// Finds `"vault"` in other text, such as a copied part of the browser's
/// storage. The object behind it may be quoted as a string once or more.
fn text_vaults(data: &[u8], vaults: &mut Vec<Value>) {
    let text: Vec<u8> = data.iter().copied().filter(|byte| *byte != b'\\').collect();
    let mut from = 0;
    while let Some(at) = memchr::memmem::find(&text[from..], b"\"vault\"") {
        from += at + b"\"vault\"".len();
        let Some(start) = text[from..]
            .iter()
            .position(|byte| !matches!(byte, b':' | b'"') && !byte.is_ascii_whitespace())
            .map(|skipped| from + skipped)
            .filter(|start| text[*start] == b'{')
        else {
            continue;
        };
        let mut values = serde_json::Deserializer::from_slice(&text[start..]).into_iter::<Value>();
        if let Some(Ok(vault)) = values.next() {
            from = start + values.byte_offset();
            if is_vault(&vault) && !vaults.contains(&vault) {
                vaults.push(vault);
            }
        }
    }
}

/// Every vault of a JSON file, of the browser's LevelDB files, or of text.
fn vaults(artifact: &Artifact) -> Result<Vec<Value>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let mut vaults = Vec::new();
    let mut damaged = 0;
    match serde_json::from_slice::<Value>(json::skip_bom(&data)) {
        Ok(document) => {
            json_vaults(&document, &mut vaults);
            if vaults.is_empty() && is_vault(&document) {
                vaults.push(document);
            }
        }
        Err(_) => {
            let found = leveldb::entries(&data, &|_| true);
            damaged = found.damaged;
            for (_, value) in found.entries {
                if memchr::memmem::find(&value, b"vault").is_some()
                    && let Ok(document) = serde_json::from_slice(&value)
                {
                    json_vaults(&document, &mut vaults);
                }
            }
            if vaults.is_empty() {
                damaged = 0;
                text_vaults(&data, &mut vaults);
            }
        }
    }
    if vaults.is_empty() {
        return Err(ExtractError::Unsupported(
            "no MetaMask vault found".to_owned(),
        ));
    }
    if damaged > 0 {
        artifact.note_skipped(format!("{damaged} damaged LevelDB records"));
    }
    Ok(vaults)
}

fn base64(value: &Value, field: &str) -> Result<Vec<u8>, ExtractError> {
    let text = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ExtractError::Invalid(format!("missing MetaMask `{field}`")))?;
    STANDARD
        .decode(text)
        .map_err(|_| ExtractError::Invalid(format!("invalid MetaMask `{field}` base64")))
}

fn iterations(document: &Value, default: u32) -> Result<u32, ExtractError> {
    let value = document
        .pointer("/keyMetadata/params/iterations")
        .and_then(Value::as_u64)
        .unwrap_or(default.into());
    u32::try_from(value)
        .ok()
        .filter(|iterations| *iterations > 0)
        .ok_or_else(|| ExtractError::Invalid("invalid MetaMask iteration count".to_owned()))
}

fn mobile_vault(document: &Value) -> bool {
    match document.get("lib") {
        Some(Value::String(value)) => value == "original",
        Some(Value::Object(lib)) => lib.contains_key("original"),
        _ => false,
    }
}

/// Reads the vaults of one kind, `mobile` or not.
fn parse<T: PartialEq>(
    artifact: &Artifact,
    mobile: bool,
    read: fn(&Value) -> Result<T, ExtractError>,
) -> Result<Vec<T>, ExtractError> {
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    for vault in vaults(artifact)? {
        if mobile_vault(&vault) != mobile {
            continue;
        }
        match read(&vault) {
            Ok(hash) if !hashes.contains(&hash) => hashes.push(hash),
            Ok(_) => {}
            Err(error) => {
                left_out.add(format!("MetaMask vaults that cannot be used: {error}"));
            }
        }
    }
    left_out.report(artifact, !hashes.is_empty())?;
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            if mobile {
                "no MetaMask mobile vault found"
            } else {
                "no MetaMask browser vault found"
            }
            .to_owned(),
        ));
    }
    Ok(hashes)
}

fn desktop(document: &Value) -> Result<Metamask, ExtractError> {
    let iterations = iterations(document, 10_000)?;
    let mut ciphertext = base64(document, "data")?;
    if ciphertext.len() > 3000 {
        ciphertext.truncate(64);
    }
    let salt = base64(document, "salt")?;
    let iv = base64(document, "iv")?;
    let iv = iv
        .as_slice()
        .try_into()
        .map_err(|_| ExtractError::Invalid("MetaMask IV must be 16 bytes".to_owned()))?;
    Ok(Metamask {
        iterations,
        salt,
        iv,
        ciphertext,
    })
}

fn mobile(document: &Value) -> Result<MetamaskMobile, ExtractError> {
    let iterations = iterations(document, 5_000)?;
    let salt = base64(document, "salt")?;
    let iv = document
        .get("iv")
        .and_then(Value::as_str)
        .ok_or_else(|| ExtractError::Invalid("missing MetaMask mobile `iv`".to_owned()))?;
    let iv = crate::parse::decode_hex(iv, 0)
        .map_err(|error| ExtractError::Invalid(format!("invalid MetaMask mobile `iv`: {error}")))?;
    let iv = iv
        .as_slice()
        .try_into()
        .map_err(|_| ExtractError::Invalid("MetaMask mobile IV must be 16 bytes".to_owned()))?;
    let mut digest = base64(document, "cipher")?;
    digest.truncate(32);
    Ok(MetamaskMobile {
        iterations,
        salt,
        iv,
        digest,
    })
}

fn probe<T>(artifact: &Artifact, found: Result<Vec<T>, ExtractError>, kind: &str) -> Probe {
    match found {
        Ok(_) => Probe::yes(kind),
        Err(error) if budget_exceeded(&error) && leveldb::is_large_table(artifact.primary()) => {
            Probe::maybe("a LevelDB table too large to check it whole")
        }
        Err(error) => json::probe_failure(artifact, &error, &["KeyringController"]),
    }
}

impl Extractor for MetamaskExtractor {
    fn slug(&self) -> &'static str {
        Metamask::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe(
            artifact,
            parse(artifact, false, desktop),
            "MetaMask browser vault",
        )
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact, false, desktop)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}

impl Extractor for MetamaskMobileExtractor {
    fn slug(&self) -> &'static str {
        MetamaskMobile::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe(
            artifact,
            parse(artifact, true, mobile),
            "MetaMask mobile vault",
        )
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact, true, mobile)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
