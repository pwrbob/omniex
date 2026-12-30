//! Keplr browser-extension wallet extraction.

use serde_json::{Map, Value};

use super::{
    Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, budget_exceeded, json, leveldb,
};
use crate::types::Keplr;
use crate::{HashType, HashValue};

pub struct KeplrExtractor;

fn hex(value: &Value, field: &str) -> Result<Vec<u8>, ExtractError> {
    let text = value
        .as_str()
        .ok_or_else(|| ExtractError::Invalid(format!("invalid Keplr `{field}`")))?;
    hex::decode(text).map_err(|_| ExtractError::Invalid(format!("invalid Keplr `{field}` hex")))
}

fn store(map: &Map<String, Value>) -> Result<Keplr, ExtractError> {
    let crypto = map
        .get("crypto")
        .and_then(Value::as_object)
        .ok_or_else(|| ExtractError::Invalid("missing Keplr crypto".to_owned()))?;
    if crypto.get("cipher").and_then(Value::as_str) != Some("aes-128-ctr") {
        return Err(ExtractError::Unsupported(
            "unsupported Keplr cipher".to_owned(),
        ));
    }
    if crypto.get("kdf").and_then(Value::as_str) != Some("scrypt") {
        return Err(ExtractError::Unsupported(
            "unsupported Keplr KDF".to_owned(),
        ));
    }
    let params = crypto
        .get("kdfparams")
        .and_then(Value::as_object)
        .ok_or_else(|| ExtractError::Invalid("missing Keplr scrypt parameters".to_owned()))?;
    let parameter = |name: &str| {
        params
            .get(name)
            .and_then(Value::as_u64)
            .ok_or_else(|| ExtractError::Invalid(format!("missing Keplr `{name}` parameter")))
    };
    if parameter("dklen")? != 32
        || parameter("n")? != 131_072
        || parameter("r")? != 8
        || parameter("p")? != 1
    {
        return Err(ExtractError::Unsupported(
            "unsupported Keplr scrypt parameters".to_owned(),
        ));
    }
    let salt = params
        .get("salt")
        .ok_or_else(|| ExtractError::Invalid("missing Keplr salt".to_owned()))
        .and_then(|value| hex(value, "salt"))?;
    let salt = salt
        .try_into()
        .map_err(|_| ExtractError::Invalid("Keplr salt must be 32 bytes".to_owned()))?;
    let ciphertext = crypto
        .get("ciphertext")
        .ok_or_else(|| ExtractError::Invalid("missing Keplr ciphertext".to_owned()))
        .and_then(|value| hex(value, "ciphertext"))?;
    if ciphertext.is_empty() || ciphertext.len() > 256 {
        return Err(ExtractError::Unsupported(
            "unsupported Keplr ciphertext size".to_owned(),
        ));
    }
    let mac = crypto
        .get("mac")
        .ok_or_else(|| ExtractError::Invalid("missing Keplr MAC".to_owned()))
        .and_then(|value| hex(value, "mac"))?;
    let mac = mac
        .try_into()
        .map_err(|_| ExtractError::Invalid("Keplr MAC must be 32 bytes".to_owned()))?;
    Ok(Keplr {
        salt,
        ciphertext,
        mac,
    })
}

/// Whether an object with a `crypto` member is Keplr's and not an ordinary
/// Ethereum keystore, whose layout it shares.
fn is_keplr(map: &Map<String, Value>) -> bool {
    ["meta", "bip44HDPath", "coinTypeForChain"]
        .iter()
        .any(|name| map.contains_key(*name))
        || matches!(
            map.get("type").and_then(Value::as_str),
            Some("mnemonic" | "privateKey" | "ledger" | "keystone")
        )
}

/// Collects the key stores of a document. In the browser's own storage the
/// name of the entry already tells that they are Keplr's.
fn json_hashes(document: &Value, named: bool, hashes: &mut Vec<Keplr>, left_out: &mut LeftOut) {
    json::walk(document, &mut |value| {
        let Some(map) = value
            .as_object()
            .filter(|map| map.contains_key("crypto") && (named || is_keplr(map)))
        else {
            return;
        };
        match store(map) {
            Ok(hash) if !hashes.contains(&hash) => hashes.push(hash),
            Ok(_) => {}
            Err(error) => {
                left_out.add(format!("Keplr key stores that cannot be used: {error}"));
            }
        }
    });
}

fn parse(artifact: &Artifact) -> Result<(Vec<Keplr>, bool), ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    let text = json::skip_bom(&data).trim_ascii_start();
    let database = !text.starts_with(b"{") && !text.starts_with(b"[");
    if database {
        let found = leveldb::entries(&data, &|key| {
            key == b"keyring/key-store" || key == b"keyring/key-multi-store"
        });
        for (_, value) in found.entries {
            match serde_json::from_slice(&value) {
                Ok(document) => json_hashes(&document, true, &mut hashes, &mut left_out),
                Err(error) => left_out.add(format!("Keplr key stores with invalid JSON: {error}")),
            }
        }
        if !hashes.is_empty() {
            for _ in 0..found.damaged {
                left_out.add("damaged LevelDB records");
            }
        }
    } else {
        let document = serde_json::from_slice(text)
            .map_err(|error| ExtractError::Invalid(format!("invalid Keplr JSON: {error}")))?;
        json_hashes(&document, false, &mut hashes, &mut left_out);
    }
    left_out.report(artifact, !hashes.is_empty())?;
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no Keplr keyring found".to_owned(),
        ));
    }
    Ok((hashes, database))
}

impl Extractor for KeplrExtractor {
    fn slug(&self) -> &'static str {
        Keplr::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok((_, true)) => Probe::yes("Keplr Chromium LevelDB keyring"),
            Ok((_, false)) => Probe::yes("Keplr keyring JSON"),
            Err(error)
                if budget_exceeded(&error) && leveldb::is_large_table(artifact.primary()) =>
            {
                Probe::maybe("a LevelDB table too large to check it whole")
            }
            Err(error) => {
                json::probe_failure(artifact, &error, &["bip44HDPath", "coinTypeForChain"])
            }
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .0
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
