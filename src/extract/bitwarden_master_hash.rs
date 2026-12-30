//! Bitwarden local data extraction.

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::{
    Artifact, ExtractError, Extracted, Extractor, OptionSpec, Probe, TEXT_PROBE_PREFIX,
    budget_exceeded, found_or,
};
use crate::types::BitwardenMasterHash;
use crate::{HashType, HashValue};

const OPTIONS: &[OptionSpec] = &[OptionSpec::flag(
    "legacy",
    "data of an old client, which hashed the master key once instead of twice",
)];

pub struct BitwardenMasterHashExtractor;

#[derive(Default)]
struct Found {
    accounts: Vec<BitwardenMasterHash>,
    left_out: Vec<String>,
}

fn string<'a>(value: &'a Value, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| value.get(*name).and_then(Value::as_str))
}

fn number(value: &Value, names: &[&str]) -> Option<u32> {
    names
        .iter()
        .find_map(|name| value.get(*name).and_then(Value::as_u64))
        .and_then(|value| u32::try_from(value).ok())
}

/// Whether the key derivation is Argon2id, `kdfType` 1, for which no tool has
/// a format. Its iteration count is not one of PBKDF2.
fn argon2(value: &Value) -> bool {
    number(value, &["kdfType", "kdf"]) == Some(1)
}

const ARGON2: &str = "a Bitwarden account whose key derivation is Argon2id, which no tool reads";

fn build(
    email: &str,
    iterations: u32,
    key_hash: &str,
) -> Result<BitwardenMasterHash, ExtractError> {
    if email.is_empty() {
        return Err(ExtractError::Invalid(
            "Bitwarden account email is empty".to_owned(),
        ));
    }
    if iterations == 0 {
        return Err(ExtractError::Invalid(
            "Bitwarden iteration count must be positive".to_owned(),
        ));
    }
    let digest = STANDARD
        .decode(key_hash)
        .map_err(|_| ExtractError::Invalid("invalid Bitwarden key hash base64".to_owned()))?;
    if digest.len() != 32 {
        return Err(ExtractError::Invalid(
            "Bitwarden key hash must be 32 bytes".to_owned(),
        ));
    }
    Ok(BitwardenMasterHash {
        version: 2,
        iterations,
        server_iterations: 2,
        // The key derivation takes the address in lower case.
        salt: email.trim().to_lowercase().into_bytes(),
        digest,
    })
}

fn profile(value: &Value, out: &mut Found) -> Result<(), ExtractError> {
    if let Some(key_hash) = string(value, &["keyHash", "masterKeyHash"]) {
        let email = string(value, &["email", "userEmail", "rememberedEmail"]).or_else(|| {
            value
                .get("profile")
                .and_then(|profile| string(profile, &["email", "userEmail"]))
        });
        let iterations = number(value, &["kdfIterations", "iterations"]).or_else(|| {
            value
                .get("profile")
                .and_then(|profile| number(profile, &["kdfIterations", "iterations"]))
        });
        if argon2(value) || value.get("profile").is_some_and(argon2) {
            out.left_out.push(ARGON2.to_owned());
            return Ok(());
        }
        match (email, iterations) {
            (Some(email), Some(iterations)) => {
                out.accounts.push(build(email, iterations, key_hash)?);
            }
            _ => {
                return Err(ExtractError::Invalid(
                    "Bitwarden account is missing email or iterations".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn user_accounts(value: &Value, out: &mut Found) -> Result<(), ExtractError> {
    let Value::Object(map) = value else {
        return Ok(());
    };
    for (key, entry) in map {
        let Some(id) = key
            .strip_prefix("user_")
            .and_then(|key| key.strip_suffix("_masterPassword_masterKeyHash"))
        else {
            continue;
        };
        let Some(key_hash) = entry.as_str() else {
            continue;
        };
        let accounts = map.get("global_account_accounts");
        let email = accounts
            .and_then(|accounts| accounts.get(id))
            .and_then(|account| string(account, &["email"]))
            .or_else(|| {
                map.get(&format!("user_{id}"))
                    .and_then(|account| account.get("profile"))
                    .and_then(|profile| string(profile, &["email"]))
            });
        let config = map.get(&format!("user_{id}_kdfConfig_kdfConfig"));
        if config.unwrap_or(value).is_object() && argon2(config.unwrap_or(value)) {
            out.left_out.push(ARGON2.to_owned());
            continue;
        }
        let iterations = config
            .and_then(|config| number(config, &["iterations", "kdfIterations"]))
            .or_else(|| number(value, &["kdfIterations", "iterations"]));
        let Some(email) = email else {
            continue;
        };
        let Some(iterations) = iterations else {
            continue;
        };
        out.accounts.push(build(email, iterations, key_hash)?);
    }
    Ok(())
}

fn scan(value: &Value, out: &mut Found) -> Result<(), ExtractError> {
    match value {
        Value::Array(items) => {
            for item in items {
                scan(item, out)?;
            }
        }
        Value::Object(_) => {
            profile(value, out)?;
            user_accounts(value, out)?;
            for (_, item) in value.as_object().into_iter().flatten() {
                scan(item, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse(artifact: &Artifact) -> Result<Vec<BitwardenMasterHash>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let document: Value = serde_json::from_slice(&data)
        .map_err(|error| ExtractError::Invalid(format!("invalid Bitwarden JSON: {error}")))?;
    let mut found = Found::default();
    scan(&document, &mut found)?;
    let mut accounts = found.accounts;
    if artifact.flag("legacy") {
        for account in &mut accounts {
            account.server_iterations = 1;
        }
    }
    let mut seen = HashSet::new();
    accounts.retain(|account| {
        seen.insert((
            account.salt.clone(),
            account.iterations,
            account.server_iterations,
            account.digest.clone(),
        ))
    });
    found_or(
        artifact,
        accounts,
        found.left_out,
        "no Bitwarden master key hash in artifact",
    )
}

fn names_key_hash(start: &[u8]) -> bool {
    start.starts_with(b"{")
        && ["masterKeyHash", "keyHash"]
            .iter()
            .any(|name| memchr::memmem::find(start, name.as_bytes()).is_some())
}

impl Extractor for BitwardenMasterHashExtractor {
    fn slug(&self) -> &'static str {
        BitwardenMasterHash::SLUG
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Bitwarden local account data"),
            Err(error) if budget_exceeded(&error) => {
                match artifact.primary().read_vec(0, TEXT_PROBE_PREFIX) {
                    Ok(start) if names_key_hash(&start) => {
                        Probe::maybe("Bitwarden account data too large to read for detection")
                    }
                    _ => Probe::No,
                }
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
