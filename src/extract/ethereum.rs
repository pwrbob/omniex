//! Ethereum keystore and pre-sale wallet extraction.

use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, json};
use crate::parse;
use crate::types::{EthereumPbkdf2, EthereumPresale, EthereumScrypt};
use crate::{HashType, HashValue};

pub struct EthereumPbkdf2Extractor;
pub struct EthereumScryptExtractor;
pub struct EthereumPresaleExtractor;

/// The keystore format whose checksum is Keccak-256, as the tools compute it.
/// Other chains use the same layout with other checksums and versions.
const VERSION: u64 = 3;

#[derive(PartialEq)]
enum Wallet {
    Pbkdf2(EthereumPbkdf2),
    Scrypt(EthereumScrypt),
    Presale(EthereumPresale),
}

fn hex(value: &Value, field: &str) -> Result<Vec<u8>, ExtractError> {
    let value = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ExtractError::Invalid(format!("missing Ethereum `{field}`")))?;
    parse::decode_hex(value, 0)
        .map_err(|error| ExtractError::Invalid(format!("invalid Ethereum `{field}`: {error}")))
}

/// A number, which some wallets write as text.
fn integer(value: &Value) -> Option<u64> {
    match value {
        Value::String(text) if text.bytes().all(|byte| byte.is_ascii_digit()) => text.parse().ok(),
        value => value.as_u64(),
    }
}

fn number(value: &Value, field: &str) -> Result<u32, ExtractError> {
    value
        .get(field)
        .and_then(integer)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| ExtractError::Invalid(format!("invalid Ethereum `{field}`")))
}

fn presale(value: &Value) -> Result<EthereumPresale, ExtractError> {
    let encrypted_seed = hex(value, "encseed")?;
    let address = hex(value, "ethaddr")?;
    let address = address.try_into().map_err(|_| {
        ExtractError::Invalid("Ethereum pre-sale address must be 20 bytes".to_owned())
    })?;
    let mac = hex(value, "bkp")?;
    let mac = mac
        .get(..16)
        .and_then(|mac| mac.try_into().ok())
        .ok_or_else(|| {
            ExtractError::Invalid("Ethereum pre-sale bkp must be at least 16 bytes".to_owned())
        })?;
    Ok(EthereumPresale {
        encrypted_seed,
        address,
        mac,
    })
}

fn keystore(value: &Value, crypto: &Value) -> Result<Wallet, ExtractError> {
    match value.get("version") {
        Some(version) if integer(version) == Some(VERSION) => {}
        Some(version) => {
            return Err(ExtractError::Unsupported(format!(
                "keystore version {version} is not Ethereum's version {VERSION}"
            )));
        }
        None => {
            return Err(ExtractError::Unsupported(
                "the keystore has no version".to_owned(),
            ));
        }
    }
    if crypto.get("cipher").and_then(Value::as_str) != Some("aes-128-ctr") {
        return Err(ExtractError::Unsupported(
            "unsupported Ethereum cipher".to_owned(),
        ));
    }
    let ciphertext = hex(crypto, "ciphertext")?;
    let mac = hex(crypto, "mac")?;
    let kdf = crypto
        .get("kdf")
        .and_then(Value::as_str)
        .ok_or_else(|| ExtractError::Invalid("missing Ethereum KDF".to_owned()))?;
    let params = crypto
        .get("kdfparams")
        .ok_or_else(|| ExtractError::Invalid("missing Ethereum KDF parameters".to_owned()))?;
    let salt = hex(params, "salt")?;
    match kdf {
        "pbkdf2" | "pbkdf2-sha256" => {
            let prf = params.get("prf").and_then(Value::as_str);
            if prf != Some("hmac-sha256") && !(prf.is_none() && kdf == "pbkdf2-sha256") {
                return Err(ExtractError::Unsupported(
                    "unsupported Ethereum PBKDF2 PRF".to_owned(),
                ));
            }
            Ok(Wallet::Pbkdf2(EthereumPbkdf2 {
                iterations: number(params, "c")?,
                salt,
                ciphertext,
                mac,
            }))
        }
        "scrypt" => Ok(Wallet::Scrypt(EthereumScrypt {
            n: number(params, "n")?,
            r: number(params, "r")?,
            p: number(params, "p")?,
            salt,
            ciphertext,
            mac,
        })),
        other => Err(ExtractError::Unsupported(format!(
            "unsupported Ethereum KDF `{other}`"
        ))),
    }
}

fn wallet(value: &Value) -> Option<Result<Wallet, ExtractError>> {
    if let Some(crypto) = value.get("crypto").or_else(|| value.get("Crypto")) {
        return crypto.is_object().then(|| keystore(value, crypto));
    }
    (value.get("encseed").is_some() && value.get("ethaddr").is_some())
        .then(|| presale(value).map(Wallet::Presale))
}

/// Every wallet of a document that `pick` accepts.
fn values<T: HashValue + 'static>(
    artifact: &Artifact,
    pick: fn(Wallet) -> Option<T>,
) -> Result<Extracted, ExtractError> {
    let document = json::document(artifact, "Ethereum")?;
    let mut wallets = Vec::new();
    let mut left_out = LeftOut::default();
    json::walk(&document, &mut |value| match wallet(value) {
        Some(Ok(wallet)) if !wallets.contains(&wallet) => wallets.push(wallet),
        Some(Err(error)) => {
            left_out.add(format!("Ethereum wallets that cannot be used: {error}"));
        }
        _ => {}
    });
    let others = !wallets.is_empty();
    let values: Extracted = wallets
        .into_iter()
        .filter_map(pick)
        .map(|value| Box::new(value) as Box<dyn HashValue>)
        .collect();
    left_out.report(artifact, others)?;
    if values.is_empty() {
        return Err(ExtractError::Unsupported(
            if others {
                "different Ethereum wallet type"
            } else {
                "no Ethereum wallet found"
            }
            .to_owned(),
        ));
    }
    Ok(values)
}

fn probe(artifact: &Artifact, found: Result<Extracted, ExtractError>, kind: &str) -> Probe {
    match found {
        Ok(_) => Probe::yes(kind),
        Err(error) => json::probe_failure(artifact, &error, &["\"kdfparams\"", "\"encseed\""]),
    }
}

fn pbkdf2(wallet: Wallet) -> Option<EthereumPbkdf2> {
    match wallet {
        Wallet::Pbkdf2(value) => Some(value),
        _ => None,
    }
}

fn scrypt(wallet: Wallet) -> Option<EthereumScrypt> {
    match wallet {
        Wallet::Scrypt(value) => Some(value),
        _ => None,
    }
}

fn presale_wallet(wallet: Wallet) -> Option<EthereumPresale> {
    match wallet {
        Wallet::Presale(value) => Some(value),
        _ => None,
    }
}

impl Extractor for EthereumPbkdf2Extractor {
    fn slug(&self) -> &'static str {
        EthereumPbkdf2::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        probe(artifact, self.extract(artifact), "Ethereum PBKDF2 keystore")
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        values(artifact, pbkdf2)
    }
}

impl Extractor for EthereumScryptExtractor {
    fn slug(&self) -> &'static str {
        EthereumScrypt::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        probe(artifact, self.extract(artifact), "Ethereum scrypt keystore")
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        values(artifact, scrypt)
    }
}

impl Extractor for EthereumPresaleExtractor {
    fn slug(&self) -> &'static str {
        EthereumPresale::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        probe(artifact, self.extract(artifact), "Ethereum pre-sale wallet")
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        values(artifact, presale_wallet)
    }
}
