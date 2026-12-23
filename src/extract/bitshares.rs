//! BitShares 2 wallet extraction: SQLite wallets and backup files, as
//! bitshares2john reads them.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, sqlite};
use crate::types::BitsharesJohn;
use crate::{HashType, HashValue};

pub struct BitsharesExtractor;

/// The type 0 payload: the IV block and the padding block John decrypts.
const WALLET_KEY_TAIL: usize = 32;
/// Larger SQLite files are not wallets this extractor reads whole.
const MAX_SQLITE: u64 = 64 * 1024 * 1024;

/// The `encryption_key` of every wallet record, in file order.
fn wallet_keys(data: &[u8]) -> Result<Vec<Vec<u8>>, ExtractError> {
    let mut keys = Vec::new();
    for value in sqlite::text_values(data) {
        let Ok(serde_json::Value::Object(record)) = serde_json::from_str(&value) else {
            continue;
        };
        let Some(key) = record.get("encryption_key") else {
            continue;
        };
        let key = key
            .as_str()
            .and_then(|key| hex::decode(key).ok())
            .ok_or_else(|| {
                ExtractError::Invalid("BitShares encryption_key is not hexadecimal".to_owned())
            })?;
        if key.len() < WALLET_KEY_TAIL || !key.len().is_multiple_of(16) {
            return Err(ExtractError::Invalid(
                "BitShares encryption_key is not whole AES blocks".to_owned(),
            ));
        }
        let tail = key[key.len() - WALLET_KEY_TAIL..].to_vec();
        if !keys.contains(&tail) {
            keys.push(tail);
        }
    }
    Ok(keys)
}

fn sqlite_wallet(artifact: &Artifact) -> Result<Option<Vec<Vec<u8>>>, ExtractError> {
    let source = artifact.primary();
    let mut header = [0; 16];
    let read = source.read_at(0, &mut header).map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if !sqlite::is_sqlite(&header[..read]) {
        return Ok(None);
    }
    if source.len() > MAX_SQLITE {
        return Err(ExtractError::Unsupported(
            "SQLite file is too large for a BitShares wallet".to_owned(),
        ));
    }
    let data = source.read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    Ok(Some(wallet_keys(&data)?))
}

/// A backup file: a compressed secp256k1 public key, then AES-CBC blocks.
fn backup(artifact: &Artifact) -> Result<Vec<u8>, ExtractError> {
    let source = artifact.primary();
    if source.is_empty() {
        return Err(ExtractError::Invalid(
            "BitShares backup wallet is empty".to_owned(),
        ));
    }
    if source.len() > BitsharesJohn::MAX_PAYLOAD as u64 {
        return Err(ExtractError::Unsupported(format!(
            "BitShares backup is {} bytes; John reads backups of at most {} bytes",
            source.len(),
            BitsharesJohn::MAX_PAYLOAD
        )));
    }
    let data = source.read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if !matches!(data.first(), Some(0x02 | 0x03)) {
        return Err(ExtractError::Invalid(
            "BitShares backup does not start with a compressed public key".to_owned(),
        ));
    }
    if let Some(message) = BitsharesJohn::payload_error(1, data.len()) {
        return Err(ExtractError::Invalid(format!(
            "not a BitShares backup: {message}"
        )));
    }
    Ok(data)
}

fn values(artifact: &Artifact) -> Result<Vec<BitsharesJohn>, ExtractError> {
    if let Some(keys) = sqlite_wallet(artifact)? {
        if keys.is_empty() {
            return Err(ExtractError::Unsupported(
                "SQLite database has no BitShares wallet key".to_owned(),
            ));
        }
        return Ok(keys
            .into_iter()
            .map(|data| BitsharesJohn {
                payload_type: 0,
                data,
            })
            .collect());
    }
    Ok(vec![BitsharesJohn {
        payload_type: 1,
        data: backup(artifact)?,
    }])
}

impl Extractor for BitsharesExtractor {
    fn slug(&self) -> &'static str {
        BitsharesJohn::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match sqlite_wallet(artifact) {
            Ok(Some(keys)) if !keys.is_empty() => Probe::yes("BitShares SQLite wallet"),
            Ok(Some(_)) | Err(_) => Probe::No,
            Ok(None) => match backup(artifact) {
                Ok(_) => Probe::maybe("BitShares backups have no signature"),
                Err(_) => Probe::No,
            },
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(values(artifact)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
