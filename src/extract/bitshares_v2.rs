//! BitShares 2 wallet extraction: SQLite wallets and backup files, as
//! bitshares2john reads them.

use super::{
    Artifact, CompanionSpec, ExtractError, Extracted, Extractor, LeftOut, Probe, budget_exceeded,
    sqlite,
};
use crate::types::BitsharesV2;
use crate::{HashType, HashValue};

pub struct BitsharesV2Extractor;

/// The type 0 payload: the IV block and the padding block John decrypts.
const WALLET_KEY_TAIL: usize = 32;
/// Larger SQLite files are not wallets this extractor reads whole.
const MAX_SQLITE: u64 = 64 * 1024 * 1024;

/// The `encryption_key` of every wallet record, in file order. Other programs
/// use that name too, so the record must have a wallet's other members.
fn wallet_keys(data: &[u8]) -> (Vec<Vec<u8>>, LeftOut) {
    let mut keys = Vec::new();
    let mut left_out = LeftOut::default();
    sqlite::for_each_text_row(data, |row| {
        for value in row {
            match wallet_key(value) {
                Some(Ok(tail)) if !keys.contains(&tail) => keys.push(tail),
                Some(Err(reason)) => left_out.add(reason),
                _ => {}
            }
        }
    });
    (keys, left_out)
}

/// The last blocks of a wallet record's key, or why John cannot use them.
fn wallet_key(value: &str) -> Option<Result<Vec<u8>, &'static str>> {
    const MEMBERS: [&str; 4] = [
        "public_name",
        "chain_id",
        "password_pubkey",
        "encrypted_brainkey",
    ];
    let record: serde_json::Value = serde_json::from_str(value).ok()?;
    let record = record.as_object()?;
    let key = record.get("encryption_key")?;
    if !MEMBERS.iter().any(|name| record.contains_key(*name)) {
        return None;
    }
    let Some(key) = key.as_str().and_then(|key| hex::decode(key).ok()) else {
        return Some(Err(
            "BitShares wallets whose encryption_key is not hexadecimal",
        ));
    };
    if key.len() < WALLET_KEY_TAIL || !key.len().is_multiple_of(16) {
        return Some(Err(
            "BitShares wallets whose encryption_key is not whole AES blocks",
        ));
    }
    Some(Ok(key[key.len() - WALLET_KEY_TAIL..].to_vec()))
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
    let data = sqlite::read(artifact)?;
    let (keys, left_out) = wallet_keys(&data);
    left_out.report(artifact, !keys.is_empty())?;
    sqlite::note_log(artifact, &data);
    Ok(Some(keys))
}

fn names_a_wallet(artifact: &Artifact) -> bool {
    let source = artifact.primary();
    let start = source.read_vec(0, source.len().min(super::TEXT_PROBE_PREFIX));
    start.is_ok_and(|start| {
        ["\"encryption_key\"", "\"public_name\""]
            .iter()
            .all(|name| memchr::memmem::find(&start, name.as_bytes()).is_some())
    })
}

/// A backup file: a compressed secp256k1 public key, then AES-CBC blocks.
fn backup(artifact: &Artifact) -> Result<Vec<u8>, ExtractError> {
    let source = artifact.primary();
    if source.is_empty() {
        return Err(ExtractError::Invalid(
            "BitShares backup wallet is empty".to_owned(),
        ));
    }
    if source.len() > BitsharesV2::MAX_PAYLOAD as u64 {
        return Err(ExtractError::Unsupported(format!(
            "BitShares backup is {} bytes; John reads backups of at most {} bytes",
            source.len(),
            BitsharesV2::MAX_PAYLOAD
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
    if let Some(message) = BitsharesV2::payload_error(1, data.len()) {
        return Err(ExtractError::Invalid(format!(
            "not a BitShares backup: {message}"
        )));
    }
    Ok(data)
}

fn values(artifact: &Artifact) -> Result<Vec<BitsharesV2>, ExtractError> {
    if let Some(keys) = sqlite_wallet(artifact)? {
        if keys.is_empty() {
            return Err(ExtractError::Unsupported(
                "SQLite database has no BitShares wallet key".to_owned(),
            ));
        }
        return Ok(keys
            .into_iter()
            .map(|data| BitsharesV2 {
                payload_type: 0,
                data,
            })
            .collect());
    }
    Ok(vec![BitsharesV2 {
        payload_type: 1,
        data: backup(artifact)?,
    }])
}

impl Extractor for BitsharesV2Extractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        &[sqlite::WAL]
    }

    fn slug(&self) -> &'static str {
        BitsharesV2::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match sqlite_wallet(artifact) {
            Ok(Some(keys)) if !keys.is_empty() => Probe::yes("BitShares SQLite wallet"),
            Err(error) if budget_exceeded(&error) && names_a_wallet(artifact) => {
                Probe::maybe("a BitShares SQLite wallet too large to read whole")
            }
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
