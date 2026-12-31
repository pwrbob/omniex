//! LastPass vault extraction.

use std::collections::BTreeSet;
use std::str;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use byteorder::{BigEndian, ByteOrder};
use sha2::{Digest, Sha256};

use super::{
    Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe, companion_text, sqlite,
};
use crate::types::{Lastpass, LastpassPlaintext};
use crate::{HashType, HashValue};

pub struct LastpassExtractor;

struct Vault {
    iterations: Option<u32>,
    encrypted: Vec<u8>,
    iv: [u8; 16],
}

fn decode_base64(value: &str) -> Option<Vec<u8>> {
    STANDARD
        .decode(value.trim())
        .or_else(|_| STANDARD_NO_PAD.decode(value.trim()))
        .ok()
}

fn parse_encu(data: &[u8]) -> Result<(Vec<u8>, [u8; 16]), ExtractError> {
    let text = str::from_utf8(data)
        .map_err(|_| ExtractError::Invalid("LastPass ENCU record is not UTF-8".to_owned()))?;
    let text = text.trim();
    let Some(rest) = text.strip_prefix('!') else {
        return Err(ExtractError::Unsupported(
            "LastPass ENCU record has no initialization vector".to_owned(),
        ));
    };
    let (iv, encrypted) = rest
        .split_once('|')
        .ok_or_else(|| ExtractError::Invalid("invalid LastPass ENCU record".to_owned()))?;
    let iv = decode_base64(iv)
        .ok_or_else(|| ExtractError::Invalid("invalid LastPass ENCU IV".to_owned()))?;
    let encrypted = decode_base64(encrypted)
        .ok_or_else(|| ExtractError::Invalid("invalid LastPass ENCU data".to_owned()))?;
    let iv = iv
        .try_into()
        .map_err(|_| ExtractError::Invalid("LastPass ENCU IV must be 16 bytes".to_owned()))?;
    if encrypted.is_empty() || !encrypted.len().is_multiple_of(16) {
        return Err(ExtractError::Invalid(
            "LastPass ENCU email is not whole AES blocks".to_owned(),
        ));
    }
    Ok((encrypted, iv))
}

fn block_vault(blob: &[u8], iterations: Option<u32>) -> Result<Vault, ExtractError> {
    let mut offset = 0;
    while offset + 8 <= blob.len() {
        let identifier = &blob[offset..offset + 4];
        let size = BigEndian::read_u32(&blob[offset + 4..offset + 8]) as usize;
        offset += 8;
        let end = offset
            .checked_add(size)
            .filter(|end| *end <= blob.len())
            .ok_or_else(|| ExtractError::Invalid("truncated LastPass vault record".to_owned()))?;
        if identifier == b"ENCU" {
            let (encrypted, iv) = parse_encu(&blob[offset..end])?;
            return Ok(Vault {
                iterations,
                encrypted,
                iv,
            });
        }
        offset = end;
    }
    Err(ExtractError::Unsupported(
        "LastPass vault has no ENCU record".to_owned(),
    ))
}

fn decode_vault(blob: &[u8], iterations: Option<u32>) -> Result<Vault, ExtractError> {
    if blob.starts_with(b"LPAV") {
        return block_vault(blob, iterations);
    }
    if blob.starts_with(b"!") {
        let (encrypted, iv) = parse_encu(blob)?;
        return Ok(Vault {
            iterations,
            encrypted,
            iv,
        });
    }
    Err(ExtractError::Unsupported("not a LastPass vault".to_owned()))
}

fn is_record_char(byte: char) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, '+' | '/' | '=' | '!' | '|')
}

fn is_base64_char(byte: char) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, '+' | '/' | '=')
}

fn text_vault(text: &str, iterations: Option<u32>) -> Option<Vault> {
    if text.starts_with('!') {
        let end = text
            .find(|byte| !is_record_char(byte))
            .unwrap_or(text.len());
        return decode_vault(&text.as_bytes()[..end], iterations).ok();
    }
    let token: String = text
        .trim_start()
        .chars()
        .take_while(|byte| is_base64_char(*byte))
        .collect();
    let token = token.strip_prefix("LPB64").unwrap_or(&token);
    let blob = decode_base64(token)?;
    decode_vault(&blob, iterations).ok()
}

fn prefixed_vault(text: &str) -> Option<Vault> {
    for (index, _) in text.match_indices("iterations=") {
        let rest = &text[index + "iterations=".len()..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            continue;
        }
        let (Ok(iterations), Some(rest)) =
            (rest[..digits].parse(), rest[digits..].strip_prefix(';'))
        else {
            continue;
        };
        if let Some(vault) = text_vault(rest, Some(iterations)) {
            return Some(vault);
        }
    }
    None
}

/// Finds the vault of the given user in a browser's database. Each row names
/// its account by the SHA-256 of the user name.
fn database_vault(artifact: &Artifact) -> Result<Vault, ExtractError> {
    let database = sqlite::Database::open(artifact)?;
    let wanted = username(artifact)?.map(|name| hex::encode(Sha256::digest(name)));
    let is_hash = |text: &&String| text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit());
    let mut found: Vec<(Option<String>, Vault)> = Vec::new();
    sqlite::for_each_text_row(&database, |row| {
        let vault = row
            .iter()
            .find_map(|value| prefixed_vault(value).or_else(|| text_vault(value, None)));
        if let Some(vault) = vault {
            let account = row.iter().find(is_hash).map(|hash| hash.to_lowercase());
            found.push((account, vault));
        }
    })?;
    let accounts: BTreeSet<_> = found.iter().map(|(account, _)| account.clone()).collect();
    // With several accounts, any but the named one would pair a vault with
    // the wrong name.
    let chosen = found
        .iter()
        .position(|(account, _)| account.is_some() && *account == wanted)
        .or((accounts.len() == 1).then_some(0));
    let Some(chosen) = chosen else {
        return Err(ExtractError::Unsupported(if found.is_empty() {
            "not a LastPass vault".to_owned()
        } else {
            format!(
                "the LastPass database holds {} accounts, and none is that of the `username` \
                 companion",
                accounts.len()
            )
        }));
    };
    if accounts.len() > 1 {
        artifact.note_skipped(format!(
            "{} other LastPass accounts of the database; name each in turn with `--companion \
             username=`",
            accounts.len() - 1
        ));
    }
    sqlite::note_log(artifact, &database);
    Ok(found.swap_remove(chosen).1)
}

fn vault(artifact: &Artifact) -> Result<Vault, ExtractError> {
    if sqlite::is_database(artifact)? {
        return database_vault(artifact);
    }
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if let Ok(text) = str::from_utf8(&data) {
        if let Some(vault) = prefixed_vault(text) {
            return Ok(vault);
        }
        for line in text.lines() {
            if let Some(blob) = decode_base64(line.trim())
                && blob.starts_with(b"LPAV")
            {
                return decode_vault(&blob, None);
            }
        }
    }
    if data.starts_with(b"LPAV") {
        return decode_vault(&data, None);
    }
    if let Some(rest) = data.strip_prefix(b"LPB64") {
        return decode_base64(&String::from_utf8_lossy(rest))
            .ok_or_else(|| ExtractError::Invalid("invalid LastPass LPB64 payload".to_owned()))
            .and_then(|blob| decode_vault(&blob, None));
    }
    Err(ExtractError::Unsupported("not a LastPass vault".to_owned()))
}

fn username(artifact: &Artifact) -> Result<Option<String>, ExtractError> {
    Ok(companion_text(artifact, "username")?.map(|name| name.to_lowercase()))
}

fn iterations(artifact: &Artifact) -> Result<Option<u32>, ExtractError> {
    let Some(text) = companion_text(artifact, "iterations")? else {
        return Ok(None);
    };
    match text.parse::<u32>() {
        Ok(iterations) if iterations > 0 => Ok(Some(iterations)),
        _ => Err(ExtractError::Invalid(format!(
            "the companion `iterations` is not a number above 0: {}",
            text.escape_debug()
        ))),
    }
}

fn build(artifact: &Artifact) -> Result<Lastpass, ExtractError> {
    let vault = vault(artifact)?;
    let username = username(artifact)?.ok_or_else(|| {
        ExtractError::Unsupported("missing LastPass username companion (`username`)".to_owned())
    })?;
    let iterations = match vault.iterations {
        Some(iterations) => iterations,
        None => iterations(artifact)?.ok_or_else(|| {
            ExtractError::Unsupported("missing LastPass iteration companion".to_owned())
        })?,
    };
    Ok(Lastpass {
        digest: vault.encrypted,
        iterations,
        username,
        iv: Some(vault.iv),
        plaintext: Some(LastpassPlaintext::Username),
    })
}

const COMPANIONS: &[CompanionSpec] = &[
    CompanionSpec::required("username", "account username, usually the account email"),
    CompanionSpec::optional(
        "iterations",
        "KDF iteration count when the vault does not embed it",
    ),
    sqlite::WAL,
];

impl Extractor for LastpassExtractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn slug(&self) -> &'static str {
        Lastpass::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let vault = match vault(artifact) {
            Ok(vault) => vault,
            Err(error) => return sqlite::probe_failure(artifact, &error),
        };
        if !matches!(username(artifact), Ok(Some(_)))
            || (vault.iterations.is_none() && !matches!(iterations(artifact), Ok(Some(_))))
        {
            return Probe::Maybe(
                "LastPass vault needs `username` and `iterations` companions".to_owned(),
            );
        }
        Probe::yes("LastPass vault ENCU record")
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(build(artifact)?) as Box<dyn HashValue>])
    }
}
