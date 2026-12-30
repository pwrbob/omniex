//! Dashlane database extraction.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Dashlane;
use crate::{HashType, HashValue};

pub struct DashlaneExtractor;

/// Bytes of a vault that the hash holds, from the salt on.
const VAULT_LEN: usize = 256;
/// What follows the 32-byte salt of the only kind of vault that can be
/// attacked.
const MARKER: &[u8] = b"KWC3";

fn vault(data: &[u8]) -> Option<Dashlane> {
    let (salt, rest) = data[..data.len().min(VAULT_LEN)].split_first_chunk()?;
    Some(Dashlane {
        salt: *salt,
        data: rest.strip_prefix(MARKER)?.to_vec(),
    })
}

/// A vault file starts with the salt. A secure archive is text with the vault
/// in base64 on the line behind `Data BEGIN`.
fn vaults(artifact: &Artifact) -> Result<Vec<Dashlane>, ExtractError> {
    let source = artifact.primary();
    let read = |length: u64| {
        source
            .read_vec(0, source.len().min(length))
            .map_err(|error| {
                ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
            })
    };
    if let Some(vault) = vault(&read(VAULT_LEN as u64)?) {
        return Ok(vec![vault]);
    }
    let data = read(u64::MAX)?;
    let mut lines = data.split(|byte| *byte == b'\n');
    let mut vaults = Vec::new();
    while let Some(line) = lines.next() {
        if memchr::memmem::find(line, b"Data BEGIN").is_none() {
            continue;
        }
        let Some(line) = lines.next() else {
            break;
        };
        vaults.extend(
            STANDARD
                .decode(line.trim_ascii())
                .ok()
                .and_then(|data| vault(&data)),
        );
    }
    if vaults.is_empty() {
        return Err(ExtractError::Unsupported(
            "no Dashlane `KWC3` vault found; other kinds cannot be attacked".to_owned(),
        ));
    }
    Ok(vaults)
}

impl Extractor for DashlaneExtractor {
    fn slug(&self) -> &'static str {
        Dashlane::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match vaults(artifact) {
            Ok(_) => Probe::yes("Dashlane `KWC3` vault"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vaults(artifact)?
            .into_iter()
            .map(|vault| Box::new(vault) as Box<dyn HashValue>)
            .collect())
    }
}
