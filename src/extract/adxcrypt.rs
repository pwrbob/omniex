//! IBM/Toshiba 4690 ADXCSOUF extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Adxcrypt;
use crate::{HashType, HashValue};

pub struct AdxcryptExtractor;

fn user_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

/// Whether the file looks like the space-padded ADXEPW0F layout, which
/// adxcsouf2john reads as a different record type.
fn padded_layout(data: &[u8]) -> bool {
    let head = &data[..data.len().min(2048)];
    head.iter().filter(|byte| matches!(byte, b' ' | 0)).count() > 128
}

/// Finds `<user> <8 digits>` records with the leftmost-first semantics of
/// adxcsouf2john's `([a-zA-Z0-9_-]{3,9})\ (\d{8})` search.
fn pairs(data: &[u8]) -> Vec<(String, String)> {
    if padded_layout(data) {
        return Vec::new();
    }
    let record = |start: usize| {
        (3..=9).rev().find_map(|len| {
            let user = data.get(start..start + len)?;
            let hash = data.get(start + len + 1..start + len + 9)?;
            (user.iter().all(|byte| user_byte(*byte))
                && data[start + len] == b' '
                && hash.iter().all(u8::is_ascii_digit))
            .then_some(len)
        })
    };
    let mut result = Vec::new();
    let mut index = 0;
    while index < data.len() {
        let Some(len) = record(index) else {
            index += 1;
            continue;
        };
        let user = String::from_utf8_lossy(&data[index..index + len]).into_owned();
        let hash = String::from_utf8_lossy(&data[index + len + 1..index + len + 9]).into_owned();
        result.push((user, hash));
        index += len + 9;
    }
    result
}

impl Extractor for AdxcryptExtractor {
    fn slug(&self) -> &'static str {
        Adxcrypt::SLUG
    }

    fn exact(&self) -> bool {
        false
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match artifact.primary().read_all() {
            Ok(data) if !pairs(&data).is_empty() => {
                Probe::maybe("ADXCSOUF-style user records; use `--type adxcrypt`")
            }
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let data = artifact.primary().read_all().map_err(|error| {
            ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
        })?;
        let pairs = pairs(&data);
        if pairs.is_empty() {
            return Err(ExtractError::Unsupported(
                "no ADXCSOUF user records found".to_owned(),
            ));
        }
        Ok(pairs
            .into_iter()
            .map(|(_, hash)| Box::new(Adxcrypt { payload: hash }) as Box<dyn HashValue>)
            .collect())
    }
}
