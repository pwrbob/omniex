//! macOS local account PBKDF2-SHA512 password plist extraction.

use super::macos_sha1::shadow;
use super::plist::Value;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::MacosPbkdf2Sha512;
use crate::{HashType, HashValue};

const SALT_LENGTH: usize = 32;
const ENTROPY_LENGTH: usize = 64;

fn hash(entry: &Value) -> Result<MacosPbkdf2Sha512, ExtractError> {
    let salt = entry
        .get("salt")
        .and_then(Value::as_data)
        .ok_or_else(|| ExtractError::Invalid("missing PBKDF2 salt".to_owned()))?;
    let entropy = entry
        .get("entropy")
        .and_then(Value::as_data)
        .ok_or_else(|| ExtractError::Invalid("missing PBKDF2 entropy".to_owned()))?;
    let iterations = entry
        .get("iterations")
        .and_then(Value::as_int)
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| ExtractError::Invalid("invalid PBKDF2 iteration count".to_owned()))?;
    if salt.len() != SALT_LENGTH {
        return Err(ExtractError::Invalid(
            "macOS PBKDF2 salt must be 32 bytes".to_owned(),
        ));
    }
    // macOS stores 128 bytes; as in mac2john.py, the first digest is enough.
    let entropy = entropy.get(..ENTROPY_LENGTH).ok_or_else(|| {
        ExtractError::Invalid("macOS PBKDF2 entropy must be at least 64 bytes".to_owned())
    })?;
    Ok(MacosPbkdf2Sha512 {
        iterations,
        salt: salt.to_vec(),
        digest: entropy.to_vec(),
    })
}

fn parse(artifact: &Artifact) -> Result<Vec<MacosPbkdf2Sha512>, ExtractError> {
    let data = shadow::read(artifact, super::plist::is_plist)?;
    shadow::hashes(artifact, &data, "SALTED-SHA512-PBKDF2", hash)
}

pub struct MacosPbkdf2Sha512Extractor;

impl Extractor for MacosPbkdf2Sha512Extractor {
    fn slug(&self) -> &'static str {
        MacosPbkdf2Sha512::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        shadow::probe(parse(artifact), "macOS PBKDF2-SHA512 shadow hash")
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
