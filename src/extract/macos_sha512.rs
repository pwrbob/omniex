//! macOS local account SHA512 password plist extraction.

use super::macos_sha1::shadow;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::MacosSha512;
use crate::{HashType, HashValue};

const SHADOW_HASH_LENGTH: usize = 68;

fn hash(blob: &[u8]) -> Result<MacosSha512, ExtractError> {
    if blob.len() != SHADOW_HASH_LENGTH {
        return Err(ExtractError::Invalid(
            "macOS SHA512 shadow hash has the wrong length".to_owned(),
        ));
    }
    Ok(MacosSha512 {
        salt: blob[..4].try_into().expect("four-byte salt"),
        digest: blob[4..].try_into().expect("sixty-four-byte digest"),
    })
}

fn parse(artifact: &Artifact) -> Result<Vec<MacosSha512>, ExtractError> {
    let data = shadow::read(artifact, super::plist::is_plist)?;
    shadow::hashes(artifact, &data, "SALTED-SHA512", |value| {
        hash(value.as_data().unwrap_or_default())
    })
}

pub struct MacosSha512Extractor;

impl Extractor for MacosSha512Extractor {
    fn slug(&self) -> &'static str {
        MacosSha512::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        shadow::probe(parse(artifact), "macOS SHA512 shadow hash")
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
