//! Password Safe v3 extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Pwsafe;
use crate::{HashType, HashValue};

const MAGIC: &[u8] = b"PWS3";
/// The signature, salt, iteration count and verification hash.
const START: u64 = 72;
/// What hashcat reads. A database with few entries can be shorter.
const HASHCAT_HEADER: u64 = 360;

fn parse(artifact: &Artifact) -> Result<Pwsafe, ExtractError> {
    let source = artifact.primary();
    let read = |offset, length| {
        source.read_vec(offset, length).map_err(|error| {
            ExtractError::Invalid(format!("truncated Password Safe v3 header: {error}"))
        })
    };
    let magic = read(0, MAGIC.len() as u64)?;
    if magic != MAGIC {
        return Err(ExtractError::Unsupported(
            "missing Password Safe `PWS3` signature".to_owned(),
        ));
    }
    let data = read(0, START)?;
    let header = if source.len() >= HASHCAT_HEADER {
        Some(read(START, HASHCAT_HEADER - START)?)
    } else {
        None
    };
    Ok(Pwsafe {
        salt: data[4..36].try_into().expect("32-byte salt"),
        iterations: LittleEndian::read_u32(&data[36..40]),
        digest: data[40..72].try_into().expect("32-byte digest"),
        header,
    })
}

pub struct PwsafeExtractor;

impl Extractor for PwsafeExtractor {
    fn slug(&self) -> &'static str {
        Pwsafe::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Password Safe v3 header"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
