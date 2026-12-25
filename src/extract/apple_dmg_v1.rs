//! Apple DMG `cdsaencr` (header version 1) extraction, as dmg2john reads it.

use byteorder::{BigEndian, ByteOrder};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::AppleDmgV1;
use crate::{HashType, HashValue};

pub struct AppleDmgV1Extractor;

/// Largest salt John's DMG format accepts.
const MAX_SALT: usize = 20;

fn number<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], ExtractError> {
    data.get(offset..offset + N)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| ExtractError::Invalid("truncated DMG header".to_owned()))
}

const V1_HEADER_SIZE: usize = 1276;
const V1_MAGIC: &[u8] = b"cdsaencr";

fn parse(source: &dyn super::ReadAt) -> Result<AppleDmgV1, ExtractError> {
    if source.len() < 8 {
        return Err(ExtractError::Unsupported("not a DMG v1 image".to_owned()));
    }
    let mut tail = [0; 8];
    source
        .read_exact_at(source.len() - 8, &mut tail)
        .map_err(|error| ExtractError::Invalid(format!("cannot read DMG tail: {error}")))?;
    if tail.as_slice() != V1_MAGIC {
        return Err(ExtractError::Unsupported("not a DMG v1 image".to_owned()));
    }
    if source.len() < V1_HEADER_SIZE as u64 {
        return Err(ExtractError::Invalid(
            "DMG v1 header is truncated".to_owned(),
        ));
    }
    let mut header = vec![0; V1_HEADER_SIZE];
    source
        .read_exact_at(source.len() - V1_HEADER_SIZE as u64, &mut header)
        .map_err(|error| ExtractError::Invalid(format!("cannot read DMG v1 header: {error}")))?;
    let iterations = BigEndian::read_u32(&number::<4>(&header, 48)?);
    let salt_len = BigEndian::read_u32(&number::<4>(&header, 52)?);
    let aes_len = BigEndian::read_u32(&number::<4>(&header, 136)?);
    let hmac_len = BigEndian::read_u32(&number::<4>(&header, 436)?);
    if salt_len as usize > MAX_SALT || aes_len > 296 || hmac_len > 300 {
        return Err(ExtractError::Unsupported(
            "DMG v1 key blob is too large".to_owned(),
        ));
    }
    let salt = &header[56..56 + salt_len as usize];
    let aes_key = &header[140..140 + aes_len as usize];
    let hmac_key = &header[440..440 + hmac_len as usize];
    Ok(AppleDmgV1 {
        salt: salt.to_vec(),
        wrapped_aes_key: aes_key.to_vec(),
        wrapped_hmac_key: hmac_key.to_vec(),
        iterations: Some(iterations),
    })
}

impl Extractor for AppleDmgV1Extractor {
    fn slug(&self) -> &'static str {
        AppleDmgV1::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact.primary()) {
            Ok(_) => Probe::yes("Apple DMG cdsaencr header"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![
            Box::new(parse(artifact.primary())?) as Box<dyn HashValue>
        ])
    }
}
