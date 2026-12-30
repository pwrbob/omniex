//! Apple DMG `encrcdsa` AES key-blob extraction (`$dmg$3`).

use byteorder::{BigEndian, ByteOrder};

use super::apple_dmg_v2_3des::password_header;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::AppleDmgV2Aes;
use crate::{HashType, HashValue};

pub struct AppleDmgV2AesExtractor;

const HEADER_SIZE: usize = 76;
const MAGIC: &[u8] = b"encrcdsa";
const AES_ALGORITHM: u32 = 0x8000_0001;

fn number<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], ExtractError> {
    data.get(offset..offset + N)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| ExtractError::Invalid("truncated DMG header".to_owned()))
}

fn parse(artifact: &Artifact) -> Result<AppleDmgV2Aes, ExtractError> {
    let source = artifact.primary();
    let mut header = vec![0; HEADER_SIZE];
    source.read_exact_at(0, &mut header).map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if &header[..8] != MAGIC {
        return Err(ExtractError::Unsupported("not an encrcdsa DMG".to_owned()));
    }
    let version = BigEndian::read_u32(&number::<4>(&header, 8)?);
    if version != 2 {
        return Err(ExtractError::Unsupported(format!(
            "unsupported encrcdsa header version {version}"
        )));
    }
    let datasize = BigEndian::read_u64(&number::<8>(&header, 56)?);
    let dataoffset = BigEndian::read_u64(&number::<8>(&header, 64)?);
    let password = password_header(source, BigEndian::read_u32(&number::<4>(&header, 72)?))?;
    let iterations = password.iterations;
    let unsupported = |reason: String| ExtractError::Unsupported(reason);
    let salt = password.salt.as_slice().try_into().map_err(|_| {
        unsupported(format!(
            "unsupported DMG salt length {}",
            password.salt.len()
        ))
    })?;
    let key_blob = password
        .keyblob
        .as_slice()
        .try_into()
        .ok()
        .filter(|_| password.key_bits == 192 && password.algorithm == AES_ALGORITHM)
        .ok_or_else(|| unsupported("DMG key blob is not an AES-192 blob".to_owned()))?;
    if iterations == 0 {
        return Err(ExtractError::Invalid(
            "DMG iteration count is zero".to_owned(),
        ));
    }
    if datasize == 0 {
        return Err(ExtractError::Invalid("DMG data size is zero".to_owned()));
    }
    if dataoffset >= source.len() {
        return Err(ExtractError::Invalid(
            "DMG data offset is outside the artifact".to_owned(),
        ));
    }
    Ok(AppleDmgV2Aes {
        salt,
        key_blob,
        iterations,
    })
}

impl Extractor for AppleDmgV2AesExtractor {
    fn slug(&self) -> &'static str {
        AppleDmgV2Aes::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Apple DMG encrcdsa AES-192 key blob"),
            Err(ExtractError::Unsupported(reason))
                if reason.starts_with("unsupported encrcdsa") =>
            {
                Probe::maybe(reason)
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
