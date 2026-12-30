//! Armory wallet extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Armory;
use crate::{HashType, HashValue};

pub struct ArmoryExtractor;

const MAGIC: &[u8] = b"\xbaWALLET\x00";
const HEADER_LEN: usize = 2107;
const ADDRESS_LEN: usize = 237;
const ADDRESS_HASH_LEN: usize = 20;

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn le_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset + 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn le_i64(data: &[u8], offset: usize) -> Option<i64> {
    let bytes = data.get(offset..offset + 8)?;
    Some(i64::from_le_bytes(bytes.try_into().ok()?))
}

struct Kdf {
    memory: u32,
    iterations: u32,
    salt: [u8; 32],
}

fn kdf(data: &[u8]) -> Result<Kdf, ExtractError> {
    // The tools take the memory size as 32 bits; Armory uses at most 32 MiB.
    let memory = le_u64(data, 334)
        .ok_or_else(|| ExtractError::Invalid("truncated Armory KDF".to_owned()))?;
    let memory = u32::try_from(memory)
        .map_err(|_| ExtractError::Invalid("the Armory KDF memory is too large".to_owned()))?;
    let iterations = le_u32(data, 342)
        .ok_or_else(|| ExtractError::Invalid("truncated Armory KDF".to_owned()))?;
    let salt = data
        .get(346..378)
        .ok_or_else(|| ExtractError::Invalid("truncated Armory KDF salt".to_owned()))?;
    if memory == 0 || iterations == 0 {
        return Err(ExtractError::Unsupported(
            "Armory wallet has no key derivation parameters".to_owned(),
        ));
    }
    if !Armory::memory_fits(memory) {
        return Err(ExtractError::Unsupported(
            "the Armory KDF memory is not a power of two of 1024 bytes or more".to_owned(),
        ));
    }
    Ok(Kdf {
        memory,
        iterations,
        salt: salt.try_into().expect("32-byte salt"),
    })
}

fn truncated() -> ExtractError {
    ExtractError::Invalid("truncated Armory entry".to_owned())
}

/// The hash of an address entry with an encrypted private key of its own.
fn address(hash: &[u8], raw: &[u8], kdf: &Kdf) -> Option<Armory> {
    let flags = le_u64(raw, 28)?;
    let chain_index = le_i64(raw, 72)?;
    let has_private = flags & 1 != 0;
    let encrypted = flags & 4 != 0;
    let pending = flags & 8 != 0;
    if !has_private || !encrypted || pending || chain_index == -1 {
        return None;
    }
    let iv: [u8; 16] = raw.get(88..104)?.try_into().ok()?;
    let private_key: [u8; 32] = raw.get(108..140)?.try_into().ok()?;
    if iv == [0; 16] || private_key == [0; 32] {
        return None;
    }
    Some(Armory {
        address: hash.try_into().ok()?,
        private_key,
        iv,
        memory: kdf.memory,
        iterations: kdf.iterations,
        salt: kdf.salt,
    })
}

/// Reads one entry at `offset` and returns the offset behind it.
fn entry(
    data: &[u8],
    offset: usize,
    kdf: &Kdf,
    hashes: &mut Vec<Armory>,
) -> Result<usize, ExtractError> {
    let kind = data[offset];
    let body = offset + 1;
    // Comments and deletions have a length behind the key they belong to.
    let key = match kind {
        0 => {
            let end = body + ADDRESS_HASH_LEN + ADDRESS_LEN;
            let (hash, raw) = data
                .get(body..end)
                .ok_or_else(truncated)?
                .split_at(ADDRESS_HASH_LEN);
            hashes.extend(address(hash, raw, kdf));
            return Ok(end);
        }
        1 => ADDRESS_HASH_LEN,
        2 => 32,
        4 => 0,
        _ => {
            return Err(ExtractError::Unsupported(format!(
                "unsupported Armory wallet entry of type {kind}"
            )));
        }
    };
    let length = data
        .get(body + key..body + key + 2)
        .map(|bytes| usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
        .ok_or_else(truncated)?;
    Some(body + key + 2 + length)
        .filter(|end| *end <= data.len())
        .ok_or_else(truncated)
}

fn parse(artifact: &Artifact) -> Result<Vec<Armory>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if data.get(..MAGIC.len()) != Some(MAGIC) {
        return Err(ExtractError::Unsupported("not an Armory wallet".to_owned()));
    }
    if data.len() < HEADER_LEN {
        return Err(ExtractError::Invalid("truncated Armory wallet".to_owned()));
    }
    let kdf = kdf(&data)?;
    let mut hashes = Vec::new();
    let mut offset = HEADER_LEN;
    while offset < data.len() {
        offset = match entry(&data, offset, &kdf, &mut hashes) {
            Ok(next) => next,
            Err(error) if hashes.is_empty() => return Err(error),
            Err(error) => {
                artifact.note_skipped(format!(
                    "the last {} bytes of the wallet: {error}",
                    data.len() - offset
                ));
                break;
            }
        };
    }
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "Armory wallet has no encrypted private keys".to_owned(),
        ));
    }
    Ok(hashes)
}

impl Extractor for ArmoryExtractor {
    fn slug(&self) -> &'static str {
        Armory::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Armory wallet header and encrypted keys"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
