//! BitShares v0.x LevelDB wallet extraction: the `checksum` record, which
//! holds SHA-512 of the password's SHA-512.
//!
//! BitShares 2 SQLite wallets hold an encrypted key instead; they are
//! `bitshares-payload`.

use std::collections::HashSet;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt};
use crate::types::Bitshares;
use crate::{HashType, HashValue};

pub struct BitsharesWalletExtractor;

const CHUNK: usize = 64 * 1024;
const OVERLAP: usize = 512;

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_digest(text: &[u8]) -> Option<[u8; 64]> {
    if text.len() != 128 {
        return None;
    }
    let mut digest = [0; 64];
    for (index, pair) in text.as_chunks::<2>().0.iter().enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        digest[index] = (high << 4) | low;
    }
    Some(digest)
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return offsets;
    }
    let mut index = 0;
    while index + needle.len() <= haystack.len() {
        if &haystack[index..index + needle.len()] == needle {
            offsets.push(index);
            index += needle.len();
        } else {
            index += 1;
        }
    }
    offsets
}

fn leveldb_values(chunk: &[u8], base: u64, found: &mut Vec<(u64, [u8; 64])>) {
    for offset in find_all(chunk, b"checksum") {
        let start = offset + b"checksum".len() + 3;
        let Some(text) = chunk.get(start..start + 128) else {
            continue;
        };
        if let Some(digest) = decode_digest(text) {
            found.push((base + offset as u64, digest));
        }
    }
}

fn scan(source: &dyn ReadAt) -> Result<Vec<(u64, [u8; 64])>, ExtractError> {
    let length = source.len();
    let mut found = Vec::new();
    let mut offset = 0;
    while offset < length {
        let mut buffer = vec![0; CHUNK];
        let read = source.read_at(offset, &mut buffer).map_err(|error| {
            ExtractError::Invalid(format!("cannot read BitShares wallet: {error}"))
        })?;
        if read == 0 {
            break;
        }
        buffer.truncate(read);
        leveldb_values(&buffer, offset, &mut found);
        if offset + read as u64 >= length {
            break;
        }
        let advance = read.saturating_sub(OVERLAP);
        offset += advance.max(1) as u64;
    }

    found.sort_by_key(|(offset, _)| *offset);
    let mut seen = HashSet::new();
    found.retain(|(_, digest)| seen.insert(*digest));
    Ok(found)
}

fn parse(artifact: &Artifact) -> Result<Vec<Bitshares>, ExtractError> {
    let source = artifact.primary();
    if source.is_empty() {
        return Err(ExtractError::Invalid(
            "BitShares wallet is empty".to_owned(),
        ));
    }
    let found = scan(source)?;
    if found.is_empty() {
        return Err(ExtractError::Unsupported(
            "BitShares wallet has no checksum record".to_owned(),
        ));
    }
    Ok(found
        .into_iter()
        .map(|(_, digest)| Bitshares { digest })
        .collect())
}

impl Extractor for BitsharesWalletExtractor {
    fn slug(&self) -> &'static str {
        Bitshares::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(values) if !values.is_empty() => Probe::yes("BitShares LevelDB wallet"),
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
