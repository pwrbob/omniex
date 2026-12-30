//! BitShares v0.x LevelDB wallet extraction: the `checksum` record, which
//! holds SHA-512 of the password's SHA-512.
//!
//! BitShares 2 SQLite wallets hold an encrypted key instead; they are
//! `bitshares-v2`.

use std::collections::HashSet;

use super::{
    Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, budget_exceeded, leveldb,
};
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

/// The name of a record's checksum and what stands between it and the digits
/// in the database: the type of a string and its length, 128, as `fc` packs
/// them. `bts::wallet::master_key` is the only record with such a member.
const PACKED: &[u8] = b"checksum\x05\x80\x01";
/// The record's type as a wallet exported to JSON names it.
const EXPORTED: &[u8] = b"master_key_record_type";

type Digests = Vec<(u64, [u8; 64])>;

fn scan(source: &dyn ReadAt) -> Result<(Digests, bool), ExtractError> {
    let length = source.len();
    let mut found = Vec::new();
    let mut record = false;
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
        record |= [PACKED, EXPORTED]
            .iter()
            .any(|name| memchr::memmem::find(&buffer, name).is_some());
        if offset + read as u64 >= length {
            break;
        }
        let advance = read.saturating_sub(OVERLAP);
        offset += advance.max(1) as u64;
    }

    found.sort_by_key(|(offset, _)| *offset);
    let mut seen = HashSet::new();
    found.retain(|(_, digest)| seen.insert(*digest));
    Ok((found, record))
}

/// The digests, and whether one is in a wallet's master key record.
fn parse(artifact: &Artifact) -> Result<(Vec<Bitshares>, bool), ExtractError> {
    let source = artifact.primary();
    if source.is_empty() {
        return Err(ExtractError::Invalid(
            "BitShares wallet is empty".to_owned(),
        ));
    }
    let (found, record) = scan(source)?;
    if found.is_empty() {
        return Err(ExtractError::Unsupported(
            "BitShares wallet has no checksum record".to_owned(),
        ));
    }
    Ok((
        found
            .into_iter()
            .map(|(_, digest)| Bitshares { digest })
            .collect(),
        record,
    ))
}

impl Extractor for BitsharesWalletExtractor {
    fn slug(&self) -> &'static str {
        Bitshares::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok((_, true)) => Probe::yes("BitShares LevelDB wallet"),
            Ok((_, false)) => Probe::maybe(
                "a SHA-512 `checksum`, but not in the master key record of a BitShares wallet",
            ),
            Err(error)
                if budget_exceeded(&error) && leveldb::is_large_table(artifact.primary()) =>
            {
                Probe::maybe("a LevelDB table too large to check it whole")
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .0
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
