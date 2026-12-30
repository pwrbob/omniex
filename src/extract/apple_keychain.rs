//! macOS login keychain extraction.

use std::io;

use memchr::memmem;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt};
use crate::types::AppleKeychain;
use crate::{HashType, HashValue};

pub struct AppleKeychainExtractor;

/// File header: magic, version 1.0, header size, and offsets of the schema and
/// of the signature.
const FILE_MAGIC: &[u8] = b"kych\x00\x01\x00\x00\x00\x00\x00\x10";
const SCHEMA_OFFSET: u64 = 12;
/// Table whose only record holds the database blob.
const METADATA_TABLE: u32 = 0x8000_8000;
const MAX_TABLES: u32 = 256;
const MAX_RECORDS: u32 = 256;
const TABLE_HEADER: u64 = 28;
const RECORD_HEADER: u64 = 24;

const BLOB_MAGIC: u32 = 0xfade_0711;
/// Versions of Apple's `ssblob.h`: 10.0, 10.1, and partitioned keychains.
const BLOB_VERSIONS: [u32; 3] = [0x100, 0x101, 0x200];
const BLOB_HEADER: u32 = 92;
const CIPHERTEXT: u32 = 48;

const SCAN_STEP: u64 = 1024 * 1024;
const PROBE_LIMIT: u64 = 1024 * 1024;
const NOT_KEYCHAIN: &str = "not a macOS keychain";

fn read(source: &dyn ReadAt, offset: u64, length: u64) -> Result<Vec<u8>, ExtractError> {
    source
        .read_vec(offset, length)
        .map_err(|error| ExtractError::Invalid(format!("damaged keychain: {error}")))
}

/// One keychain, which ends where the next one of the file starts.
struct Keychain<'a> {
    source: &'a dyn ReadAt,
    end: u64,
}

impl ReadAt for Keychain<'_> {
    fn len(&self) -> u64 {
        self.end
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.end.saturating_sub(offset)).unwrap_or(usize::MAX);
        let length = out.len().min(left);
        self.source.read_at(offset, &mut out[..length])
    }
}

fn number(source: &dyn ReadAt, offset: u64) -> Result<u32, ExtractError> {
    let bytes = read(source, offset, 4)?;
    Ok(u32::from_be_bytes(bytes.try_into().expect("four bytes")))
}

fn blob(source: &dyn ReadAt, start: u64) -> Result<AppleKeychain, ExtractError> {
    let header = read(source, start, u64::from(BLOB_HEADER))?;
    let field = |offset: usize| {
        u32::from_be_bytes(header[offset..offset + 4].try_into().expect("four bytes"))
    };
    let invalid = |reason: &str| ExtractError::Invalid(format!("damaged keychain: {reason}"));
    if field(0) != BLOB_MAGIC {
        return Err(invalid("the metadata record holds no database blob"));
    }
    if !BLOB_VERSIONS.contains(&field(4)) {
        return Err(ExtractError::Unsupported(format!(
            "unsupported keychain blob version {:#x}",
            field(4)
        )));
    }
    let (crypto_offset, total_length) = (field(8), field(12));
    if crypto_offset < BLOB_HEADER
        || crypto_offset
            .checked_add(CIPHERTEXT)
            .is_none_or(|end| end > total_length)
    {
        return Err(invalid("the database blob has impossible lengths"));
    }
    let data = read(
        source,
        start + u64::from(crypto_offset),
        u64::from(CIPHERTEXT),
    )?;
    Ok(AppleKeychain {
        salt: header[44..64].try_into().expect("twenty-byte salt"),
        iv: header[64..72].try_into().expect("eight-byte IV"),
        data: data.try_into().expect("48-byte ciphertext"),
    })
}

/// Follows the schema of the keychain at `start` to its database blobs. All
/// offsets count from the schema, a table, or a record.
fn keychain(source: &dyn ReadAt, start: u64) -> Result<Vec<AppleKeychain>, ExtractError> {
    let schema = start + u64::from(number(source, start + SCHEMA_OFFSET)?);
    let tables = number(source, schema + 4)?.min(MAX_TABLES);
    let mut hashes = Vec::new();
    for index in 0..u64::from(tables) {
        let table = schema + u64::from(number(source, schema + 8 + 4 * index)?);
        if number(source, table + 4)? != METADATA_TABLE {
            continue;
        }
        let records = number(source, table + 24)?.min(MAX_RECORDS);
        for index in 0..u64::from(records) {
            let offset = number(source, table + TABLE_HEADER + 4 * index)?;
            // Free slots hold zero or an odd link to the next one.
            if offset != 0 && offset % 4 == 0 {
                hashes.push(blob(source, table + u64::from(offset) + RECORD_HEADER)?);
            }
        }
    }
    if hashes.is_empty() {
        return Err(ExtractError::Invalid(
            "damaged keychain: no database blob in the metadata table".to_owned(),
        ));
    }
    Ok(hashes)
}

/// Offsets of the keychains that start in the first `limit` bytes.
fn keychains(source: &dyn ReadAt, limit: u64) -> Result<Vec<u64>, ExtractError> {
    let finder = memmem::Finder::new(FILE_MAGIC);
    let end = source.len().min(limit);
    let mut found = Vec::new();
    let mut start = 0;
    while start < end {
        let next = end.min(start + SCAN_STEP);
        let length = (next - start + FILE_MAGIC.len() as u64 - 1).min(source.len() - start);
        let data = read(source, start, length)?;
        found.extend(finder.find_iter(&data).map(|index| start + index as u64));
        start = next;
    }
    Ok(found)
}

fn parse(
    source: &dyn ReadAt,
    limit: u64,
) -> Result<(Vec<AppleKeychain>, Vec<ExtractError>), ExtractError> {
    let mut hashes: Vec<AppleKeychain> = Vec::new();
    let mut errors = Vec::new();
    let starts = keychains(source, limit)?;
    let ends = starts.iter().skip(1).copied().chain([source.len()]);
    for (start, end) in starts.iter().copied().zip(ends) {
        match keychain(&Keychain { source, end }, start) {
            Ok(found) => {
                for hash in found {
                    if !hashes.contains(&hash) {
                        hashes.push(hash);
                    }
                }
            }
            Err(error) => errors.push(error),
        }
    }
    if hashes.is_empty() {
        return Err(errors
            .into_iter()
            .next()
            .unwrap_or_else(|| ExtractError::Unsupported(NOT_KEYCHAIN.to_owned())));
    }
    Ok((hashes, errors))
}

impl Extractor for AppleKeychainExtractor {
    fn slug(&self) -> &'static str {
        AppleKeychain::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact.primary(), PROBE_LIMIT) {
            Ok(_) => Probe::yes("Apple login keychain database blob"),
            Err(ExtractError::Unsupported(reason)) if reason == NOT_KEYCHAIN => Probe::No,
            Err(error) => Probe::maybe(error.to_string()),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (hashes, errors) = parse(artifact.primary(), u64::MAX)?;
        for error in errors {
            artifact.note_skipped(format!("a keychain: {error}"));
        }
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
