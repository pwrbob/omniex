//! PGP self-decrypting archive extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Pgpsda;
use crate::{HashType, HashValue};

pub struct PgpsdaExtractor;

const MAGIC: &[u8] = b"PGPSDA";
const HEADER_SIZE: usize = 44;

/// Whether the fields fit an archive of `length` bytes: the offset of the
/// data behind the program, its compressed length and its number of files.
fn plausible(header: &[u8], length: u64) -> bool {
    let offset = u64::from(LittleEndian::read_u32(&header[6..10]));
    let compressed = LittleEndian::read_u64(&header[10..18]);
    let files = LittleEndian::read_u64(&header[18..26]);
    let iterations = LittleEndian::read_u16(&header[34..36]);
    compressed > 0
        && offset
            .checked_add(compressed)
            .is_some_and(|end| end <= length)
        && (1..=compressed).contains(&files)
        && iterations > 0
}

/// SDA headers anywhere in the archive; a self-decrypting executable ends
/// with one.
fn headers(source: &dyn ReadAt) -> Result<Vec<Vec<u8>>, ExtractError> {
    let mut headers = Vec::new();
    for offset in bounded::find_all(source, MAGIC, "PGP SDA archive")? {
        let Ok(header) = source.read_vec(offset, HEADER_SIZE as u64) else {
            continue;
        };
        if plausible(&header, source.len()) {
            headers.push(header);
        }
    }
    Ok(headers)
}

fn parse(artifact: &Artifact) -> Result<Extracted, ExtractError> {
    let headers = headers(artifact.primary())?;
    if headers.is_empty() {
        return Err(ExtractError::Unsupported(
            "no PGP SDA header found".to_owned(),
        ));
    }
    Ok(headers
        .into_iter()
        .map(|header| {
            let iterations = LittleEndian::read_u16(&header[34..36]);
            let salt = header[26..34].try_into().expect("8-byte salt");
            let digest = header[36..44].try_into().expect("8-byte digest");
            Box::new(Pgpsda {
                version: 0,
                iterations: u32::from(iterations),
                salt,
                digest,
            }) as Box<dyn HashValue>
        })
        .collect())
}

impl Extractor for PgpsdaExtractor {
    fn slug(&self) -> &'static str {
        Pgpsda::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let source = artifact.primary();
        let last = source
            .len()
            .checked_sub(HEADER_SIZE as u64)
            .and_then(|offset| source.read_vec(offset, HEADER_SIZE as u64).ok())
            .is_some_and(|header| header.starts_with(MAGIC) && plausible(&header, source.len()));
        if last || parse(artifact).is_ok() {
            Probe::yes("PGP SDA header")
        } else {
            Probe::No
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        parse(artifact)
    }
}
