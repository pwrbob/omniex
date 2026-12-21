//! PGP self-decrypting archive extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Pgpsda;
use crate::{HashType, HashValue};

pub struct PgpsdaExtractor;

const MAGIC: &[u8] = b"PGPSDA";
const HEADER_SIZE: usize = 44;

/// SDA headers anywhere in the archive; the header sits at the end of a
/// self-decrypting executable and names an offset inside it.
fn headers(source: &dyn ReadAt) -> Result<Vec<Vec<u8>>, ExtractError> {
    let mut headers = Vec::new();
    for offset in bounded::find_all(source, MAGIC, "PGP SDA archive")? {
        let Ok(header) = source.read_vec(offset, HEADER_SIZE as u64) else {
            continue;
        };
        let file_offset = u64::from(LittleEndian::read_u32(&header[6..10]));
        if file_offset < source.len() {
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
        match parse(artifact) {
            Ok(_) => Probe::yes("PGP SDA header"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        parse(artifact)
    }
}
