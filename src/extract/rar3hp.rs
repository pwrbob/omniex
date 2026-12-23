//! RAR3 header-encryption extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Rar3hp;
use crate::{HashType, HashValue};

pub struct Rar3hpExtractor;

const MARKER: &[u8] = b"Rar!\x1a\x07\x00";
const MAIN_HEAD: u8 = 0x73;
const HEADER_ENCRYPTED: u16 = 0x0080;
const TRAILER: usize = 24;

/// The marker is searched for in the first MiB, which covers
/// self-extracting stubs.
const MARKER_WINDOW: u64 = 1 << 20;

fn parse(source: &dyn ReadAt) -> Result<Rar3hp, ExtractError> {
    let search = bounded::Prefix::new(source, MARKER_WINDOW);
    let marker = bounded::find_all(&search, MARKER, "RAR3 archive")?
        .first()
        .copied()
        .ok_or_else(|| ExtractError::Unsupported("no RAR3 marker block found".to_owned()))?;
    let header = source
        .read_vec(marker + MARKER.len() as u64, 7)
        .map_err(|_| ExtractError::Invalid("invalid RAR3 archive header".to_owned()))?;
    if header[2] != MAIN_HEAD {
        return Err(ExtractError::Invalid(
            "invalid RAR3 archive header".to_owned(),
        ));
    }
    if LittleEndian::read_u16(&header[3..5]) & HEADER_ENCRYPTED == 0 {
        return Err(ExtractError::Unsupported(
            "RAR3 archive does not use header encryption".to_owned(),
        ));
    }
    let len = source.len();
    if len < TRAILER as u64 {
        return Err(ExtractError::Invalid(
            "RAR3 archive is too short for an encrypted header block".to_owned(),
        ));
    }
    let trailer = source
        .read_vec(len - TRAILER as u64, TRAILER as u64)
        .map_err(|error| ExtractError::Invalid(format!("cannot read RAR3 archive: {error}")))?;
    let mut salt = [0; 8];
    salt.copy_from_slice(&trailer[..8]);
    let mut encrypted = [0; 16];
    encrypted.copy_from_slice(&trailer[8..]);
    Ok(Rar3hp {
        salt,
        data: encrypted,
    })
}

impl Extractor for Rar3hpExtractor {
    fn slug(&self) -> &'static str {
        Rar3hp::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact.primary()) {
            Ok(_) => Probe::yes("RAR3 encrypted header"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![
            Box::new(parse(artifact.primary())?) as Box<dyn HashValue>
        ])
    }
}
