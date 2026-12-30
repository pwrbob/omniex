//! RAR3 header-encryption extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Rar3hp;
use crate::{HashType, HashValue};

pub struct Rar3hpExtractor;

const MARKER: &[u8] = b"Rar!\x1a\x07\x00";
const MAIN_HEAD: u8 = 0x73;
const HEADER_ENCRYPTED: u16 = 0x0080;
const VOLUME: u16 = 0x0001;
const SPLIT: &str =
    "a volume of a split RAR3 archive does not end in the block that a password is tested with";
const MAIN_HEAD_SIZE: u64 = 13;
const TRAILER: usize = 24;

/// The probe looks for an archive in the first MiB, which also covers most
/// self-extracting stubs; extraction searches the whole file.
const PROBE_WINDOW: u64 = 1 << 20;

/// Checks that an archive with encrypted headers starts at `marker`.
fn check_main_header(source: &dyn ReadAt, marker: u64) -> Result<(), ExtractError> {
    let header = source
        .read_vec(marker + MARKER.len() as u64, 7)
        .map_err(|_| ExtractError::Invalid("invalid RAR3 archive header".to_owned()))?;
    if header[2] != MAIN_HEAD {
        return Err(ExtractError::Invalid(
            "invalid RAR3 archive header".to_owned(),
        ));
    }
    let flags = LittleEndian::read_u16(&header[3..5]);
    if flags & HEADER_ENCRYPTED == 0 {
        return Err(ExtractError::Unsupported(
            "RAR3 archive does not use header encryption".to_owned(),
        ));
    }
    if flags & VOLUME != 0 {
        return Err(ExtractError::Unsupported(SPLIT.to_owned()));
    }
    Ok(())
}

/// Where the archive ends: the file does, except that a signature can follow a
/// signed self-extractor, whose PE header gives its position.
fn archive_end(source: &dyn ReadAt) -> u64 {
    const DIRECTORIES: [(u16, u64); 2] = [(0x10b, 96), (0x20b, 112)];
    const CERTIFICATES: u64 = 4 * 8;
    let signature = || -> Option<u64> {
        let word = |offset: u64| {
            let bytes = source.read_vec(offset, 4).ok()?;
            Some(u64::from(LittleEndian::read_u32(&bytes)))
        };
        if source.read_vec(0, 2).ok()? != b"MZ" {
            return None;
        }
        let header = word(0x3c)?;
        if source.read_vec(header, 4).ok()? != b"PE\0\0" {
            return None;
        }
        let optional = header + 24;
        let magic = LittleEndian::read_u16(&source.read_vec(optional, 2).ok()?);
        let (_, directories) = DIRECTORIES.iter().find(|(kind, _)| *kind == magic)?;
        word(optional + directories + CERTIFICATES)
            .filter(|offset| (1..source.len()).contains(offset))
    };
    signature().unwrap_or(source.len())
}

fn parse(source: &dyn ReadAt, window: u64) -> Result<Rar3hp, ExtractError> {
    let search = bounded::Prefix::new(source, window.saturating_add(MARKER.len() as u64));
    let mut failure = ExtractError::Unsupported("no RAR3 marker block found".to_owned());
    let mut position = 0;
    let start = loop {
        let Some(marker) = bounded::find_next(&search, position, MARKER, "RAR3 archive")? else {
            return Err(failure);
        };
        match check_main_header(source, marker) {
            Ok(()) => break marker + MARKER.len() as u64 + MAIN_HEAD_SIZE,
            Err(error) => failure = error,
        }
        position = marker + 1;
    };
    // Every encrypted block is a salt of 8 bytes and whole AES blocks, so
    // anything else is no archive end, such as that of an incomplete download.
    let mut end = archive_end(source);
    if end < source.len() {
        // A signature starts at a multiple of 8 in the file.
        let padding = end.saturating_sub(start) % 8;
        end -= padding;
    }
    if end < start + TRAILER as u64 || !(end - start).is_multiple_of(8) {
        return Err(ExtractError::Invalid(
            "the RAR3 archive is incomplete or has data behind it, so its end block is unknown"
                .to_owned(),
        ));
    }
    let trailer = source
        .read_vec(end - TRAILER as u64, TRAILER as u64)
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
        match parse(artifact.primary(), PROBE_WINDOW) {
            Ok(_) => Probe::yes("RAR3 encrypted header"),
            Err(error) if error.to_string() == SPLIT => Probe::unsupported(SPLIT),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![
            Box::new(parse(artifact.primary(), u64::MAX)?) as Box<dyn HashValue>
        ])
    }
}
