//! RAR3 packed-file extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{
    Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, ReadAt, bounded, budget_exceeded,
    read_failed,
};
use crate::types::Rar3p;
use crate::{HashType, HashValue};

pub struct Rar3pExtractor;

const MARKER: &[u8] = b"Rar!\x1a\x07\x00";
const MAIN_HEAD: u8 = 0x73;
const FILE_HEAD: u8 = 0x74;
const END_HEAD: u8 = 0x7b;

const FLAG_SPLIT: u16 = 0x0001 | 0x0002;
const FLAG_ENCRYPTED: u16 = 0x0004;
const FLAG_SOLID: u16 = 0x0010;
const FLAG_DIRECTORY: u16 = 0x00e0;
const FLAG_LARGE: u16 = 0x0100;
const FLAG_SALT: u16 = 0x0400;
const FLAG_ADD_SIZE: u16 = 0x8000;
const FLAG_HEADER_ENCRYPTED: u16 = 0x0080;

const BASE_FILE_HEAD_SIZE: usize = 32;
/// Largest encrypted file embedded in a hash. hashcat takes up to 320 KiB
/// and John any size; the hash holds the whole packed stream.
const PACK_SIZE_MAX: u64 = 64 * 1024 * 1024;

/// The probe looks for an archive in the first MiB, which also covers most
/// self-extracting stubs; extraction searches the whole file.
const PROBE_WINDOW: u64 = 1 << 20;

fn read(source: &dyn ReadAt, offset: u64, len: usize, what: &str) -> Result<Vec<u8>, ExtractError> {
    source
        .read_vec(offset, len as u64)
        .map_err(|error| read_failed(&error, &format!("truncated RAR3 {what}")))
}

/// The packed size, whose upper half large files keep behind the header.
fn packed_size(header: &[u8], flags: u16) -> Result<u64, ExtractError> {
    let low = u64::from(LittleEndian::read_u32(&header[7..11]));
    if flags & FLAG_LARGE == 0 {
        return Ok(low);
    }
    let high = header
        .get(BASE_FILE_HEAD_SIZE..BASE_FILE_HEAD_SIZE + 4)
        .ok_or_else(|| ExtractError::Invalid("truncated RAR3 file header".to_owned()))?;
    Ok(low | u64::from(LittleEndian::read_u32(high)) << 32)
}

/// Converts an encrypted file, or says why no line can be tested for it.
fn convert(
    source: &dyn ReadAt,
    offset: u64,
    header: &[u8],
    flags: u16,
    with_data: bool,
) -> Result<Rar3p, String> {
    if flags & FLAG_SPLIT != 0 {
        return Err("encrypted RAR3 files split over several volumes".to_owned());
    }
    if flags & FLAG_SOLID != 0 {
        return Err("encrypted RAR3 files that need the files before them (solid)".to_owned());
    }
    if flags & FLAG_SALT == 0 || header[24] < 29 {
        return Err("RAR files encrypted by a version before 3".to_owned());
    }
    let damaged = || "damaged encrypted RAR3 files".to_owned();
    let method = header[25];
    let packed = packed_size(header, flags).map_err(|_| damaged())?;
    let mut position = BASE_FILE_HEAD_SIZE;
    let mut unpacked = u64::from(LittleEndian::read_u32(&header[11..15]));
    if flags & FLAG_LARGE != 0 {
        let high = header.get(36..40).ok_or_else(damaged)?;
        unpacked |= u64::from(LittleEndian::read_u32(high)) << 32;
        position += 8;
    }
    if packed == 0 || unpacked == 0 {
        return Err("encrypted RAR3 files that are empty, which match any password".to_owned());
    }
    let too_large = || format!("encrypted RAR3 files above the {PACK_SIZE_MAX}-byte limit");
    if packed > PACK_SIZE_MAX {
        return Err(too_large());
    }
    position += usize::from(LittleEndian::read_u16(&header[26..28]));
    let salt = header.get(position..position + 8).ok_or_else(damaged)?;
    let start = offset + header.len() as u64;
    if !matches!(method, 0x30..=0x35)
        || packed % 16 != 0
        || start.saturating_add(packed) > source.len()
    {
        return Err(damaged());
    }
    Ok(Rar3p {
        header_type: "1".to_owned(),
        salt: salt.try_into().map_err(|_| damaged())?,
        crc: header[16..20].try_into().map_err(|_| damaged())?,
        pack_size: u32::try_from(packed).map_err(|_| too_large())?,
        unpack_size: u32::try_from(unpacked).map_err(|_| too_large())?,
        method: 1,
        data: if with_data {
            source.read_vec(start, packed).map_err(|_| damaged())?
        } else {
            Vec::new()
        },
        check: [method],
    })
}

#[derive(Default)]
struct Found {
    hashes: Vec<Rar3p>,
    left_out: LeftOut,
}

/// Walks the blocks of the archive after a marker, reading file data only
/// for hashes. `position` is where the walk came to, also when it fails, so
/// that no block is read twice. A probe stops at the first hash.
fn walk(
    source: &dyn ReadAt,
    position: &mut u64,
    probe: bool,
    found: &mut Found,
) -> Result<(), ExtractError> {
    let main = read(source, *position, 7, "archive header")?;
    if main[2] != MAIN_HEAD {
        return Err(ExtractError::Invalid(
            "invalid RAR3 archive header".to_owned(),
        ));
    }
    if LittleEndian::read_u16(&main[3..5]) & FLAG_HEADER_ENCRYPTED != 0 {
        return Err(ExtractError::Unsupported(
            "RAR3 archive uses header encryption".to_owned(),
        ));
    }
    while *position < source.len() {
        let offset = *position;
        let block = read(source, offset, 7, "block header")?;
        let kind = block[2];
        let flags = LittleEndian::read_u16(&block[3..5]);
        let head_size = usize::from(LittleEndian::read_u16(&block[5..7]));
        if head_size < 7 {
            return Err(ExtractError::Invalid(
                "invalid RAR3 block header size".to_owned(),
            ));
        }
        if kind == END_HEAD {
            *position += head_size as u64;
            return Ok(());
        }
        let mut data_size = 0;
        if kind == FILE_HEAD {
            let header = read(source, offset, head_size, "file header")?;
            if header.len() < BASE_FILE_HEAD_SIZE {
                return Err(ExtractError::Invalid(
                    "invalid RAR3 file header size".to_owned(),
                ));
            }
            data_size = packed_size(&header, flags)?;
            if flags & FLAG_ENCRYPTED != 0 && flags & FLAG_DIRECTORY != FLAG_DIRECTORY {
                match convert(source, offset, &header, flags, !probe) {
                    Ok(hash) => found.hashes.push(hash),
                    Err(reason) => found.left_out.add(reason),
                }
                if probe && !found.hashes.is_empty() {
                    return Ok(());
                }
            }
        } else if flags & FLAG_ADD_SIZE != 0 {
            let size = read(source, offset + 7, 4, "block size")?;
            data_size = u64::from(LittleEndian::read_u32(&size));
        }
        *position = offset
            .saturating_add(head_size as u64)
            .saturating_add(data_size);
        if *position > source.len() {
            return Err(ExtractError::Invalid("truncated RAR3 archive".to_owned()));
        }
    }
    Ok(())
}

/// Reads every archive whose marker lies in the first `window` bytes. One that
/// cannot be read does not hide the others.
fn parse(
    source: &dyn ReadAt,
    window: u64,
    probe: bool,
) -> Result<(Found, Option<ExtractError>), ExtractError> {
    let search = bounded::Prefix::new(source, window.saturating_add(MARKER.len() as u64));
    let mut found = Found::default();
    let mut failure = None;
    let mut archives = 0;
    let mut position = 0;
    while let Some(marker) = bounded::find_next(&search, position, MARKER, "RAR3 archive")? {
        archives += 1;
        position = marker + MARKER.len() as u64;
        if let Err(error) = walk(source, &mut position, probe, &mut found) {
            failure.get_or_insert(error);
        }
        if probe && !found.hashes.is_empty() {
            break;
        }
    }
    if archives == 0 {
        return Err(ExtractError::Unsupported(
            "no RAR3 marker block found".to_owned(),
        ));
    }
    Ok((found, failure))
}

impl Extractor for Rar3pExtractor {
    fn slug(&self) -> &'static str {
        Rar3p::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact.primary(), PROBE_WINDOW, true) {
            Ok((found, _)) if !found.hashes.is_empty() => Probe::yes("RAR3 encrypted file header"),
            Err(error) | Ok((_, Some(error))) if budget_exceeded(&error) => {
                Probe::maybe(error.to_string())
            }
            Ok((found, _)) => match found.left_out.report(artifact, false) {
                Err(reason) => Probe::unsupported(reason.to_string()),
                Ok(()) => Probe::No,
            },
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (found, failure) = parse(artifact.primary(), u64::MAX, false)?;
        if found.hashes.is_empty() {
            found.left_out.report(artifact, false)?;
            return Err(failure.unwrap_or_else(|| {
                ExtractError::Unsupported("no encrypted RAR3 files found".to_owned())
            }));
        }
        found.left_out.report(artifact, true)?;
        if let Some(error) = failure {
            artifact.note_skipped(format!("a RAR3 archive: {error}"));
        }
        Ok(found
            .hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
