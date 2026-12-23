//! RAR3 packed-file extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Rar3p;
use crate::{HashType, HashValue};

pub struct Rar3pExtractor;

const MARKER: &[u8] = b"Rar!\x1a\x07\x00";
const MAIN_HEAD: u8 = 0x73;
const FILE_HEAD: u8 = 0x74;
const END_HEAD: u8 = 0x7b;

const FLAG_ENCRYPTED: u16 = 0x0004;
const FLAG_SOLID: u16 = 0x0010;
const FLAG_LARGE: u16 = 0x0100;
const FLAG_SALT: u16 = 0x0400;
const FLAG_ADD_SIZE: u16 = 0x8000;
const FLAG_HEADER_ENCRYPTED: u16 = 0x0080;

const BASE_FILE_HEAD_SIZE: usize = 32;
/// Largest encrypted file embedded in a hash. hashcat takes up to 320 KiB
/// and John any size; the hash holds the whole packed stream.
const PACK_SIZE_MAX: u32 = 64 * 1024 * 1024;

/// The probe looks for an archive in the first MiB, which also covers
/// self-extracting stubs; extraction searches the whole file.
const PROBE_WINDOW: u64 = 1 << 20;

fn read(source: &dyn ReadAt, offset: usize, len: usize) -> Option<Vec<u8>> {
    source.read_vec(offset as u64, len as u64).ok()
}

fn parse_file(
    source: &dyn ReadAt,
    offset: usize,
    head_size: usize,
    flags: u16,
    with_data: bool,
) -> Option<Rar3p> {
    let len = usize::try_from(source.len()).ok()?;
    let header = read(source, offset, head_size.max(BASE_FILE_HEAD_SIZE))?;
    let data = header.as_slice();
    if head_size < BASE_FILE_HEAD_SIZE || BASE_FILE_HEAD_SIZE > data.len() {
        return None;
    }
    if flags & FLAG_ENCRYPTED == 0 || flags & FLAG_SALT == 0 || flags & FLAG_SOLID != 0 {
        return None;
    }
    if (flags & 0x00e0) >> 5 == 7 {
        return None;
    }
    if data[24] < 29 {
        return None;
    }
    let method = data[25];
    if !matches!(method, 0x30..=0x35) {
        return None;
    }

    let pack_size = LittleEndian::read_u32(&data[7..11]);
    let unpack_size = LittleEndian::read_u32(&data[11..15]);
    let mut position = BASE_FILE_HEAD_SIZE;
    if flags & FLAG_LARGE != 0 {
        if position + 8 > data.len() {
            return None;
        }
        if LittleEndian::read_u32(&data[position..position + 4]) != 0
            || LittleEndian::read_u32(&data[position + 4..position + 8]) != 0
        {
            return None;
        }
        position += 8;
    }
    let name_size = LittleEndian::read_u16(&data[26..28]) as usize;
    position = position.checked_add(name_size)?;
    if position + 8 > head_size || position + 8 > data.len() {
        return None;
    }
    let mut salt = [0; 8];
    salt.copy_from_slice(&data[position..position + 8]);

    let data_offset = offset.checked_add(head_size)?;
    let end = data_offset.checked_add(pack_size as usize)?;
    if end > len {
        return None;
    }
    if pack_size == 0 || pack_size > PACK_SIZE_MAX || pack_size % 16 != 0 {
        return None;
    }
    if unpack_size == 0 {
        return None;
    }

    let mut crc = [0; 4];
    crc.copy_from_slice(&data[16..20]);
    Some(Rar3p {
        header_type: "1".to_owned(),
        salt,
        crc,
        pack_size,
        unpack_size,
        method: 1,
        data: if with_data {
            read(source, data_offset, pack_size as usize)?
        } else {
            Vec::new()
        },
        check: [method],
    })
}

/// Walks every archive whose marker lies in the first `window` bytes,
/// reading only block headers, and the file data of encrypted files when
/// `with_data` is set.
fn parse(source: &dyn ReadAt, window: u64, with_data: bool) -> Result<Vec<Rar3p>, ExtractError> {
    let len = usize::try_from(source.len())
        .map_err(|_| ExtractError::Unsupported("RAR3 archive is too large".to_owned()))?;
    let search = bounded::Prefix::new(source, window.saturating_add(MARKER.len() as u64));
    let markers: Vec<usize> = bounded::find_all(&search, MARKER, "RAR3 archive")?
        .into_iter()
        .filter_map(|marker| usize::try_from(marker).ok())
        .collect();
    if markers.is_empty() {
        return Err(ExtractError::Unsupported(
            "no RAR3 marker block found".to_owned(),
        ));
    }
    let mut hashes = Vec::new();
    for marker in markers {
        let mut offset = marker + MARKER.len();
        let Some(main) = read(source, offset, 7) else {
            return Err(ExtractError::Invalid(
                "truncated RAR3 archive header".to_owned(),
            ));
        };
        if main[2] != MAIN_HEAD {
            return Err(ExtractError::Invalid(
                "invalid RAR3 archive header".to_owned(),
            ));
        }
        let main_flags = LittleEndian::read_u16(&main[3..5]);
        if main_flags & FLAG_HEADER_ENCRYPTED != 0 {
            return Err(ExtractError::Unsupported(
                "RAR3 archive uses header encryption".to_owned(),
            ));
        }
        let main_size = LittleEndian::read_u16(&main[5..7]) as usize;
        if main_size < 7 {
            return Err(ExtractError::Invalid(
                "invalid RAR3 archive header size".to_owned(),
            ));
        }
        offset = offset
            .checked_add(main_size)
            .filter(|offset| *offset <= len)
            .ok_or_else(|| ExtractError::Invalid("truncated RAR3 archive header".to_owned()))?;

        while offset < len {
            let Some(block) = read(source, offset, 7) else {
                return Err(ExtractError::Invalid(
                    "truncated RAR3 block header".to_owned(),
                ));
            };
            let head_type = block[2];
            let flags = LittleEndian::read_u16(&block[3..5]);
            let head_size = LittleEndian::read_u16(&block[5..7]) as usize;
            if head_size < 7 {
                return Err(ExtractError::Invalid(
                    "invalid RAR3 block header size".to_owned(),
                ));
            }
            if head_type == END_HEAD {
                break;
            }
            let mut block_size = head_size;
            if head_type == FILE_HEAD {
                let Some(file) = read(source, offset, BASE_FILE_HEAD_SIZE) else {
                    return Err(ExtractError::Invalid(
                        "truncated RAR3 file header".to_owned(),
                    ));
                };
                let mut pack_size = u64::from(LittleEndian::read_u32(&file[7..11]));
                if flags & FLAG_LARGE != 0 {
                    let Some(high) = read(source, offset + 32, 4) else {
                        return Err(ExtractError::Invalid(
                            "truncated RAR3 file header".to_owned(),
                        ));
                    };
                    pack_size += u64::from(LittleEndian::read_u32(&high)) << 32;
                }
                let pack_size = usize::try_from(pack_size)
                    .map_err(|_| ExtractError::Invalid("invalid RAR3 file size".to_owned()))?;
                block_size = block_size
                    .checked_add(pack_size)
                    .ok_or_else(|| ExtractError::Invalid("invalid RAR3 file size".to_owned()))?;
                if let Some(hash) = parse_file(source, offset, head_size, flags, with_data) {
                    hashes.push(hash);
                }
            } else if flags & FLAG_ADD_SIZE != 0 {
                let Some(size) = read(source, offset + 7, 4) else {
                    return Err(ExtractError::Invalid(
                        "truncated RAR3 block size".to_owned(),
                    ));
                };
                block_size = block_size
                    .checked_add(LittleEndian::read_u32(&size) as usize)
                    .ok_or_else(|| ExtractError::Invalid("invalid RAR3 block size".to_owned()))?;
            }
            if block_size < 7 {
                return Err(ExtractError::Invalid("invalid RAR3 block size".to_owned()));
            }
            offset = match offset.checked_add(block_size) {
                Some(next) if next <= len => next,
                _ => return Err(ExtractError::Invalid("truncated RAR3 archive".to_owned())),
            };
        }
    }
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no encrypted RAR3 files found".to_owned(),
        ));
    }
    Ok(hashes)
}

impl Extractor for Rar3pExtractor {
    fn slug(&self) -> &'static str {
        Rar3p::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact.primary(), PROBE_WINDOW, false) {
            Ok(_) => Probe::yes("RAR3 encrypted file header"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact.primary(), u64::MAX, true)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
