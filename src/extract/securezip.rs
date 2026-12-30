//! SecureZIP AES archive extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Securezip;
use crate::{HashType, HashValue};

pub struct SecurezipExtractor;

const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const AES_METHOD: u16 = 99;

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_STRONG_ENCRYPTION: u16 = 0x0040;

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    data.get(offset..offset + 2).map(LittleEndian::read_u16)
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    data.get(offset..offset + 4).map(LittleEndian::read_u32)
}

fn parse_entry(data: &[u8], start: usize) -> Option<Securezip> {
    let header = data.get(start..start + 30)?;
    let version = LittleEndian::read_u16(&header[4..6]) & 0xff;
    let flags = LittleEndian::read_u16(&header[6..8]);
    let method = LittleEndian::read_u16(&header[8..10]);
    let crc = LittleEndian::read_u32(&header[14..18]);
    let decomp_len = LittleEndian::read_u32(&header[22..26]);
    let name_len = LittleEndian::read_u16(&header[26..28]) as usize;
    let extra_len = LittleEndian::read_u16(&header[28..30]) as usize;

    if flags & FLAG_ENCRYPTED == 0 || method == AES_METHOD {
        return None;
    }
    if flags & FLAG_STRONG_ENCRYPTION == 0 && version != 51 && version != 52 && version < 61 {
        return None;
    }

    let name = data.get(start + 30..start + 30 + name_len)?;
    // The decryption header starts the entry data, after the extra field.
    let offset = start.checked_add(30 + name_len + extra_len)?;
    let mut position = offset;

    let iv_size = read_u16(data, position)? as usize;
    position += 2;
    if iv_size > 16 {
        return None;
    }
    let mut iv = data.get(position..position + iv_size)?.to_vec();
    position += iv_size;
    let _size = read_u32(data, position)?;
    position += 4;
    let format = read_u16(data, position)?;
    position += 2;
    if format != 3 {
        return None;
    }
    let algorithm = read_u16(data, position)?;
    position += 2;
    if !matches!(algorithm, 0x660e..=0x6610) {
        return None;
    }
    let key_bits = read_u16(data, position)?;
    position += 2;
    if !matches!(key_bits, 128 | 192 | 256) {
        return None;
    }
    let _flags = read_u16(data, position)?;
    position += 2;
    let random_size = read_u16(data, position)? as usize;
    position += 2;
    if random_size > 256 {
        return None;
    }
    let random = data.get(position..position + random_size)?;
    position += random_size;
    if read_u32(data, position)? != 0 {
        return None;
    }
    position += 4;
    let verification_size = read_u16(data, position)? as usize;
    position += 2;
    data.get(position..position + verification_size)?;

    if iv_size == 0 {
        iv = Vec::with_capacity(12);
        iv.extend_from_slice(&crc.to_le_bytes());
        iv.extend_from_slice(&(decomp_len as u64).to_le_bytes());
    }

    if iv.len() > 16 || random.len() > 255 {
        return None;
    }
    Some(Securezip {
        key_bits,
        iv: iv.to_vec(),
        random_data: random.to_vec(),
        file_name: String::from_utf8_lossy(name).into_owned(),
    })
}

/// Bytes from a local header through its decryption header: the fixed
/// header, name and extra field (at most 2 * 64 KiB), and a decryption
/// header with at most a 16-byte IV, 256 random bytes and the verifier.
const ENTRY_WINDOW: u64 = 30 + 2 * 65_535 + 1024 + 65_535;

const PROBE_WINDOW: u64 = 1 << 20;

fn entries(source: &dyn ReadAt) -> Result<Vec<Securezip>, ExtractError> {
    let mut hashes = Vec::new();
    for start in bounded::find_all(source, LOCAL_HEADER, "SecureZIP archive")? {
        let window = (source.len() - start).min(ENTRY_WINDOW);
        let Ok(data) = source.read_vec(start, window) else {
            continue;
        };
        if let Some(hash) = parse_entry(&data, 0) {
            hashes.push(hash);
        }
    }
    Ok(hashes)
}

fn parse_at(source: &dyn ReadAt, start: u64) -> Option<Securezip> {
    let window = source.len().checked_sub(start)?.min(ENTRY_WINDOW);
    parse_entry(&source.read_vec(start, window).ok()?, 0)
}

/// Whether a strongly encrypted entry exists, from bounded reads: the
/// central directory names each entry's local header. An archive whose
/// directory is itself encrypted still starts with its first entry, which a
/// self-extracting stub moves.
fn probe_entry(source: &dyn ReadAt) -> Result<bool, ExtractError> {
    let io = |error: std::io::Error| {
        ExtractError::Invalid(format!("cannot read SecureZIP archive: {error}"))
    };
    if let Some(directory) = super::pkzip::central_directory(source).map_err(io)? {
        let mut position = directory.offset;
        for _ in 0..directory.entries {
            let Ok(header) = source.read_vec(position, 46) else {
                break;
            };
            if !header.starts_with(b"PK\x01\x02") {
                break;
            }
            let flags = LittleEndian::read_u16(&header[8..10]);
            let lengths =
                [28, 30, 32].map(|at| u64::from(LittleEndian::read_u16(&header[at..at + 2])));
            let offset = u64::from(LittleEndian::read_u32(&header[42..46])) + directory.prefix;
            if flags & FLAG_ENCRYPTED != 0 && parse_at(source, offset).is_some() {
                return Ok(true);
            }
            position += 46 + lengths.iter().sum::<u64>();
        }
    }
    let mut magic = [0u8; 4];
    if source.read_exact_at(0, &mut magic).is_ok() && magic == *LOCAL_HEADER {
        return Ok(parse_at(source, 0).is_some());
    }
    let search = bounded::Prefix::new(source, PROBE_WINDOW);
    Ok(
        bounded::find_all(&search, LOCAL_HEADER, "SecureZIP archive")?
            .into_iter()
            .any(|start| parse_at(source, start).is_some()),
    )
}

impl Extractor for SecurezipExtractor {
    fn slug(&self) -> &'static str {
        Securezip::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match probe_entry(artifact.primary()) {
            Ok(true) => Probe::yes("SecureZIP strong-encryption header"),
            Ok(false) => Probe::No,
            Err(error) => Probe::maybe(error.to_string()),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let hashes = entries(artifact.primary())?;
        if hashes.is_empty() {
            return Err(ExtractError::Unsupported(
                "no SecureZIP strong-encryption entries found".to_owned(),
            ));
        }
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
