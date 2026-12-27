//! WinZip AES ZIP entry extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::pkzip::{at, central_directory, descriptor_sizes, find, zip64_extra};
use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt};
use crate::types::WinZip;
use crate::{HashType, HashValue};

pub struct WinZipExtractor;

const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const CENTRAL_HEADER: &[u8] = b"PK\x01\x02";
const AES_EXTRA: u16 = 0x9901;
const AES_METHOD: u16 = 99;
const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_SIZE_UNKNOWN: u16 = 0x0008;
const VERIFY_LEN: u64 = 2;
const MAC_LEN: u64 = 10;
/// Largest encrypted entry embedded in a hash. hashcat 13600 takes up to
/// 8 MiB; John reads larger entries, but holding gigabytes in memory to
/// print them is not useful.
const MAX_DATA: u64 = 64 * 1024 * 1024;

fn invalid(message: impl Into<String>) -> ExtractError {
    ExtractError::Invalid(message.into())
}

fn io(error: std::io::Error) -> ExtractError {
    invalid(format!("cannot read WinZip archive: {error}"))
}

/// The AES extra field: vendor version (AE-1 or AE-2), vendor `AE`, and the
/// key strength, 1 to 3 for AES-128, -192 and -256.
fn aes_strength(extra: &[u8]) -> Option<u8> {
    let mut offset = 0;
    while offset + 4 <= extra.len() {
        let id = LittleEndian::read_u16(&extra[offset..offset + 2]);
        let size = usize::from(LittleEndian::read_u16(&extra[offset + 2..offset + 4]));
        let value = extra.get(offset + 4..offset + 4 + size)?;
        if id == AES_EXTRA && value.len() == 7 {
            let version = LittleEndian::read_u16(&value[0..2]);
            let strength = value[4];
            return (matches!(version, 1 | 2)
                && &value[2..4] == b"AE"
                && matches!(strength, 1..=3))
            .then_some(strength);
        }
        offset += 4 + size;
    }
    None
}

struct Entry {
    strength: u8,
    data_start: u64,
    cmp_len: u64,
}

/// Reads the local header at `offset`, giving where the entry data starts.
fn local_data_start(source: &dyn ReadAt, offset: u64) -> Result<u64, ExtractError> {
    let header = at(source, offset, 30).map_err(io)?;
    if !header.starts_with(LOCAL_HEADER) {
        return Err(invalid("no WinZip local header at the recorded offset"));
    }
    let name_len = u64::from(LittleEndian::read_u16(&header[26..28]));
    let extra_len = u64::from(LittleEndian::read_u16(&header[28..30]));
    Ok(offset + 30 + name_len + extra_len)
}

/// AES entries listed in the central directory, which holds their real
/// sizes even when the local header defers them to a data descriptor.
fn central_entries(source: &dyn ReadAt) -> Result<Option<Vec<Entry>>, ExtractError> {
    let Some(directory) = central_directory(source).map_err(io)? else {
        return Ok(None);
    };
    let mut entries = Vec::new();
    let mut position = directory.offset;
    for _ in 0..directory.entries {
        let Ok(header) = at(source, position, 46) else {
            break;
        };
        if !header.starts_with(CENTRAL_HEADER) {
            break;
        }
        let flags = LittleEndian::read_u16(&header[8..10]);
        let method = LittleEndian::read_u16(&header[10..12]);
        let mut cmp_len = u64::from(LittleEndian::read_u32(&header[20..24]));
        let mut decomp_len = u64::from(LittleEndian::read_u32(&header[24..28]));
        let name_len = u64::from(LittleEndian::read_u16(&header[28..30]));
        let extra_len = u64::from(LittleEndian::read_u16(&header[30..32]));
        let comment_len = u64::from(LittleEndian::read_u16(&header[32..34]));
        let mut disk = LittleEndian::read_u16(&header[34..36]);
        let mut offset = u64::from(LittleEndian::read_u32(&header[42..46]));
        let extra = at(source, position + 46 + name_len, extra_len).map_err(io)?;
        position += 46 + name_len + extra_len + comment_len;
        if flags & FLAG_ENCRYPTED == 0 || method != AES_METHOD {
            continue;
        }
        let Some(strength) = aes_strength(&extra) else {
            continue;
        };
        zip64_extra(
            &extra,
            &mut decomp_len,
            &mut cmp_len,
            &mut offset,
            &mut disk,
        );
        if disk != 0 {
            continue;
        }
        entries.push(Entry {
            strength,
            data_start: local_data_start(source, offset)?,
            cmp_len,
        });
    }
    Ok(Some(entries))
}

/// AES entries found by scanning local headers, for archives without a
/// usable central directory. A scan resumes after each entry's data, so a
/// signature inside ciphertext is not mistaken for a header.
fn scanned_entries(source: &dyn ReadAt) -> Result<Vec<Entry>, ExtractError> {
    let mut entries = Vec::new();
    let mut search = 0;
    while let Some(position) = find(source, search, LOCAL_HEADER).map_err(io)? {
        search = position + LOCAL_HEADER.len() as u64;
        let Ok(header) = at(source, position, 30) else {
            break;
        };
        let flags = LittleEndian::read_u16(&header[6..8]);
        let method = LittleEndian::read_u16(&header[8..10]);
        let mut cmp_len = u64::from(LittleEndian::read_u32(&header[18..22]));
        let mut decomp_len = u64::from(LittleEndian::read_u32(&header[22..26]));
        let name_len = u64::from(LittleEndian::read_u16(&header[26..28]));
        let extra_len = u64::from(LittleEndian::read_u16(&header[28..30]));
        if flags & FLAG_ENCRYPTED == 0 || method != AES_METHOD {
            continue;
        }
        let Ok(extra) = at(source, position + 30 + name_len, extra_len) else {
            continue;
        };
        let Some(strength) = aes_strength(&extra) else {
            continue;
        };
        let (mut offset, mut disk) = (0, 0);
        zip64_extra(
            &extra,
            &mut decomp_len,
            &mut cmp_len,
            &mut offset,
            &mut disk,
        );
        let data_start = position + 30 + name_len + extra_len;
        if (cmp_len == 0 || cmp_len == 0xffff_ffff) && flags & FLAG_SIZE_UNKNOWN != 0 {
            match descriptor_sizes(source, data_start).map_err(io)? {
                Some((_, found, _)) => cmp_len = found,
                None => continue,
            }
        }
        search = data_start.saturating_add(cmp_len).max(search);
        entries.push(Entry {
            strength,
            data_start,
            cmp_len,
        });
    }
    Ok(entries)
}

fn hash(source: &dyn ReadAt, entry: &Entry) -> Result<WinZip, ExtractError> {
    let salt_len = 4 + 4 * u64::from(entry.strength);
    let overhead = salt_len + VERIFY_LEN + MAC_LEN;
    if entry.cmp_len < overhead {
        return Err(invalid("WinZip AES entry is too short"));
    }
    let data_len = entry.cmp_len - overhead;
    if data_len > MAX_DATA {
        return Err(ExtractError::Unsupported(format!(
            "WinZip AES entry holds {data_len} bytes, above the {MAX_DATA}-byte limit"
        )));
    }
    if entry.data_start.saturating_add(entry.cmp_len) > source.len() {
        return Err(invalid("truncated WinZip AES entry"));
    }
    let read = |offset: u64, len: u64| {
        at(source, entry.data_start + offset, len)
            .map_err(|_| invalid("truncated WinZip AES entry"))
    };
    let salt = read(0, salt_len)?;
    let verify = read(salt_len, VERIFY_LEN)?;
    let ciphertext = read(salt_len + VERIFY_LEN, data_len)?;
    let checksum = read(salt_len + VERIFY_LEN + data_len, MAC_LEN)?;
    Ok(WinZip {
        strength: entry.strength,
        salt,
        verifier: verify
            .try_into()
            .map_err(|_| invalid("truncated WinZip AES verifier"))?,
        data: ciphertext,
        mac: checksum
            .try_into()
            .map_err(|_| invalid("truncated WinZip AES checksum"))?,
    })
}

fn entries(source: &dyn ReadAt) -> Result<Vec<Entry>, ExtractError> {
    match central_entries(source)? {
        Some(entries) if !entries.is_empty() => Ok(entries),
        _ => scanned_entries(source),
    }
}

/// Entries from bounded reads, for the probe: the central directory when
/// there is one, otherwise a scan of an archive that starts with a local
/// header.
fn probe_entries(source: &dyn ReadAt) -> Result<Vec<Entry>, ExtractError> {
    if let Some(entries) = central_entries(source)? {
        return Ok(entries);
    }
    let mut magic = [0u8; 4];
    if source.read_exact_at(0, &mut magic).is_err() || magic != *LOCAL_HEADER {
        return Ok(Vec::new());
    }
    scanned_entries(source)
}

fn hashes(source: &dyn ReadAt) -> Result<Vec<WinZip>, ExtractError> {
    entries(source)?
        .iter()
        .map(|entry| hash(source, entry))
        .collect()
}

impl Extractor for WinZipExtractor {
    fn slug(&self) -> &'static str {
        WinZip::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match probe_entries(artifact.primary()) {
            Ok(entries) if !entries.is_empty() => Probe::yes("WinZip AES entry"),
            Ok(_) => Probe::No,
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let hashes = hashes(artifact.primary())?;
        if hashes.is_empty() {
            return Err(ExtractError::Unsupported(
                "no WinZip AES entries found".to_owned(),
            ));
        }
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
