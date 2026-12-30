//! APFS container and volume keybag extraction.

use std::io;

use byteorder::{ByteOrder, LittleEndian};

use super::filevault2::{read_exact, xts_decrypt_sectors};
use super::partitions::partition_offsets;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, found_or};
use crate::types::Apfs;
use crate::{HashType, HashValue};

pub struct ApfsExtractor;

const CHUNK_SIZE: usize = 1 << 20;
const BLOCK_MAGIC: &[u8] = b"NXSB";
const SUPERBLOCK_SIZE: usize = 0x568;
const PROBE_WINDOW: u64 = 1 << 20;
const CONTAINER_KEYBAG: &[u8] = b"syek";
const VOLUME_KEYBAG: &[u8] = b"scer";
const VOLUME_UNLOCK_TAG: u16 = 3;
const RECOVERY_UUIDS: [[u8; 16]; 2] = [
    [
        0xeb, 0xc6, 0xc0, 0x64, 0x00, 0x00, 0x11, 0xaa, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec,
        0xac,
    ],
    [
        0xec, 0x1c, 0x2a, 0xd9, 0xb6, 0x18, 0x4e, 0xd6, 0xbd, 0x8d, 0x50, 0xf3, 0x61, 0xc2, 0x75,
        0x07,
    ],
];

struct Entry {
    uuid: [u8; 16],
    tag: u16,
    data: Vec<u8>,
}

fn candidates(source: &dyn ReadAt, window: u64) -> io::Result<Vec<u64>> {
    let mut offsets = Vec::new();
    let mut chunk = vec![0u8; CHUNK_SIZE];
    let mut base = 0u64;
    while base < source.len().min(window) {
        let read = source.read_at(base, &mut chunk)?;
        if read < 4 {
            break;
        }
        for index in 0..read - 3 {
            if &chunk[index..index + 4] != BLOCK_MAGIC {
                continue;
            }
            let signature = base + index as u64;
            if signature < 0x20 {
                continue;
            }
            offsets.push(signature - 0x20);
        }
        base += read as u64;
    }
    Ok(offsets)
}

fn entries(raw: &[u8], count: u32) -> Result<Vec<Entry>, ExtractError> {
    let mut result = Vec::new();
    let mut position = 0usize;
    for _ in 0..count {
        let header = raw
            .get(position..position + 0x18)
            .ok_or_else(|| ExtractError::Invalid("truncated APFS keybag entry".to_owned()))?;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&header[..16]);
        let tag = LittleEndian::read_u16(&header[16..18]);
        let length = usize::from(LittleEndian::read_u16(&header[18..20]));
        let start = position + 0x18;
        let data = raw
            .get(start..start + length)
            .ok_or_else(|| ExtractError::Invalid("truncated APFS keybag value".to_owned()))?;
        result.push(Entry {
            uuid,
            tag,
            data: data.to_vec(),
        });
        position = (start + length).div_ceil(16) * 16;
    }
    Ok(result)
}

fn keybag(data: &[u8], expected: &[u8]) -> Result<Vec<Entry>, ExtractError> {
    if data.len() < 0x30 {
        return Err(ExtractError::Invalid("truncated APFS keybag".to_owned()));
    }
    if &data[0x18..0x1c] != expected {
        return Err(ExtractError::Unsupported(
            "unexpected APFS keybag object type".to_owned(),
        ));
    }
    let count = u32::from(LittleEndian::read_u16(&data[0x22..0x24]));
    let size = usize::try_from(LittleEndian::read_u32(&data[0x24..0x28]))
        .map_err(|_| ExtractError::Invalid("invalid APFS keybag size".to_owned()))?;
    let body = data
        .get(0x30..0x30 + size)
        .ok_or_else(|| ExtractError::Invalid("truncated APFS keybag body".to_owned()))?;
    entries(body, count)
}

/// Reads one DER tag, its short or long length and its value, and returns
/// them with the rest of the data.
fn der(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x84 => {
            let (length, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            let length = length
                .iter()
                .fold(0, |length, byte| (length << 8) | usize::from(*byte));
            (length, rest)
        }
        _ => return None,
    };
    let (value, rest) = rest.split_at_checked(length)?;
    Some((tag, value, rest))
}

fn der_integer(value: &[u8]) -> Option<u32> {
    let value = value.iter().try_fold(0u64, |number, byte| {
        number
            .checked_mul(256)
            .map(|number| number | u64::from(*byte))
    })?;
    u32::try_from(value).ok()
}

fn wrapped_user(value: &[u8]) -> Result<Apfs, ExtractError> {
    let mut rest = value;
    let mut wrapped = None;
    let mut salt = None;
    let mut iterations = None;
    let mut kind = None;
    for expected in [0x80u8, 0x81, 0x82, 0x83, 0x84, 0x85] {
        let (tag, chunk, next) = der(rest)
            .ok_or_else(|| ExtractError::Invalid("truncated APFS wrapped KEK".to_owned()))?;
        if tag != expected {
            return Err(ExtractError::Invalid(
                "unexpected APFS wrapped KEK tag".to_owned(),
            ));
        }
        match tag {
            0x82 => kind = Some(chunk),
            0x83 => wrapped = Some(chunk),
            0x84 => iterations = Some(chunk),
            0x85 => salt = Some(chunk),
            _ => {}
        }
        rest = next;
    }
    let kind = kind.ok_or_else(|| ExtractError::Invalid("missing APFS cipher type".to_owned()))?;
    if kind.len() < 4 {
        return Err(ExtractError::Invalid("invalid APFS cipher type".to_owned()));
    }
    if !matches!(LittleEndian::read_u32(kind), 16 | 0) {
        return Err(ExtractError::Unsupported(
            "unsupported APFS key wrapping cipher".to_owned(),
        ));
    }
    let wrapped =
        wrapped.ok_or_else(|| ExtractError::Invalid("missing APFS wrapped key".to_owned()))?;
    let salt = salt.ok_or_else(|| ExtractError::Invalid("missing APFS salt".to_owned()))?;
    let iterations = iterations
        .and_then(der_integer)
        .filter(|iterations| *iterations > 0)
        .ok_or_else(|| ExtractError::Invalid("invalid APFS iteration count".to_owned()))?;
    let salt: [u8; 16] = salt
        .try_into()
        .map_err(|_| ExtractError::Invalid("invalid APFS salt length".to_owned()))?;
    let wrapped_key: [u8; 40] = wrapped
        .try_into()
        .map_err(|_| ExtractError::Invalid("invalid APFS wrapped key length".to_owned()))?;
    Ok(Apfs {
        primary_key: 2,
        salt,
        iterations,
        wrapped_key,
    })
}

/// Finds the wrapped KEK (tag `a3`) inside the KEK blob of one user.
fn kek_blob(data: &[u8]) -> Result<Apfs, ExtractError> {
    let truncated = || ExtractError::Invalid("truncated APFS packed object".to_owned());
    let (tag, mut packed, _) = der(data).ok_or_else(truncated)?;
    if tag != 0x30 {
        return Err(ExtractError::Invalid(
            "unexpected APFS packed object tag".to_owned(),
        ));
    }
    while !packed.is_empty() {
        let (tag, value, rest) = der(packed).ok_or_else(truncated)?;
        if tag == 0xa3 {
            return wrapped_user(value);
        }
        packed = rest;
    }
    Err(ExtractError::Invalid(
        "APFS packed object holds no wrapped KEK".to_owned(),
    ))
}

fn volume_users(data: &[u8], found: &mut Found) -> Result<(), ExtractError> {
    for entry in keybag(data, VOLUME_KEYBAG)? {
        if entry.tag != VOLUME_UNLOCK_TAG || RECOVERY_UUIDS.contains(&entry.uuid) {
            continue;
        }
        match kek_blob(&entry.data) {
            Ok(hash) => found.hashes.push(hash),
            Err(error) => found.left_out.push(format!("an APFS volume user: {error}")),
        }
    }
    Ok(())
}

fn block_offset(start: u64, block: u64, block_size: usize) -> Result<u64, ExtractError> {
    block
        .checked_mul(block_size as u64)
        .and_then(|bytes| start.checked_add(bytes))
        .ok_or_else(|| ExtractError::Invalid("APFS keybag offset overflow".to_owned()))
}

/// The fields of a container superblock that lead to the keys.
struct Superblock {
    transaction: u64,
    block_size: usize,
    uuid: [u8; 16],
    /// First block and block count of the checkpoint descriptor area, which
    /// holds the later copies of the superblock.
    descriptors: (u64, u32),
    keybag: u64,
}

fn superblock(header: &[u8]) -> Result<Superblock, ExtractError> {
    if &header[0x20..0x24] != BLOCK_MAGIC {
        return Err(ExtractError::Unsupported(
            "not an APFS container superblock".to_owned(),
        ));
    }
    let block_size = usize::try_from(LittleEndian::read_u32(&header[0x24..0x28]))
        .map_err(|_| ExtractError::Invalid("invalid APFS block size".to_owned()))?;
    if !block_size.is_power_of_two() || !(4096..=65536).contains(&block_size) {
        return Err(ExtractError::Unsupported(
            "unsupported APFS block size".to_owned(),
        ));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&header[0x20 + 0x28..0x20 + 0x38]);
    if uuid == [0; 16] {
        return Err(ExtractError::Invalid(
            "missing APFS container UUID".to_owned(),
        ));
    }
    Ok(Superblock {
        transaction: LittleEndian::read_u64(&header[0x10..0x18]),
        block_size,
        uuid,
        // The high bit tells that the area is not contiguous.
        descriptors: match LittleEndian::read_u32(&header[0x20 + 0x48..0x20 + 0x4c]) {
            blocks if blocks & 0x8000_0000 != 0 => (0, 0),
            blocks => (
                LittleEndian::read_u64(&header[0x20 + 0x50..0x20 + 0x58]),
                blocks,
            ),
        },
        keybag: LittleEndian::read_u64(&header[0x20 + 0x4f0..0x20 + 0x4f8]),
    })
}

#[derive(Default)]
struct Found {
    hashes: Vec<Apfs>,
    left_out: Vec<String>,
    /// Descriptor areas of the containers read, whose superblock copies are
    /// not containers of their own.
    descriptors: Vec<std::ops::Range<u64>>,
}

/// Reads the container that starts at `start`, through the superblock copy
/// with the highest transaction identifier.
fn container(source: &dyn ReadAt, start: u64, found: &mut Found) -> Result<(), ExtractError> {
    let read = |offset| read_exact(source, offset, SUPERBLOCK_SIZE, "APFS container superblock");
    let first = superblock(&read(start)?)?;
    let block_size = first.block_size;
    let (base, blocks) = first.descriptors;
    let uuid = first.uuid;
    let mut newest = first;
    if blocks > 0 {
        let area = block_offset(start, base, block_size)?;
        let end = block_offset(area, u64::from(blocks), block_size)?.min(source.len());
        for offset in (area..end).step_by(block_size) {
            let Ok(copy) = read(offset).and_then(|header| superblock(&header)) else {
                continue;
            };
            if copy.uuid == uuid
                && copy.block_size == block_size
                && copy.transaction > newest.transaction
            {
                newest = copy;
            }
        }
        found.descriptors.push(area..end);
    }
    let locker = newest.keybag;
    if locker == 0 {
        return Err(ExtractError::Unsupported(
            "APFS container has no keybag".to_owned(),
        ));
    }
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&uuid);
    key[16..].copy_from_slice(&uuid);

    let offset = block_offset(start, locker, block_size)?;
    let mut primary = read_exact(source, offset, block_size, "APFS container keybag")?;
    xts_decrypt_sectors(&key, locker * (block_size as u64 / 512), &mut primary, 512)?;

    for entry in keybag(&primary, CONTAINER_KEYBAG)? {
        if entry.tag != VOLUME_UNLOCK_TAG || entry.data.len() < 4 {
            continue;
        }
        let address = u64::from(LittleEndian::read_u32(&entry.data[..4]));
        if address == 0 {
            continue;
        }
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(&entry.uuid);
        key[16..].copy_from_slice(&entry.uuid);
        let volume = block_offset(start, address, block_size)
            .and_then(|offset| read_exact(source, offset, block_size, "APFS volume keybag"))
            .and_then(|mut data| {
                xts_decrypt_sectors(&key, address * (block_size as u64 / 512), &mut data, 512)?;
                volume_users(&data, found)
            });
        if let Err(error) = volume {
            found.left_out.push(format!("an APFS volume: {error}"));
        }
    }
    Ok(())
}

fn extract_all(artifact: &Artifact, window: u64) -> Result<Vec<Apfs>, ExtractError> {
    let source = artifact.primary();
    let offsets = candidates(source, window).map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let mut found = Found::default();
    for offset in offsets {
        if found.descriptors.iter().any(|area| area.contains(&offset)) {
            continue;
        }
        match container(source, offset, &mut found) {
            Ok(()) | Err(ExtractError::Unsupported(_)) => {}
            Err(error) => found.left_out.push(format!("an APFS container: {error}")),
        }
    }
    found_or(
        artifact,
        found.hashes,
        found.left_out,
        "no APFS volume password hashes found",
    )
}

impl Extractor for ApfsExtractor {
    fn slug(&self) -> &'static str {
        Apfs::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        const EVIDENCE: &str = "APFS container keybag";
        let source = artifact.primary();
        for offset in partition_offsets(source) {
            let mut found = Found::default();
            if container(source, offset, &mut found).is_ok() && !found.hashes.is_empty() {
                return Probe::yes(EVIDENCE);
            }
        }
        match extract_all(artifact, PROBE_WINDOW) {
            Ok(_) => Probe::yes(EVIDENCE),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract_all(artifact, u64::MAX)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
