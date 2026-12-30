//! BitLocker FVE volume metadata, VMK material, and recovery-key records.

use std::collections::BTreeSet;

use super::container::Window;
use super::{
    Artifact, ExtractError, Extracted, Extractor, OptionSpec, Probe, ReadAt, budget_exceeded,
    container,
};
use crate::types::BitLocker;
use crate::{HashType, HashValue};

const OPTIONS: &[OptionSpec] = &[OptionSpec::flag(
    "deep",
    "scan for volumes that are not at a partition start",
)];

const BITLOCKER: &[u8] = b"-FVE-FS-";
const BITLOCKER_TO_GO: &[u8] = b"MSWIN4.1";
/// The block header, which the metadata size does not count.
const BLOCK_HEADER: usize = 64;
/// The block header and the metadata header; entries follow.
const METADATA_HEADER: usize = 112;
const MAX_METADATA: usize = 1 << 20;
const ITERATIONS: u32 = 0x10_0000;
const PROTECTION_RECOVERY: u16 = 0x800;
const PROTECTION_PASSWORD: u16 = 0x2000;
const NO_PASSWORD: &str = "BitLocker volume has no password- or recovery-protected VMK";
const KIND_PASSWORD: u8 = 1;
const KIND_RECOVERY: u8 = 3;

struct Recovery {
    kind: u8,
    salt: [u8; 16],
    nonce: [u8; 12],
    data: [u8; 60],
}

fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

const SECTOR_SIZE: u64 = 512;
const VOLUME_HEADER: usize = 0x1d0;
const MAX_VOLUMES: usize = 256;
const MBR_PARTITION_TABLE: usize = 446;
const EXTENDED_PARTITIONS: [u8; 3] = [0x05, 0x0f, 0x85];
const MAX_LOGICAL_PARTITIONS: usize = 128;
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const MAX_GPT_ENTRIES: u32 = 128;
const MAX_GPT_ENTRY_SIZE: u32 = 4096;
const MAX_GPT_TABLE: usize = 1 << 20;

/// The BitLocker volume GUID, and the one of volumes encrypted with `used disk
/// space only`. Either can follow either OEM name.
const BITLOCKER_GUIDS: [[u8; 16]; 2] = [
    [
        0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0,
        0x01,
    ],
    [
        0x3b, 0x4d, 0xa8, 0x92, 0x80, 0xdd, 0x0e, 0x4d, 0x9e, 0x4e, 0xb1, 0xe3, 0x28, 0x4e, 0xae,
        0xd8,
    ],
];

/// The FVE metadata block offsets a volume header records, relative to the
/// volume: three at 0xb0 after the BitLocker GUID (Windows 7 and later),
/// three at 0x1b8 after the To Go GUID, or Vista's first block as a cluster
/// number at 0x38.
fn volume_metadata_offsets(header: &[u8; VOLUME_HEADER]) -> Option<Vec<u64>> {
    let guid = |at: usize| {
        BITLOCKER_GUIDS
            .iter()
            .any(|guid| header[at..at + 16] == guid[..])
    };
    let offsets = |at: usize| -> Vec<u64> {
        (0..3)
            .filter_map(|index| u64_at(header, at + index * 8))
            .filter(|offset| *offset != 0)
            .collect()
    };
    if &header[3..11] == BITLOCKER {
        if guid(0xa0) {
            return Some(offsets(0xb0));
        }
        let bytes_per_sector = u64::from(u16_at(header, 11)?);
        let sectors_per_cluster = u64::from(header[13]);
        let cluster = u64_at(header, 0x38)?;
        let first = cluster
            .checked_mul(bytes_per_sector)?
            .checked_mul(sectors_per_cluster)?;
        return (first != 0).then(|| vec![first]);
    }
    if &header[3..11] == BITLOCKER_TO_GO && guid(0x1a8) {
        return Some(offsets(0x1b8));
    }
    None
}

/// The sector size of a GPT disk, which is where its header starts.
fn sector_size(source: &dyn ReadAt) -> u64 {
    const LARGE_SECTOR: u64 = 4096;
    let has_header = |size: u64| {
        let mut signature = [0; GPT_SIGNATURE.len()];
        source.read_exact_at(size, &mut signature).is_ok() && signature == *GPT_SIGNATURE
    };
    if !has_header(SECTOR_SIZE) && has_header(LARGE_SECTOR) {
        LARGE_SECTOR
    } else {
        SECTOR_SIZE
    }
}

fn gpt_partition_offsets(source: &dyn ReadAt, sector_size: u64) -> Vec<u64> {
    let mut header = [0u8; 92];
    if source.read_exact_at(sector_size, &mut header).is_err()
        || &header[..GPT_SIGNATURE.len()] != GPT_SIGNATURE
    {
        return Vec::new();
    }
    let entries_lba = u64::from_le_bytes(header[72..80].try_into().unwrap_or_default());
    let entries = u32::from_le_bytes(header[80..84].try_into().unwrap_or_default());
    let entry_size = u32::from_le_bytes(header[84..88].try_into().unwrap_or_default());
    if entries == 0
        || entries > MAX_GPT_ENTRIES
        || !(128..=MAX_GPT_ENTRY_SIZE).contains(&entry_size)
    {
        return Vec::new();
    }
    let total = usize::try_from(entries)
        .ok()
        .and_then(|count| {
            usize::try_from(entry_size)
                .ok()
                .and_then(|size| count.checked_mul(size))
        })
        .unwrap_or(0);
    if total == 0 || total > MAX_GPT_TABLE {
        return Vec::new();
    }
    let mut table = vec![0u8; total];
    if source
        .read_exact_at(entries_lba.saturating_mul(sector_size), &mut table)
        .is_err()
    {
        return Vec::new();
    }
    let mut offsets = Vec::new();
    for entry in table.chunks_exact(usize::from(entry_size as u16)) {
        if entry[..16].iter().all(|byte| *byte == 0) {
            continue;
        }
        let start = u64::from_le_bytes(entry[32..40].try_into().unwrap_or_default());
        if start != 0 {
            offsets.push(start.saturating_mul(sector_size));
        }
    }
    offsets
}

/// Logical partitions: each extended boot record holds one, and the start of
/// the next record relative to the extended partition.
fn logical_partition_offsets(source: &dyn ReadAt, extended: u64) -> Vec<u64> {
    let mut offsets = Vec::new();
    let mut records = vec![extended];
    while let Some(record) = records.last().copied()
        && records.len() <= MAX_LOGICAL_PARTITIONS
    {
        let mut sector = [0u8; 512];
        if source
            .read_exact_at(record.saturating_mul(SECTOR_SIZE), &mut sector)
            .is_err()
            || sector[510..512] != [0x55, 0xaa]
        {
            break;
        }
        let entry = |index: usize| {
            let entry = &sector[MBR_PARTITION_TABLE + index * 16..][..16];
            let start = u32_at(entry, 8).unwrap_or_default();
            (entry[4] != 0 && start != 0).then_some(u64::from(start))
        };
        if let Some(start) = entry(0) {
            offsets.push((record + start).saturating_mul(SECTOR_SIZE));
        }
        match entry(1).map(|start| extended + start) {
            Some(next) if !records.contains(&next) => records.push(next),
            _ => break,
        }
    }
    offsets
}

pub(super) fn partition_offsets(source: &dyn ReadAt) -> Vec<u64> {
    let mut mbr = [0u8; 512];
    if source.read_exact_at(0, &mut mbr).is_err() || mbr[510..512] != [0x55, 0xaa] {
        return Vec::new();
    }
    let sector_size = sector_size(source);
    let mut offsets = Vec::new();
    let mut gpt = false;
    for entry in mbr[MBR_PARTITION_TABLE..MBR_PARTITION_TABLE + 64].chunks_exact(16) {
        let kind = entry[4];
        let start = u64::from(u32::from_le_bytes([
            entry[8], entry[9], entry[10], entry[11],
        ]));
        if kind == 0xee {
            gpt = true;
            continue;
        }
        if EXTENDED_PARTITIONS.contains(&kind) && start != 0 {
            offsets.extend(logical_partition_offsets(source, start));
        } else if kind != 0 && start != 0 {
            offsets.push(start.saturating_mul(sector_size));
        }
    }
    if gpt {
        offsets.extend(gpt_partition_offsets(source, sector_size));
    }
    offsets
}

fn candidate_offsets(source: &dyn ReadAt) -> Vec<u64> {
    let mut offsets = vec![0];
    offsets.extend(partition_offsets(source));
    offsets.sort_unstable();
    offsets.dedup();
    offsets
}

/// A volume or region to read, and the metadata block offsets within it.
type Candidate<'a> = (Window<'a>, Vec<u64>);

/// Volumes at partition starts. The error is the first read that failed other
/// than at the end of the data, such as one of a compressed cluster.
fn volumes<'a>(source: &'a dyn ReadAt) -> (Vec<Candidate<'a>>, Option<std::io::Error>) {
    let mut results = Vec::new();
    let mut failure = None;
    for offset in candidate_offsets(source) {
        if offset >= source.len() {
            continue;
        }
        let mut header = [0u8; VOLUME_HEADER];
        match source.read_exact_at(offset, &mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => continue,
            Err(error) => {
                failure.get_or_insert(error);
                continue;
            }
        }
        if let Some(offsets) = volume_metadata_offsets(&header) {
            results.push((Window::new(source, offset, source.len() - offset), offsets));
            if results.len() >= MAX_VOLUMES {
                break;
            }
        }
    }
    (results, failure)
}

/// Whether a metadata block starts at `offset`: the signature, version 1
/// (Vista) or 2, and a metadata size that holds its own header.
fn is_metadata_block(header: &[u8]) -> bool {
    header.len() >= METADATA_HEADER
        && &header[..8] == BITLOCKER
        && matches!(u16_at(header, 10), Some(1 | 2))
        && u32_at(header, 64)
            .and_then(|size| usize::try_from(size).ok())
            .is_some_and(|size| (METADATA_HEADER - BLOCK_HEADER..=MAX_METADATA).contains(&size))
}

/// Metadata blocks anywhere in the data, for volumes not at a partition
/// start, as bitlocker2john finds them.
fn volumes_deep<'a>(
    source: &'a container::Container<'a>,
) -> (Option<Candidate<'a>>, Option<std::io::Error>) {
    const WINDOW: usize = 1 << 20;
    let overlap = METADATA_HEADER;
    let mut offsets = Vec::new();
    let mut buffer = vec![0u8; WINDOW + overlap];
    let mut failure = None;
    let ranges = source.data_ranges().unwrap_or_else(|error| {
        failure = Some(error);
        Vec::new()
    });
    for (start, len) in ranges {
        let end = start.saturating_add(len);
        let mut position = start;
        while position < end {
            let available = usize::try_from(end - position)
                .unwrap_or(buffer.len())
                .min(buffer.len());
            let read = source
                .read_at(position, &mut buffer[..available])
                .unwrap_or_else(|error| {
                    failure.get_or_insert(error);
                    0
                });
            if read == 0 {
                break;
            }
            for index in memchr::memmem::find_iter(&buffer[..read], BITLOCKER) {
                let mut header = [0u8; METADATA_HEADER];
                let at = position + index as u64;
                if source.read_exact_at(at, &mut header).is_ok() && is_metadata_block(&header) {
                    offsets.push(at);
                }
            }
            if read <= overlap {
                break;
            }
            position += (read - overlap) as u64;
        }
    }
    offsets.sort_unstable();
    offsets.dedup();
    let found = (!offsets.is_empty()).then(|| (Window::new(source, 0, source.len()), offsets));
    (found, failure)
}

fn scan_vmk(source: &dyn ReadAt) -> Vec<Recovery> {
    const VMK_ENTRY: [u8; 4] = [0x02, 0x00, 0x08, 0x00];
    let mut window = vec![0u8; 0x1000];
    let read = source.read_at(0, &mut window).unwrap_or(0);
    let mut found = Vec::new();
    let mut start = 0;
    while let Some(offset) = window[..read]
        .windows(4)
        .skip(start)
        .position(|candidate| candidate == VMK_ENTRY)
    {
        let entry = start + offset;
        start = entry + 1;
        let mut block = vec![0u8; 256];
        if source.read_exact_at(entry as u64, &mut block).is_err() {
            continue;
        }
        let protection = u16::from_le_bytes([block[32], block[33]]);
        let mut candidates = Vec::new();
        match protection {
            PROTECTION_PASSWORD => {
                if block[32 + 113..32 + 115] == [0x00, 0x05] {
                    candidates.push((32 + 14, 32 + 118));
                }
            }
            PROTECTION_RECOVERY => {
                for salt in [32 + 14, 32 + 34] {
                    let aes = salt + 16 + 147;
                    if block.get(aes..aes + 2) == Some(&[0x00, 0x05]) {
                        candidates.push((salt, aes + 3));
                    }
                }
            }
            _ => {}
        }
        for (salt, nonce) in candidates {
            let mut recovery = Recovery {
                kind: if protection == PROTECTION_PASSWORD {
                    KIND_PASSWORD
                } else {
                    KIND_RECOVERY
                },
                salt: [0; 16],
                nonce: [0; 12],
                data: [0; 60],
            };
            if block.get(salt..salt + 16).is_none() || block.get(nonce..nonce + 72).is_none() {
                continue;
            }
            recovery.salt.copy_from_slice(&block[salt..salt + 16]);
            recovery.nonce.copy_from_slice(&block[nonce..nonce + 12]);
            recovery
                .data
                .copy_from_slice(&block[nonce + 12..nonce + 72]);
            found.push(recovery);
        }
    }
    found
}

fn stretched_salt(entry: &[u8]) -> Option<[u8; 16]> {
    let salt = entry.get(4..20)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(salt);
    Some(out)
}

/// The encrypted VMK: a 12-byte nonce, the 16-byte MAC and the 44-byte key
/// entry, the layout John's format decrypts.
fn aes_ccm(entry: &[u8]) -> Option<([u8; 12], [u8; 60])> {
    if entry.len() != 72 {
        return None;
    }
    let nonce = entry.get(0..12)?;
    let payload = entry.get(12..72)?;
    let mut nonce_out = [0u8; 12];
    nonce_out.copy_from_slice(nonce);
    let mut data = [0u8; 60];
    data.copy_from_slice(payload);
    Some((nonce_out, data))
}

/// What opens a volume besides a password and a recovery key (libbde
/// documentation, key protection types).
fn other_protector(protection: u16) -> &'static str {
    match protection {
        0x0000 => "a clear key: protection is suspended, and the volume opens without a password",
        0x0100 => "a TPM",
        0x0200 => "a startup key",
        0x0500 => "a TPM with a PIN",
        _ => "another kind of key",
    }
}

fn parse_vmk(
    entry: &[u8],
    found: &mut Vec<Recovery>,
    others: &mut BTreeSet<u16>,
) -> Result<(), ExtractError> {
    let protection = u16_at(entry, 26)
        .ok_or_else(|| ExtractError::Invalid("truncated BitLocker VMK entry".to_owned()))?;
    let kind = match protection {
        PROTECTION_PASSWORD => KIND_PASSWORD,
        PROTECTION_RECOVERY => KIND_RECOVERY,
        _ => {
            others.insert(protection);
            return Ok(());
        }
    };

    let mut salt = None;
    let mut encrypted = Vec::new();
    let mut position = 28;
    while position < entry.len() {
        let size =
            usize::from(u16_at(entry, position).ok_or_else(|| {
                ExtractError::Invalid("truncated BitLocker VMK property".to_owned())
            })?);
        if size < 8 || position + size > entry.len() {
            return Err(ExtractError::Invalid(
                "invalid BitLocker VMK property size".to_owned(),
            ));
        }
        let value_type = u16_at(entry, position + 4).unwrap_or_default();
        let value = &entry[position + 8..position + size];
        position += size;

        match value_type {
            0x3 => {
                if let Some(candidate) = stretched_salt(value) {
                    salt = Some(candidate);
                }
            }
            0x5 => {
                if let Some(candidate) = aes_ccm(value) {
                    encrypted.push(candidate);
                }
            }
            _ => {}
        }
    }

    let Some(salt) = salt else {
        return Err(ExtractError::Invalid(
            "BitLocker VMK has no stretch key salt".to_owned(),
        ));
    };
    if encrypted.is_empty() {
        return Err(ExtractError::Invalid(
            "BitLocker VMK has no encrypted key material".to_owned(),
        ));
    }
    for (nonce, data) in encrypted {
        found.push(Recovery {
            kind,
            salt,
            nonce,
            data,
        });
    }
    Ok(())
}

fn parse_block(block: &[u8], others: &mut BTreeSet<u16>) -> Result<Vec<Recovery>, ExtractError> {
    let metadata_size =
        usize::try_from(u32_at(block, 64).ok_or_else(|| {
            ExtractError::Invalid("truncated BitLocker metadata header".to_owned())
        })?)
        .map_err(|_| ExtractError::Invalid("invalid BitLocker metadata size".to_owned()))?;
    let end = BLOCK_HEADER
        .checked_add(metadata_size)
        .filter(|end| (METADATA_HEADER..=block.len()).contains(end))
        .ok_or_else(|| ExtractError::Invalid("invalid BitLocker metadata size".to_owned()))?;

    let mut found = Vec::new();
    let mut failure = None;
    let mut position = METADATA_HEADER;
    while position < end {
        let size = usize::from(u16_at(block, position).ok_or_else(|| {
            ExtractError::Invalid("truncated BitLocker metadata entry".to_owned())
        })?);
        if size < 8 {
            return Err(ExtractError::Invalid(
                "invalid BitLocker metadata entry size".to_owned(),
            ));
        }
        if position + size > end {
            break;
        }
        let value_type = u16_at(block, position + 4).unwrap_or_default();
        let value = &block[position + 8..position + size];
        position += size;

        if value_type == 0x8
            && let Err(error) = parse_vmk(value, &mut found, others)
        {
            failure.get_or_insert(error);
        }
    }
    match failure {
        Some(error) if found.is_empty() => Err(error),
        _ => Ok(found),
    }
}

fn read_metadata(source: &dyn ReadAt, offset: u64) -> Result<Vec<u8>, ExtractError> {
    let mut header = [0u8; METADATA_HEADER];
    source
        .read_exact_at(offset, &mut header)
        .map_err(|_| ExtractError::Invalid("truncated BitLocker metadata block".to_owned()))?;
    let size =
        usize::try_from(u32_at(&header, 64).ok_or_else(|| {
            ExtractError::Invalid("truncated BitLocker metadata header".to_owned())
        })?)
        .map_err(|_| ExtractError::Invalid("invalid BitLocker metadata size".to_owned()))?;
    if !is_metadata_block(&header) {
        return Err(ExtractError::Invalid(
            "no BitLocker metadata block at the recorded offset".to_owned(),
        ));
    }
    source
        .read_vec(offset, (BLOCK_HEADER + size) as u64)
        .map_err(|_| ExtractError::Invalid("truncated BitLocker metadata block".to_owned()))
}

fn candidate_volumes<'a>(
    container: &'a container::Container<'a>,
    deep: bool,
) -> Result<Vec<Candidate<'a>>, ExtractError> {
    let (mut candidates, mut failure) = volumes(container);
    if deep {
        let (embedded, error) = volumes_deep(container);
        candidates.extend(embedded);
        failure = failure.or(error);
    }
    match failure {
        Some(error) if candidates.is_empty() => Err(ExtractError::Unsupported(format!(
            "cannot search for a BitLocker volume: {error}"
        ))),
        _ => Ok(candidates),
    }
}

fn extract(artifact: &Artifact) -> Result<Vec<BitLocker>, ExtractError> {
    let container = container::Container::open(artifact)?;
    let candidates = candidate_volumes(&container, artifact.deep())?;
    if candidates.is_empty() {
        return Err(ExtractError::Unsupported(
            "not a BitLocker volume".to_owned(),
        ));
    }

    let mut recoveries = Vec::new();
    let mut others = BTreeSet::new();
    let mut parsed = 0;
    let mut last_error = None;
    for (source, recorded) in &candidates {
        let mut offsets = recorded.clone();
        let mut index = 0;
        while index < offsets.len() {
            let offset = offsets[index];
            index += 1;
            match read_metadata(source, offset) {
                Ok(block) => {
                    // Each block header records all three copies; a damaged
                    // copy in the volume header still leaves the others.
                    if !artifact.deep() {
                        for at in [32, 40, 48] {
                            if let Some(copy) = u64_at(&block, at).filter(|copy| *copy != 0)
                                && !offsets.contains(&copy)
                            {
                                offsets.push(copy);
                            }
                        }
                    }
                    match parse_block(&block, &mut others) {
                        Ok(mut found) => {
                            parsed += 1;
                            recoveries.append(&mut found);
                        }
                        Err(error) => last_error = Some(error),
                    }
                }
                Err(error) => last_error = Some(error),
            }
        }
    }
    if recoveries.is_empty() {
        for (source, _) in &candidates {
            recoveries.extend(scan_vmk(source));
        }
    }

    if parsed == 0 && recoveries.is_empty() {
        return Err(last_error.unwrap_or_else(|| {
            ExtractError::Invalid("malformed BitLocker metadata block".to_owned())
        }));
    }
    let protectors: Vec<&str> = others.into_iter().map(other_protector).collect();
    if recoveries.is_empty() {
        let mut reason = NO_PASSWORD.to_owned();
        if !protectors.is_empty() {
            reason.push_str(&format!("; it has {}", protectors.join(", ")));
        }
        return Err(ExtractError::Unsupported(reason));
    }
    for protector in protectors {
        artifact.note_skipped(format!("a BitLocker key protector: {protector}"));
    }

    let mut hashes = Vec::new();
    for recovery in recoveries {
        let hash = BitLocker {
            kind: recovery.kind,
            salt_size: 16,
            salt: recovery.salt,
            iterations: ITERATIONS,
            nonce_size: 12,
            nonce: recovery.nonce,
            data_size: 60,
            data: recovery.data,
        };
        if !hashes.contains(&hash) {
            hashes.push(hash);
        }
    }
    Ok(hashes)
}

/// Extractor for BitLocker volume metadata and VMK material.
///
/// Password-protected VMKs render with verification type `1`. Recovery-key
/// protected VMKs render with type `3`, which hashcat mode `22100` rejects but
/// John's `BitLocker` format accepts.
pub struct BitlockerExtractor;

impl Extractor for BitlockerExtractor {
    fn slug(&self) -> &'static str {
        BitLocker::SLUG
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let Ok(container) = container::Container::open(artifact) else {
            return Probe::No;
        };
        match candidate_volumes(&container, artifact.deep()) {
            Ok(candidates) if !candidates.is_empty() => {}
            Err(error) if budget_exceeded(&error) => return Probe::maybe(error.to_string()),
            _ => return Probe::No,
        }
        match extract(artifact) {
            Ok(_) => Probe::yes("BitLocker FVE volume metadata"),
            Err(ExtractError::Unsupported(reason)) => Probe::unsupported(reason),
            Err(_) => Probe::maybe("malformed BitLocker volume metadata"),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
