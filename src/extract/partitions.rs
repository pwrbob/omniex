//! Partitions of a disk image, from its GUID partition table or its master
//! boot record and the extended ones that hang on it.

use std::io;

use super::ReadAt;

/// Sector sizes a GUID partition table may count in.
const SECTOR_SIZES: [u64; 2] = [512, 4096];
const MBR_SECTOR: u64 = 512;
const MAX_ENTRIES: u32 = 1024;

fn u32_at(data: &[u8], offset: usize) -> u32 {
    let bytes = data[offset..offset + 4].try_into();
    u32::from_le_bytes(bytes.expect("4 bytes"))
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    let bytes = data[offset..offset + 8].try_into();
    u64::from_le_bytes(bytes.expect("8 bytes"))
}

fn gpt(source: &dyn ReadAt, sector: u64) -> io::Result<Vec<(u64, u64)>> {
    let mut header = [0; 92];
    source.read_exact_at(sector, &mut header)?;
    let size = u64::from(u32_at(&header, 84));
    if &header[..8] != b"EFI PART" || !(128..=4096).contains(&size) {
        return Ok(Vec::new());
    }
    let count = u64::from(u32_at(&header, 80).min(MAX_ENTRIES));
    let table = source.read_vec(u64_at(&header, 72).saturating_mul(sector), count * size)?;
    Ok(table
        .chunks_exact(usize::try_from(size).unwrap_or(usize::MAX))
        .filter(|entry| entry[..16] != [0; 16])
        .map(|entry| (u64_at(entry, 32), u64_at(entry, 40).saturating_add(1)))
        .map(|(first, end)| (first.saturating_mul(sector), end.saturating_mul(sector)))
        .collect())
}

const EXTENDED_PARTITIONS: [u8; 3] = [0x05, 0x0f, 0x85];
const MAX_LOGICAL_PARTITIONS: usize = 128;

/// Entries of a boot record: type, first sector and number of sectors.
fn boot_record(source: &dyn ReadAt, sector: u64) -> Option<Vec<(u8, u64, u64)>> {
    let mut record = [0; 512];
    source
        .read_exact_at(sector.checked_mul(MBR_SECTOR)?, &mut record)
        .ok()?;
    (record[510..] == [0x55, 0xaa]).then(|| {
        record[446..510]
            .chunks_exact(16)
            .map(|entry| {
                (
                    entry[4],
                    u64::from(u32_at(entry, 8)),
                    u64::from(u32_at(entry, 12)),
                )
            })
            .collect()
    })
}

/// Logical partitions: each extended boot record holds one, and the start of
/// the next record relative to the extended partition.
fn logical(source: &dyn ReadAt, extended: u64) -> Vec<(u64, u64)> {
    let mut found = Vec::new();
    let mut records = vec![extended];
    while let Some(record) = records.last().copied()
        && records.len() <= MAX_LOGICAL_PARTITIONS
        && let Some(entries) = boot_record(source, record)
    {
        let (kind, first, count) = entries[0];
        if kind != 0 && first != 0 {
            found.push((record + first, record + first + count));
        }
        let (kind, first, _) = entries[1];
        let next = extended + first;
        if kind == 0 || first == 0 || records.contains(&next) {
            break;
        }
        records.push(next);
    }
    found
}

/// Start and end offsets of every partition a disk names. An image can hold
/// less than its tables say.
fn named(source: &dyn ReadAt) -> Vec<(u64, u64)> {
    let Some(entries) = boot_record(source, 0) else {
        return Vec::new();
    };
    let mut found: Vec<_> = SECTOR_SIZES
        .iter()
        .filter_map(|sector| gpt(source, *sector).ok())
        .flatten()
        .collect();
    for (kind, first, count) in entries {
        // The entry that protects a GUID table covers the whole disk.
        let sectors = match kind {
            0 | 0xee => Vec::new(),
            _ if EXTENDED_PARTITIONS.contains(&kind) => logical(source, first),
            _ => vec![(first, first + count)],
        };
        found.extend(
            sectors
                .iter()
                .map(|(first, end)| (first * MBR_SECTOR, end * MBR_SECTOR)),
        );
    }
    found.retain(|(start, _)| *start > 0);
    found.sort_unstable();
    found.dedup();
    found
}

/// Start and end offsets of the partitions that lie in the image.
pub(crate) fn partitions(source: &dyn ReadAt) -> Vec<(u64, u64)> {
    let mut found = named(source);
    found.retain(|(start, end)| start < end && *end <= source.len());
    found
}

/// Start offsets of the partitions, also of those that the image cuts.
pub(crate) fn partition_offsets(source: &dyn ReadAt) -> Vec<u64> {
    named(source).into_iter().map(|(start, _)| start).collect()
}
