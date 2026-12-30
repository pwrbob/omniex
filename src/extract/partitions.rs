//! Partitions of a disk image, from its GUID partition table or its master
//! boot record.

use std::io;

use super::ReadAt;

/// Sector sizes a GUID partition table may count in.
const SECTOR_SIZES: [u64; 2] = [512, 4096];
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

/// Start and end offsets of the partitions that lie in the image.
pub(crate) fn partitions(source: &dyn ReadAt) -> Vec<(u64, u64)> {
    let mut mbr = [0; 512];
    if source.read_exact_at(0, &mut mbr).is_err() || mbr[510..] != [0x55, 0xaa] {
        return Vec::new();
    }
    let mut found: Vec<_> = SECTOR_SIZES
        .iter()
        .filter_map(|sector| gpt(source, *sector).ok())
        .flatten()
        .collect();
    if found.is_empty() {
        found = mbr[446..510]
            .chunks_exact(16)
            .filter(|entry| entry[4] != 0)
            .map(|entry| (u64::from(u32_at(entry, 8)), u64::from(u32_at(entry, 12))))
            .map(|(first, count)| (first * 512, (first + count) * 512))
            .collect();
    }
    found.retain(|(start, end)| start < end && *start > 0 && *end <= source.len());
    found
}
