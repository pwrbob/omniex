//! LevelDB logs and tables, as Chromium browsers keep extension storage.
//!
//! Files copied from a running browser end in the middle of a record, so
//! damaged records and blocks are counted and the others are still read.

use std::collections::HashSet;

use super::ReadAt;

const LOG_BLOCK: usize = 32 * 1024;
const LOG_HEADER: usize = 7;
const FOOTER: usize = 48;
const TABLE_MAGIC: [u8; 8] = [0x57, 0xfb, 0x80, 0x8b, 0x24, 0x75, 0x47, 0xdb];
/// Sequence number and type behind each key of a table.
const INTERNAL_KEY_TAIL: usize = 8;

/// Most bytes the data blocks of one table may unpack to.
///
/// LevelDB writes blocks of about 4 KiB and tables of about 2 MiB; only a
/// single large value makes either larger.
const TABLE_LIMIT: usize = 64 * 1024 * 1024;

/// Live entries of one LevelDB file.
#[derive(Default)]
pub(crate) struct Entries {
    /// Keys and values, in file order, without deletions.
    pub(crate) entries: Vec<(Vec<u8>, Vec<u8>)>,
    /// Records and blocks that could not be read.
    pub(crate) damaged: usize,
}

pub(crate) fn is_table(data: &[u8]) -> bool {
    data.len() >= FOOTER && data.ends_with(&TABLE_MAGIC)
}

/// Whether a file that is too large to be read whole ends as a table does.
pub(crate) fn is_large_table(source: &dyn ReadAt) -> bool {
    source
        .len()
        .checked_sub(TABLE_MAGIC.len() as u64)
        .and_then(|end| source.read_vec(end, TABLE_MAGIC.len() as u64).ok())
        .is_some_and(|tail| tail == TABLE_MAGIC)
}

/// Reads the entries whose key `keep` accepts.
pub(crate) fn entries(data: &[u8], keep: &dyn Fn(&[u8]) -> bool) -> Entries {
    let mut found = Entries::default();
    if is_table(data) {
        table(data, keep, &mut found);
    } else {
        for record in log_records(data, &mut found.damaged) {
            if write_batch(&record, keep, &mut found.entries).is_none() {
                found.damaged += 1;
            }
        }
    }
    found
}

fn varint(data: &[u8], position: &mut usize) -> Option<usize> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *data.get(*position)?;
        *position += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return usize::try_from(value).ok();
        }
    }
    None
}

fn take<'a>(data: &'a [u8], position: &mut usize, length: usize) -> Option<&'a [u8]> {
    let end = position.checked_add(length)?;
    let bytes = data.get(*position..end)?;
    *position = end;
    Some(bytes)
}

/// Joins the fragments of each log record. After a damaged one, reading goes
/// on at the next block, as LevelDB does.
fn log_records(data: &[u8], damaged: &mut usize) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    let mut pending: Option<Vec<u8>> = None;
    for block in data.chunks(LOG_BLOCK) {
        let mut position = 0;
        while position < block.len() && LOG_BLOCK - position >= LOG_HEADER {
            let fragment = take(block, &mut position, LOG_HEADER).and_then(|header| {
                let length = usize::from(u16::from_le_bytes([header[4], header[5]]));
                Some((header[6], take(block, &mut position, length)?))
            });
            match (fragment, pending.take()) {
                (Some((0, [])), rest) => {
                    pending = rest;
                    break;
                }
                (Some((1, chunk)), rest) => {
                    *damaged += usize::from(rest.is_some());
                    records.push(chunk.to_vec());
                }
                (Some((2, chunk)), rest) => {
                    *damaged += usize::from(rest.is_some());
                    pending = Some(chunk.to_vec());
                }
                (Some((3, chunk)), Some(mut rest)) => {
                    rest.extend_from_slice(chunk);
                    pending = Some(rest);
                }
                (Some((4, chunk)), Some(mut rest)) => {
                    rest.extend_from_slice(chunk);
                    records.push(rest);
                }
                _ => {
                    *damaged += 1;
                    break;
                }
            }
        }
    }
    *damaged += usize::from(pending.is_some());
    records
}

fn write_batch(
    batch: &[u8],
    keep: &dyn Fn(&[u8]) -> bool,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Option<()> {
    let count = u32::from_le_bytes(batch.get(8..12)?.try_into().ok()?);
    let mut position = 12;
    for _ in 0..count {
        let tag = *take(batch, &mut position, 1)?.first()?;
        if tag > 1 {
            return None;
        }
        let length = varint(batch, &mut position)?;
        let key = take(batch, &mut position, length)?;
        if tag == 0 {
            continue;
        }
        let length = varint(batch, &mut position)?;
        let value = take(batch, &mut position, length)?;
        if keep(key) {
            out.push((key.to_vec(), value.to_vec()));
        }
    }
    Some(())
}

fn table(data: &[u8], keep: &dyn Fn(&[u8]) -> bool, found: &mut Entries) {
    let mut limit = TABLE_LIMIT;
    let index = {
        let footer = &data[data.len() - FOOTER..];
        let mut position = 0;
        handle(footer, &mut position)
            .and_then(|_| handle(footer, &mut position))
            .and_then(|(offset, size)| block(data, offset, size, &mut limit))
    };
    let Some(index) = index else {
        found.damaged += 1;
        return;
    };
    let mut handles = Vec::new();
    if block_entries(&index, &mut |_, value| handles.push(handle(value, &mut 0))).is_none() {
        found.damaged += 1;
    }
    let mut seen = HashSet::new();
    for handle in handles {
        let Some((offset, size)) = handle else {
            found.damaged += 1;
            continue;
        };
        if !seen.insert(offset) {
            continue;
        }
        let read = block(data, offset, size, &mut limit).and_then(|block| {
            block_entries(&block, &mut |key, value| {
                let Some((key, tail)) = key
                    .len()
                    .checked_sub(INTERNAL_KEY_TAIL)
                    .map(|end| key.split_at(end))
                else {
                    return;
                };
                if tail[0] == 1 && keep(key) {
                    found.entries.push((key.to_vec(), value.to_vec()));
                }
            })
        });
        if read.is_none() {
            found.damaged += 1;
        }
    }
}

fn handle(data: &[u8], position: &mut usize) -> Option<(usize, usize)> {
    Some((varint(data, position)?, varint(data, position)?))
}

fn block(data: &[u8], offset: usize, size: usize, limit: &mut usize) -> Option<Vec<u8>> {
    let mut position = offset;
    let contents = take(data, &mut position, size)?;
    let block = match *data.get(position)? {
        0 if size <= *limit => contents.to_vec(),
        1 => snappy(contents, *limit)?,
        _ => return None,
    };
    *limit -= block.len();
    Some(block)
}

/// Calls `visit` with each key and value of a block.
fn block_entries(block: &[u8], visit: &mut dyn FnMut(&[u8], &[u8])) -> Option<()> {
    let restarts = block.len().checked_sub(4)?;
    let count = u32::from_le_bytes(block[restarts..].try_into().ok()?);
    let end = restarts.checked_sub(usize::try_from(count).ok()?.checked_mul(4)?)?;
    let block = &block[..end];
    let mut position = 0;
    let mut key = Vec::new();
    while position < end {
        let shared = varint(block, &mut position)?;
        let unshared = varint(block, &mut position)?;
        let length = varint(block, &mut position)?;
        if shared > key.len() {
            return None;
        }
        key.truncate(shared);
        key.extend_from_slice(take(block, &mut position, unshared)?);
        visit(&key, take(block, &mut position, length)?);
    }
    Some(())
}

fn snappy(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut position = 0;
    let length = varint(data, &mut position).filter(|length| *length <= limit)?;
    let mut output = Vec::with_capacity(length.min(data.len()));
    let number = |position: &mut usize, bytes: usize| {
        Some(
            take(data, position, bytes)?
                .iter()
                .rev()
                .fold(0, |value, byte| (value << 8) | usize::from(*byte)),
        )
    };
    while position < data.len() {
        let tag = usize::from(data[position]);
        position += 1;
        let (run, distance) = match tag & 3 {
            0 => {
                let run = match tag >> 2 {
                    run @ 0..60 => run,
                    long => number(&mut position, long - 59)?,
                };
                let literal = take(data, &mut position, run + 1)?;
                if literal.len() > length - output.len() {
                    return None;
                }
                output.extend_from_slice(literal);
                continue;
            }
            1 => (
                ((tag >> 2) & 7) + 4,
                ((tag & 0xe0) << 3) | number(&mut position, 1)?,
            ),
            2 => ((tag >> 2) + 1, number(&mut position, 2)?),
            _ => ((tag >> 2) + 1, number(&mut position, 4)?),
        };
        if distance == 0 || distance > output.len() || run > length - output.len() {
            return None;
        }
        let start = output.len() - distance;
        for index in start..start + run {
            output.push(output[index]);
        }
    }
    (output.len() == length).then_some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(out: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            out.push(value as u8 | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    fn entry(key: &[u8], value: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        put(&mut out, key.len() as u64);
        put(&mut out, value.len() as u64);
        out.extend_from_slice(key);
        out.extend_from_slice(value);
        out
    }

    fn table_with(block: &[u8], kind: u8, handles: &[(u64, u64)]) -> Vec<u8> {
        let mut data = block.to_vec();
        data.extend_from_slice(&[kind, 0, 0, 0, 0]);
        let index_offset = data.len() as u64;
        let mut index = Vec::new();
        for (offset, size) in handles {
            let mut value = Vec::new();
            put(&mut value, *offset);
            put(&mut value, *size);
            index.extend(entry(b"k", &value));
        }
        index.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&index);
        data.extend_from_slice(&[0; 5]);
        let mut footer = vec![0, 0];
        put(&mut footer, index_offset);
        put(&mut footer, index.len() as u64);
        footer.resize(40, 0);
        footer.extend_from_slice(&TABLE_MAGIC);
        data.extend_from_slice(&footer);
        data
    }

    fn key(name: &[u8], kind: u8) -> Vec<u8> {
        [name, &[kind, 9, 0, 0, 0, 0, 0, 0]].concat()
    }

    #[test]
    fn tables_leave_out_deletions_and_damaged_blocks() {
        let mut block = entry(&key(b"gone", 0), b"");
        block.extend(entry(&key(b"name", 1), b"value"));
        block.extend_from_slice(&[0; 4]);
        let size = block.len() as u64;
        let data = table_with(&block, 0, &[(0, size), (u64::MAX, 5), (0, size)]);
        let found = entries(&data, &|_| true);
        assert_eq!(found.entries, [(b"name".to_vec(), b"value".to_vec())]);
        assert_eq!(found.damaged, 1);
    }

    fn log_record(kind: u8, chunk: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 4];
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        out.push(kind);
        out.extend_from_slice(chunk);
        out
    }

    fn put_batch(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut batch = vec![0; 8];
        batch.extend_from_slice(&1u32.to_le_bytes());
        batch.push(1);
        put(&mut batch, name.len() as u64);
        batch.extend_from_slice(name);
        put(&mut batch, value.len() as u64);
        batch.extend_from_slice(value);
        batch
    }

    #[test]
    fn logs_keep_the_records_around_a_damaged_one() {
        let good = log_record(1, &put_batch(b"a", b"1"));
        let mut huge = vec![0; 8];
        huge.extend_from_slice(&1u32.to_le_bytes());
        huge.push(1);
        put(&mut huge, u64::MAX);
        let mut data = good.clone();
        data.extend(log_record(1, &huge));
        data.extend(&good);
        let mut cut = log_record(1, &put_batch(b"b", b"2"));
        cut.truncate(cut.len() - 1);
        data.extend(cut);
        let found = entries(&data, &|_| true);
        assert_eq!(found.entries.len(), 2);
        assert_eq!(found.damaged, 2);

        let found = entries(&log_record(2, b"half"), &|_| true);
        assert_eq!((found.entries.len(), found.damaged), (0, 1));
    }
}
