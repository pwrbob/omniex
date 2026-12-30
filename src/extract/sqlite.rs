//! Minimal read-only access to SQLite databases: records of a table b-tree,
//! and the text values of every table leaf page, with payloads that continue
//! on overflow pages.
//!
//! Databases come from anywhere, so no page is followed twice and no more data
//! is copied than a database of that size can hold.

use std::cell::Cell;
use std::collections::HashSet;

use super::{Artifact, CompanionSpec, ExtractError, Probe, budget_exceeded};

const HEADER: &[u8] = b"SQLite format 3\0";
const LEAF: u8 = 0x0d;
const INTERIOR: u8 = 0x05;

pub fn is_sqlite(data: &[u8]) -> bool {
    data.starts_with(HEADER)
}

/// The companion that holds the rows a database file does not have yet.
pub const WAL: CompanionSpec = CompanionSpec::optional(
    "wal",
    "the `-wal` file beside the database, with the rows written last",
);

/// Reads a database together with its write-ahead log, if one is given.
/// Without one, the header tells whether rows can be missing.
pub fn read(artifact: &Artifact) -> Result<Vec<u8>, ExtractError> {
    let cannot = |error: std::io::Error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    };
    let mut data = artifact.primary().read_all().map_err(cannot)?;
    match artifact.member(WAL.name) {
        Some(log) if is_sqlite(&data) => apply_log(&mut data, &log.read_all().map_err(cannot)?)?,
        _ => {}
    }
    Ok(data)
}

/// The answer of a probe whose extraction failed: a database that is larger
/// than a probe reads can still hold what the extractor looks for.
pub fn probe_failure(artifact: &Artifact, error: &ExtractError) -> Probe {
    let mut magic = [0; HEADER.len()];
    // The failed read did not use up the budget.
    if budget_exceeded(error)
        && artifact.primary().read_exact_at(0, &mut magic).is_ok()
        && is_sqlite(&magic)
    {
        Probe::maybe("SQLite database larger than the probe reads")
    } else {
        Probe::No
    }
}

/// Notes that the newest rows can be in a log that was not given.
pub fn note_log(artifact: &Artifact, data: &[u8]) {
    const WRITE_AHEAD: Option<&[u8]> = Some(&[2, 2]);
    if is_sqlite(data) && data.get(18..20) == WRITE_AHEAD && artifact.member(WAL.name).is_none() {
        artifact.note_skipped(
            "rows of the `-wal` file, if there is one beside the database; name it with \
             `--companion wal=`",
        );
    }
}

/// Puts the pages of a write-ahead log (file format, section 4) into the
/// database, up to the last transaction that was committed.
fn apply_log(data: &mut Vec<u8>, log: &[u8]) -> Result<(), ExtractError> {
    const HEADER: usize = 32;
    const FRAME: usize = 24;
    if log.is_empty() {
        return Ok(());
    }
    let page_size = Database::new(data)?.page_size;
    let is_log = matches!(read_u32(log, 0), Some(0x377f_0682 | 0x377f_0683))
        && read_u32(log, 8)
            .is_some_and(|size| size as usize == page_size || (size == 1 && page_size == 65536));
    let Some(salts) = log.get(16..24).filter(|_| is_log) else {
        return Err(invalid("not the write-ahead log of this SQLite database"));
    };
    let frames: Vec<&[u8]> = log
        .get(HEADER..)
        .unwrap_or_default()
        .chunks_exact(FRAME + page_size)
        .take_while(|frame| frame[8..16] == *salts)
        .collect();
    let committed = frames
        .iter()
        .rposition(|frame| read_u32(frame, 4) != Some(0))
        .map_or(0, |last| last + 1);
    for frame in &frames[..committed] {
        let page = read_u32(frame, 0).unwrap_or_default() as usize;
        let Some(start) = page.checked_sub(1).map(|index| index * page_size) else {
            continue;
        };
        // A log cannot add more pages than it has frames.
        if start > data.len() + log.len() {
            return Err(invalid("SQLite write-ahead log names a page out of bounds"));
        }
        if data.len() < start + page_size {
            data.resize(start + page_size, 0);
        }
        data[start..start + page_size].copy_from_slice(&frame[FRAME..]);
    }
    Ok(())
}

/// Visits the text columns of the records in every table leaf page, including
/// pages no table uses now.
pub fn for_each_text_row(data: &[u8], mut visit: impl FnMut(&[String])) {
    let Ok(database) = Database::new(data) else {
        return;
    };
    for number in 1..=data.len() / database.page_size {
        let Ok(page) = u32::try_from(number)
            .map_err(drop)
            .and_then(|number| database.page(number).map_err(drop))
        else {
            break;
        };
        if page.kind != LEAF {
            continue;
        }
        // Cells do not overlap, so together they fit in the page. A hostile
        // page lists one cell many times.
        let mut room = 2 * page.data.len();
        let mut seen = HashSet::new();
        for cell in page.cells() {
            if !seen.insert(cell) {
                continue;
            }
            let Ok((payload, _)) = database.leaf_payload(page.data, cell) else {
                continue;
            };
            let Some(left) = room.checked_sub(payload.len().min(database.usable)) else {
                break;
            };
            room = left;
            let row: Vec<String> = parse_record(&payload)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|value| database.text(value.text()?))
                .collect();
            if !row.is_empty() {
                visit(&row);
            }
        }
    }
}

/// One column of a record.
#[derive(Clone, Copy)]
pub enum Value<'a> {
    Null,
    Int(i64),
    Text(&'a [u8]),
    Blob(&'a [u8]),
}

impl<'a> Value<'a> {
    pub fn text(self) -> Option<&'a [u8]> {
        match self {
            Self::Text(value) => Some(value),
            _ => None,
        }
    }

    pub fn blob(self) -> Option<&'a [u8]> {
        match self {
            Self::Blob(value) => Some(value),
            _ => None,
        }
    }

    pub fn int(self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(value),
            _ => None,
        }
    }
}

pub struct Database<'a> {
    data: &'a [u8],
    page_size: usize,
    usable: usize,
    /// Overflow bytes that may still be copied. Each overflow page belongs to
    /// one record; the margin allows for stale records in unused pages.
    overflow: Cell<usize>,
}

struct Page<'a> {
    data: &'a [u8],
    header: usize,
    kind: u8,
}

impl Page<'_> {
    /// Offsets of the cells that lie inside the page.
    fn cells(&self) -> Vec<usize> {
        let count = read_u16(self.data, self.header + 3).unwrap_or_default();
        let pointers = self.header + if self.kind == INTERIOR { 12 } else { 8 };
        (0..usize::from(count))
            .map_while(|index| read_u16(self.data, pointers + index * 2))
            .map(usize::from)
            .filter(|offset| *offset < self.data.len())
            .collect()
    }
}

fn invalid(reason: &str) -> ExtractError {
    ExtractError::Invalid(reason.to_owned())
}

impl<'a> Database<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self, ExtractError> {
        if !is_sqlite(data) {
            return Err(ExtractError::Unsupported(
                "not a SQLite database".to_owned(),
            ));
        }
        let page_size = match read_u16(data, 16) {
            Some(1) => 65536,
            Some(size) if size >= 512 && size.is_power_of_two() => usize::from(size),
            _ => return Err(invalid("invalid SQLite page size")),
        };
        let reserved = usize::from(*data.get(20).unwrap_or(&0));
        let usable = page_size
            .checked_sub(reserved)
            .filter(|usable| *usable >= 480)
            .ok_or_else(|| invalid("invalid SQLite reserved size"))?;
        Ok(Self {
            data,
            page_size,
            usable,
            overflow: Cell::new(data.len().saturating_mul(4)),
        })
    }

    /// Decodes text in the encoding that the header names.
    fn text(&self, text: &[u8]) -> Option<String> {
        let units = |decode: fn([u8; 2]) -> u16| {
            let (units, rest) = text.as_chunks::<2>();
            if !rest.is_empty() {
                return None;
            }
            char::decode_utf16(units.iter().map(|unit| decode(*unit)))
                .collect::<Result<String, _>>()
                .ok()
        };
        match read_u32(self.data, 56) {
            Some(2) => units(u16::from_le_bytes),
            Some(3) => units(u16::from_be_bytes),
            _ => std::str::from_utf8(text).ok().map(str::to_owned),
        }
    }

    fn page_data(&self, number: u32) -> Result<&'a [u8], ExtractError> {
        usize::try_from(number)
            .ok()
            .and_then(|number| number.checked_sub(1)?.checked_mul(self.page_size))
            .and_then(|start| self.data.get(start..))
            .filter(|page| !page.is_empty())
            .map(|page| &page[..page.len().min(self.page_size)])
            .ok_or_else(|| invalid("SQLite page is out of bounds"))
    }

    fn page(&self, number: u32) -> Result<Page<'a>, ExtractError> {
        let data = self.page_data(number)?;
        let header = if number == 1 { 100 } else { 0 };
        let kind = *data
            .get(header)
            .ok_or_else(|| invalid("truncated SQLite page header"))?;
        Ok(Page { data, header, kind })
    }

    /// The payload and row id of a table leaf cell.
    fn leaf_payload(&self, page: &[u8], cell: usize) -> Result<(Vec<u8>, i64), ExtractError> {
        let mut offset = cell;
        let length =
            varint(page, &mut offset).ok_or_else(|| invalid("truncated SQLite payload length"))?;
        let rowid =
            varint(page, &mut offset).ok_or_else(|| invalid("truncated SQLite rowid"))? as i64;
        let length = usize::try_from(length)
            .ok()
            .filter(|length| *length <= self.data.len())
            .ok_or_else(|| invalid("SQLite payload is larger than the file"))?;
        let max_local = self.usable - 35;
        let local = if length <= max_local {
            length
        } else {
            let min_local = (self.usable - 12) * 32 / 255 - 23;
            let local = min_local + (length - min_local) % (self.usable - 4);
            if local <= max_local { local } else { min_local }
        };
        let mut payload = page
            .get(offset..offset + local)
            .ok_or_else(|| invalid("truncated SQLite payload"))?
            .to_vec();
        if local == length {
            return Ok((payload, rowid));
        }
        self.overflow.set(
            self.overflow
                .get()
                .checked_sub(length)
                .ok_or_else(|| invalid("SQLite records share overflow pages"))?,
        );
        let mut next = read_u32(page, offset + local)
            .ok_or_else(|| invalid("missing SQLite overflow page"))?;
        let mut seen = HashSet::new();
        while payload.len() < length {
            if !seen.insert(next) {
                return Err(invalid("SQLite overflow pages form a loop"));
            }
            let page = self.page_data(next)?;
            next = read_u32(page, 0).ok_or_else(|| invalid("truncated SQLite overflow page"))?;
            let take = (length - payload.len()).min(self.usable - 4);
            payload.extend_from_slice(
                page.get(4..4 + take)
                    .ok_or_else(|| invalid("truncated SQLite overflow data"))?,
            );
        }
        Ok((payload, rowid))
    }

    /// Visits the payload and row id of every record of a table, in order.
    pub fn walk_table(
        &self,
        root: u32,
        callback: &mut impl FnMut(&[u8], i64) -> Result<(), ExtractError>,
    ) -> Result<(), ExtractError> {
        let mut seen = HashSet::new();
        let mut pending = vec![root];
        while let Some(number) = pending.pop() {
            if !seen.insert(number) {
                return Err(invalid("SQLite b-tree pages form a loop"));
            }
            let page = self.page(number)?;
            match page.kind {
                LEAF => {
                    for cell in page.cells() {
                        let (payload, rowid) = self.leaf_payload(page.data, cell)?;
                        callback(&payload, rowid)?;
                    }
                }
                INTERIOR => {
                    let right = page.header + 8;
                    let children: Option<Vec<u32>> = page
                        .cells()
                        .into_iter()
                        .chain([right])
                        .map(|offset| read_u32(page.data, offset))
                        .collect();
                    let children = children.ok_or_else(|| invalid("truncated SQLite child"))?;
                    pending.extend(children.into_iter().rev());
                }
                _ => return Err(invalid("unsupported SQLite b-tree page")),
            }
        }
        Ok(())
    }
}

/// Splits a record into its columns.
pub fn parse_record(payload: &[u8]) -> Result<Vec<Value<'_>>, ExtractError> {
    let mut offset = 0;
    let header_len = varint(payload, &mut offset)
        .ok_or_else(|| ExtractError::Invalid("truncated SQLite record header".to_owned()))?
        as usize;
    if header_len > payload.len() || header_len < offset {
        return Err(ExtractError::Invalid(
            "invalid SQLite record header".to_owned(),
        ));
    }
    let mut serials = Vec::new();
    while offset < header_len {
        serials.push(
            varint(payload, &mut offset)
                .ok_or_else(|| ExtractError::Invalid("truncated SQLite serial type".to_owned()))?,
        );
    }
    let mut body = header_len;
    let mut values = Vec::with_capacity(serials.len());
    for serial in serials {
        let (size, value) = match serial {
            0 => (0, Value::Null),
            1..=6 => {
                let size = match serial {
                    1 => 1,
                    2 => 2,
                    3 => 3,
                    4 => 4,
                    5 => 6,
                    _ => 8,
                };
                let bytes = payload
                    .get(body..body + size)
                    .ok_or_else(|| ExtractError::Invalid("truncated SQLite integer".to_owned()))?;
                let mut value = 0i64;
                for byte in bytes {
                    value = (value << 8) | i64::from(*byte);
                }
                let shift = 64 - size * 8;
                (size, Value::Int((value << shift) >> shift))
            }
            7 => {
                let bytes = payload
                    .get(body..body + 8)
                    .ok_or_else(|| ExtractError::Invalid("truncated SQLite float".to_owned()))?;
                (8, Value::Int(i64::from_be_bytes(bytes.try_into().unwrap())))
            }
            8 => (0, Value::Int(0)),
            9 => (0, Value::Int(1)),
            10 | 11 => (0, Value::Null),
            _ => {
                let size = if serial % 2 == 0 {
                    (serial - 12) / 2
                } else {
                    (serial - 13) / 2
                } as usize;
                let bytes = payload
                    .get(body..)
                    .and_then(|rest| rest.get(..size))
                    .ok_or_else(|| ExtractError::Invalid("truncated SQLite value".to_owned()))?;
                let value = if serial % 2 == 0 {
                    Value::Blob(bytes)
                } else {
                    Value::Text(bytes)
                };
                (size, value)
            }
        };
        body += size;
        values.push(value);
    }
    Ok(values)
}

fn varint(data: &[u8], offset: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for index in 0..9 {
        let byte = *data.get(*offset)?;
        *offset += 1;
        if index == 8 {
            return Some(value << 8 | u64::from(byte));
        }
        value = value << 7 | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes(bytes.try_into().ok()?))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(data: &[u8]) -> Vec<Vec<String>> {
        let mut rows = Vec::new();
        for_each_text_row(data, |row| rows.push(row.to_vec()));
        rows
    }

    fn database(text: &str) -> Vec<u8> {
        let mut page = vec![0u8; 512];
        page[..HEADER.len()].copy_from_slice(HEADER);
        page[16..18].copy_from_slice(&512u16.to_be_bytes());
        page[100] = 0x0d;
        page[103..105].copy_from_slice(&1u16.to_be_bytes());
        let mut cell = Vec::new();
        let body = text.as_bytes();
        let payload = (body.len() + 2) as u64;
        cell.extend(varint_encode(payload));
        cell.push(1);
        cell.push(2);
        cell.push((13 + (body.len() as u64) * 2) as u8);
        cell.extend_from_slice(body);
        let offset = 512 - cell.len();
        page[108..110].copy_from_slice(&(offset as u16).to_be_bytes());
        page[offset..].copy_from_slice(&cell);
        page
    }

    fn varint_encode(mut value: u64) -> Vec<u8> {
        let mut out = vec![(value & 0x7f) as u8];
        value >>= 7;
        while value > 0 {
            out.push((value & 0x7f) as u8 | 0x80);
            value >>= 7;
        }
        out.reverse();
        out
    }

    #[test]
    fn reads_text_from_leaf_cells() {
        let page = database("iterations=1000;payload");
        assert_eq!(rows(&page), [["iterations=1000;payload"]]);
    }

    #[test]
    fn ignores_non_sqlite_data() {
        assert!(rows(b"not a database").is_empty());
    }
}
