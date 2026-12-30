//! Minimal read-only access to SQLite databases: records of a table b-tree,
//! and the text values of every table leaf page, with payloads that continue
//! on overflow pages.
//!
//! Pages are read when they are needed, so that the size of a database does not
//! matter. Databases come from anywhere, so no page is followed twice and no
//! more data is copied than a database of that size can hold.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io;

use super::{Artifact, CompanionSpec, ExtractError, Probe, ReadAt, budget_exceeded};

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

/// Whether the artifact is a SQLite database.
pub fn is_database(artifact: &Artifact) -> Result<bool, ExtractError> {
    let mut magic = [0; HEADER.len()];
    let source = artifact.primary();
    if source.len() < magic.len() as u64 {
        return Ok(false);
    }
    source
        .read_exact_at(0, &mut magic)
        .map_err(|error| cannot_read(&error))?;
    Ok(is_sqlite(&magic))
}

/// The answer of a probe whose extraction failed: a database that is larger
/// than a probe reads can still hold what the extractor looks for.
pub fn probe_failure(artifact: &Artifact, error: &ExtractError) -> Probe {
    // Only the pages of a database use up the budget, so that its signature
    // cannot be read again.
    let is_database = || match is_database(artifact) {
        Ok(found) => found,
        Err(error) => budget_exceeded(&error),
    };
    if budget_exceeded(error) && is_database() {
        Probe::maybe("SQLite database larger than the probe reads")
    } else {
        Probe::No
    }
}

/// Notes that the newest rows can be in a log that was not given.
pub fn note_log(artifact: &Artifact, database: &Database<'_>) {
    if database.write_ahead && artifact.member(WAL.name).is_none() {
        artifact.note_skipped(
            "rows of the `-wal` file, if there is one beside the database; name it with \
             `--companion wal=`",
        );
    }
}

/// The pages of a write-ahead log (file format, section 4) up to the last
/// transaction that was committed, which replace those of the database.
struct Log<'a> {
    source: &'a dyn ReadAt,
    /// Offset in the log of the newest version of each page.
    pages: HashMap<u32, u64>,
}

impl<'a> Log<'a> {
    fn open(source: &'a dyn ReadAt, page_size: usize) -> Result<Self, ExtractError> {
        const HEADER: usize = 32;
        const FRAME: usize = 24;
        let mut log = Self {
            source,
            pages: HashMap::new(),
        };
        if source.is_empty() {
            return Ok(log);
        }
        let not_a_log = || invalid("not the write-ahead log of this SQLite database");
        if source.len() < HEADER as u64 {
            return Err(not_a_log());
        }
        let mut header = [0; HEADER];
        source
            .read_exact_at(0, &mut header)
            .map_err(|error| cannot_read(&error))?;
        let is_log = matches!(read_u32(&header, 0), Some(0x377f_0682 | 0x377f_0683))
            && read_u32(&header, 8).is_some_and(|size| {
                size as usize == page_size || (size == 1 && page_size == 65536)
            });
        if !is_log {
            return Err(not_a_log());
        }
        let step = (FRAME + page_size) as u64;
        let mut offset = HEADER as u64;
        let mut transaction = Vec::new();
        while offset + step <= source.len() {
            let mut frame = [0; FRAME];
            source
                .read_exact_at(offset, &mut frame)
                .map_err(|error| cannot_read(&error))?;
            if frame[8..16] != header[16..24] {
                break;
            }
            let page = read_u32(&frame, 0).unwrap_or_default();
            transaction.push((page, offset + FRAME as u64));
            if read_u32(&frame, 4) != Some(0) {
                log.pages.extend(transaction.drain(..));
            }
            offset += step;
        }
        log.pages.remove(&0);
        Ok(log)
    }
}

/// Visits the text columns of the records in every table leaf page, including
/// pages no table uses now.
pub fn for_each_text_row(
    database: &Database<'_>,
    mut visit: impl FnMut(&[String]),
) -> Result<(), ExtractError> {
    let pages = database.len / database.page_size as u64;
    for number in 1..=u32::try_from(pages).unwrap_or(u32::MAX) {
        let page = database.page(number)?;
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
            let payload = match database.leaf_payload(&page.data, cell) {
                Ok((payload, _)) => payload,
                Err(error) if budget_exceeded(&error) => return Err(error),
                Err(_) => continue,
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
    Ok(())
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
    source: &'a dyn ReadAt,
    log: Option<Log<'a>>,
    /// Size of the database with the pages that the log adds.
    len: u64,
    page_size: usize,
    usable: usize,
    /// The text encoding that the header names.
    encoding: Option<u32>,
    write_ahead: bool,
    /// Overflow bytes that may still be copied. Each overflow page belongs to
    /// one record; the margin allows for stale records in unused pages.
    overflow: Cell<u64>,
}

struct Page {
    data: Vec<u8>,
    header: usize,
    kind: u8,
}

impl Page {
    /// Offsets of the cells that lie inside the page.
    fn cells(&self) -> Vec<usize> {
        let count = read_u16(&self.data, self.header + 3).unwrap_or_default();
        let pointers = self.header + if self.kind == INTERIOR { 12 } else { 8 };
        (0..usize::from(count))
            .map_while(|index| read_u16(&self.data, pointers + index * 2))
            .map(usize::from)
            .filter(|offset| *offset < self.data.len())
            .collect()
    }
}

fn invalid(reason: &str) -> ExtractError {
    ExtractError::Invalid(reason.to_owned())
}

fn cannot_read(error: &io::Error) -> ExtractError {
    ExtractError::Invalid(format!("cannot read SQLite database: {error}"))
}

impl<'a> Database<'a> {
    /// Opens a database together with its write-ahead log, if one is given.
    pub fn open(artifact: &'a Artifact) -> Result<Self, ExtractError> {
        if !is_database(artifact)? {
            return Err(ExtractError::Unsupported(
                "not a SQLite database".to_owned(),
            ));
        }
        let mut database = Self::new(artifact.primary())?;
        if let Some(log) = artifact.member(WAL.name) {
            let log = Log::open(log, database.page_size)?;
            let page_size = database.page_size as u64;
            let last = log.pages.keys().max().copied().unwrap_or_default();
            // A log cannot add more pages than it has frames.
            let start = u64::from(last).saturating_sub(1) * page_size;
            if start > database.len.saturating_add(log.source.len()) {
                return Err(invalid("SQLite write-ahead log names a page out of bounds"));
            }
            database.len = database.len.max(u64::from(last) * page_size);
            database.log = Some(log);
            let header = database.page_data(1)?;
            database.read_header(&header)?;
        }
        Ok(database)
    }

    fn new(source: &'a dyn ReadAt) -> Result<Self, ExtractError> {
        const HEADER_LENGTH: u64 = 100;
        let header = source
            .read_vec(0, source.len().min(HEADER_LENGTH))
            .map_err(|error| cannot_read(&error))?;
        let mut database = Self {
            source,
            log: None,
            len: source.len(),
            page_size: 0,
            usable: 0,
            encoding: None,
            write_ahead: false,
            overflow: Cell::new(0),
        };
        database.read_header(&header)?;
        Ok(database)
    }

    fn read_header(&mut self, header: &[u8]) -> Result<(), ExtractError> {
        const WRITE_AHEAD: Option<&[u8]> = Some(&[2, 2]);
        self.page_size = match read_u16(header, 16) {
            Some(1) => 65536,
            Some(size) if size >= 512 && size.is_power_of_two() => usize::from(size),
            _ => return Err(invalid("invalid SQLite page size")),
        };
        let reserved = usize::from(*header.get(20).unwrap_or(&0));
        self.usable = self
            .page_size
            .checked_sub(reserved)
            .filter(|usable| *usable >= 480)
            .ok_or_else(|| invalid("invalid SQLite reserved size"))?;
        self.encoding = read_u32(header, 56);
        self.write_ahead = header.get(18..20) == WRITE_AHEAD;
        self.overflow = Cell::new(self.len.saturating_mul(4));
        Ok(())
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
        match self.encoding {
            Some(2) => units(u16::from_le_bytes),
            Some(3) => units(u16::from_be_bytes),
            _ => std::str::from_utf8(text).ok().map(str::to_owned),
        }
    }

    /// The bytes of a page, fewer when the file ends in it.
    fn page_data(&self, number: u32) -> Result<Vec<u8>, ExtractError> {
        let page_size = self.page_size as u64;
        let start = u64::from(number)
            .checked_sub(1)
            .map(|index| index * page_size)
            .filter(|start| *start < self.len)
            .ok_or_else(|| invalid("SQLite page is out of bounds"))?;
        let logged = self
            .log
            .as_ref()
            .and_then(|log| Some((log.source, *log.pages.get(&number)?, page_size)));
        let (source, offset, length) = match logged {
            Some(place) => place,
            // The log can add pages after one that it does not hold.
            None if start >= self.source.len() => return Ok(vec![0; self.page_size]),
            None => (
                self.source,
                start,
                (self.source.len() - start).min(page_size),
            ),
        };
        source
            .read_vec(offset, length)
            .map_err(|error| cannot_read(&error))
    }

    fn page(&self, number: u32) -> Result<Page, ExtractError> {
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
            .filter(|length| *length as u64 <= self.len)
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
                .checked_sub(length as u64)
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
            next = read_u32(&page, 0).ok_or_else(|| invalid("truncated SQLite overflow page"))?;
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
                        let (payload, rowid) = self.leaf_payload(&page.data, cell)?;
                        callback(&payload, rowid)?;
                    }
                }
                INTERIOR => {
                    let right = page.header + 8;
                    let children: Option<Vec<u32>> = page
                        .cells()
                        .into_iter()
                        .chain([right])
                        .map(|offset| read_u32(&page.data, offset))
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
        let artifact = Artifact::from_bytes("test", data.to_vec());
        if let Ok(database) = Database::open(&artifact) {
            for_each_text_row(&database, |row| rows.push(row.to_vec())).unwrap();
        }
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
