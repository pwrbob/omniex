//! MS Office 97-2003 document encryption extraction.

use std::cell::RefCell;
use std::collections::HashSet;

use byteorder::{ByteOrder, LittleEndian};

use super::office::ACCESS_MAGIC;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt};
use crate::types::OldOffice;
use crate::{HashType, HashValue};

pub struct OldOfficeExtractor;

const CFB_SIGNATURE: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const END_OF_CHAIN: u32 = 0xffff_fffe;
const FREE_SECTOR: u32 = 0xffff_ffff;
const PRESENTATION: &str = "PowerPoint Document";
/// How much of a stream is read for its encryption record. In a workbook it
/// follows the first record, in a Word table stream it comes first.
const STREAM_START: u64 = 1 << 20;
const FILEPASS: u16 = 0x2f;

struct DirEntry {
    name: String,
    kind: u8,
    start: u32,
    size: u64,
}

/// Minimal Compound File Binary reader. It reads through `ReadAt`: the
/// header and FAT sector list when opened, FAT entries one sector at a time
/// while following a chain, and the mini stream only when a small stream is
/// read, so a probe of a large document stays within its read budget.
pub(crate) struct Cfb<'a> {
    source: &'a dyn ReadAt,
    sector_size: usize,
    mini_sector_size: usize,
    mini_cutoff: u64,
    fat_sectors: Vec<u32>,
    first_minifat: u32,
    entries: Vec<DirEntry>,
    root_start: u32,
    root_size: u64,
    /// The FAT sector last read, by its index in `fat_sectors`.
    cached: RefCell<Option<(usize, Vec<u8>)>>,
}

fn truncated(what: &str) -> ExtractError {
    ExtractError::Invalid(format!("truncated OLE {what}"))
}

/// The entries directly in the root storage, whose tree starts at the child of
/// the root. Embedded documents have streams of the same names further down.
fn top_level(directory: &[u8]) -> HashSet<usize> {
    const LEFT: usize = 68;
    const RIGHT: usize = 72;
    const CHILD: usize = 76;
    let link = |entry: usize, at: usize| {
        let bytes = directory.get(entry.checked_mul(128)? + at..)?;
        usize::try_from(LittleEndian::read_u32(bytes.get(..4)?)).ok()
    };
    let mut found = HashSet::new();
    let mut pending: Vec<usize> = link(0, CHILD).into_iter().collect();
    while let Some(entry) = pending.pop() {
        if entry < directory.len() / 128 && found.insert(entry) {
            pending.extend(link(entry, LEFT));
            pending.extend(link(entry, RIGHT));
        }
    }
    found
}

impl<'a> Cfb<'a> {
    /// Opens an OLE compound file.
    pub(crate) fn parse(source: &'a dyn ReadAt) -> Result<Self, ExtractError> {
        let Ok(header) = source.read_vec(0, 512) else {
            return Err(ExtractError::Unsupported(
                "not an OLE compound file".to_owned(),
            ));
        };
        if &header[..8] != CFB_SIGNATURE {
            return Err(ExtractError::Unsupported(
                "not an OLE compound file".to_owned(),
            ));
        }
        let sector_shift = LittleEndian::read_u16(&header[0x1e..0x20]);
        let mini_shift = LittleEndian::read_u16(&header[0x20..0x22]);
        if !(7..=12).contains(&sector_shift) || !(4..=sector_shift).contains(&mini_shift) {
            return Err(ExtractError::Invalid(
                "OLE file has invalid sector sizes".to_owned(),
            ));
        }
        let sector_size = 1usize << sector_shift;
        let mini_sector_size = 1usize << mini_shift;
        let num_fat = LittleEndian::read_u32(&header[0x2c..0x30]);
        let first_dir = LittleEndian::read_u32(&header[0x30..0x34]);
        let mini_cutoff = u64::from(LittleEndian::read_u32(&header[0x38..0x3c]));
        let first_minifat = LittleEndian::read_u32(&header[0x3c..0x40]);
        let first_difat = LittleEndian::read_u32(&header[0x44..0x48]);
        let num_difat = LittleEndian::read_u32(&header[0x48..0x4c]);

        let mut fat_sectors: Vec<u32> = (0..109)
            .map(|index| LittleEndian::read_u32(&header[0x4c + index * 4..0x50 + index * 4]))
            .filter(|sector| *sector != FREE_SECTOR)
            .collect();
        let mut difat = first_difat;
        let entries_per_sector = sector_size / 4;
        let file_sectors = usize::try_from(source.len() / sector_size as u64)
            .unwrap_or(usize::MAX)
            .saturating_sub(1);
        let fat_limit = usize::try_from(num_fat)
            .unwrap_or(usize::MAX)
            .min(file_sectors);
        let difat_limit = usize::try_from(num_difat)
            .unwrap_or(usize::MAX)
            .min(file_sectors);
        for _ in 0..difat_limit {
            if difat == FREE_SECTOR || difat == END_OF_CHAIN || fat_sectors.len() >= fat_limit {
                break;
            }
            let bytes = source
                .read_vec(sector_offset(difat, sector_size)?, sector_size as u64)
                .map_err(|_| truncated("DIFAT sector"))?;
            for index in 0..entries_per_sector - 1 {
                let value = LittleEndian::read_u32(&bytes[index * 4..index * 4 + 4]);
                if value != FREE_SECTOR {
                    fat_sectors.push(value);
                }
            }
            difat = LittleEndian::read_u32(&bytes[(entries_per_sector - 1) * 4..]);
        }
        fat_sectors.truncate(fat_limit);

        let mut cfb = Self {
            source,
            sector_size,
            mini_sector_size,
            mini_cutoff,
            fat_sectors,
            first_minifat,
            entries: Vec::new(),
            root_start: END_OF_CHAIN,
            root_size: 0,
            cached: RefCell::new(None),
        };
        let directory = cfb.chain(first_dir, u64::MAX)?;
        let top = top_level(&directory);
        for (index, chunk) in directory.chunks_exact(128).enumerate() {
            let name_len = usize::from(LittleEndian::read_u16(&chunk[64..66]));
            let kind = chunk[66];
            if !(2..=64).contains(&name_len) || kind == 0 {
                continue;
            }
            let name = decode_utf16(&chunk[..name_len - 2]);
            let start = LittleEndian::read_u32(&chunk[116..120]);
            // Version 3 files, with 512-byte sectors, have a 32-bit size; old
            // writers left the upper half undefined.
            let size = if sector_size == 512 {
                u64::from(LittleEndian::read_u32(&chunk[120..124]))
            } else {
                LittleEndian::read_u64(&chunk[120..128])
            };
            if kind == 2 && !top.is_empty() && !top.contains(&index) {
                continue;
            }
            cfb.entries.push(DirEntry {
                name,
                kind,
                start,
                size,
            });
        }
        let root = cfb
            .entries
            .iter()
            .find(|entry| entry.kind == 5)
            .ok_or_else(|| ExtractError::Invalid("OLE file has no root entry".to_owned()))?;
        (cfb.root_start, cfb.root_size) = (root.start, root.size);
        Ok(cfb)
    }

    /// Returns whether a stream with this name exists.
    pub(crate) fn has_stream(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.kind == 2 && entry.name.eq_ignore_ascii_case(name))
    }

    /// Returns the size of a stream, or 0 if there is none.
    fn stream_size(&self, name: &str) -> u64 {
        self.entries
            .iter()
            .find(|entry| entry.kind == 2 && entry.name.eq_ignore_ascii_case(name))
            .map_or(0, |entry| entry.size)
    }

    /// Returns whether a stream whose name starts with `prefix` exists.
    pub(crate) fn has_stream_prefix(&self, prefix: &str) -> bool {
        self.entries.iter().any(|entry| {
            entry.kind == 2
                && entry
                    .name
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        })
    }

    /// Reads a stream by name.
    pub(crate) fn stream(&self, name: &str) -> Option<Vec<u8>> {
        self.stream_prefix(name, u64::MAX)
    }

    /// Reads at most the first `limit` bytes of a stream.
    pub(crate) fn stream_prefix(&self, name: &str, limit: u64) -> Option<Vec<u8>> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.kind == 2 && entry.name.eq_ignore_ascii_case(name))?;
        let wanted = entry.size.min(limit);
        let mut data = if entry.size < self.mini_cutoff {
            let mini_stream = self.chain(self.root_start, self.root_size).ok()?;
            let mini_fat: Vec<u32> = self
                .chain(self.first_minifat, u64::MAX)
                .ok()?
                .chunks_exact(4)
                .map(LittleEndian::read_u32)
                .collect();
            read_chain_at(
                &mini_stream,
                &mini_fat,
                entry.start,
                self.mini_sector_size,
                0,
            )
            .ok()?
        } else {
            self.chain(entry.start, wanted).ok()?
        };
        data.truncate(
            usize::try_from(wanted)
                .unwrap_or(usize::MAX)
                .min(data.len()),
        );
        Some(data)
    }

    fn fat_entry(&self, sector: u32) -> Result<u32, ExtractError> {
        let per_sector = self.sector_size / 4;
        let sector = usize::try_from(sector).unwrap_or(usize::MAX);
        let index = sector / per_sector;
        let fat_sector = *self
            .fat_sectors
            .get(index)
            .ok_or_else(|| ExtractError::Invalid("OLE chain leaves the table".to_owned()))?;
        let mut cached = self.cached.borrow_mut();
        if cached.as_ref().is_none_or(|(at, _)| *at != index) {
            let bytes = self
                .source
                .read_vec(
                    sector_offset(fat_sector, self.sector_size)?,
                    self.sector_size as u64,
                )
                .map_err(|_| truncated("FAT sector"))?;
            *cached = Some((index, bytes));
        }
        let (_, bytes) = cached.as_ref().expect("cached FAT sector");
        let at = (sector % per_sector) * 4;
        Ok(LittleEndian::read_u32(&bytes[at..at + 4]))
    }

    /// Reads a regular-sector chain, stopping once `limit` bytes are read.
    fn chain(&self, start: u32, limit: u64) -> Result<Vec<u8>, ExtractError> {
        if start == FREE_SECTOR || start == END_OF_CHAIN || limit == 0 {
            return Ok(Vec::new());
        }
        let sectors = self.source.len().div_ceil(self.sector_size as u64);
        let mut output = Vec::new();
        let mut sector = start;
        for _ in 0..sectors.max(1) {
            let offset = sector_offset(sector, self.sector_size)?;
            let bytes = self
                .source
                .read_vec(
                    offset,
                    (self.source.len().saturating_sub(offset)).min(self.sector_size as u64),
                )
                .map_err(|_| truncated("sector"))?;
            if bytes.is_empty() {
                return Err(truncated("sector"));
            }
            output.extend_from_slice(&bytes);
            // The file may have lost the end of its last sector.
            output.resize(output.len() + self.sector_size - bytes.len(), 0);
            if output.len() as u64 >= limit {
                return Ok(output);
            }
            let next = self.fat_entry(sector)?;
            if next == END_OF_CHAIN || next == FREE_SECTOR {
                return Ok(output);
            }
            sector = next;
        }
        Err(ExtractError::Invalid(
            "OLE sector chain is cyclic".to_owned(),
        ))
    }
}

fn sector_offset(sector: u32, sector_size: usize) -> Result<u64, ExtractError> {
    (u64::from(sector) + 1)
        .checked_mul(sector_size as u64)
        .ok_or_else(|| ExtractError::Invalid("OLE sector offset overflow".to_owned()))
}

fn read_chain_at(
    data: &[u8],
    table: &[u32],
    start: u32,
    sector_size: usize,
    base: usize,
) -> Result<Vec<u8>, ExtractError> {
    if start == FREE_SECTOR || start == END_OF_CHAIN {
        return Ok(Vec::new());
    }
    let mut output = Vec::new();
    let mut sector = start;
    let sectors = data.len().saturating_sub(base) / sector_size;
    let limit = table.len().min(sectors).max(1);
    for _ in 0..limit {
        let offset = usize::try_from(sector)
            .ok()
            .and_then(|sector| sector.checked_mul(sector_size))
            .and_then(|offset| offset.checked_add(base))
            .ok_or_else(|| ExtractError::Invalid("OLE sector offset overflow".to_owned()))?;
        let bytes = data
            .get(offset..offset + sector_size)
            .ok_or_else(|| ExtractError::Invalid("truncated OLE sector".to_owned()))?;
        output.extend_from_slice(bytes);
        let next = *table
            .get(usize::try_from(sector).unwrap_or(usize::MAX))
            .ok_or_else(|| ExtractError::Invalid("OLE chain leaves the table".to_owned()))?;
        if next == END_OF_CHAIN || next == FREE_SECTOR {
            return Ok(output);
        }
        sector = next;
    }
    Err(ExtractError::Invalid(
        "OLE sector chain is cyclic".to_owned(),
    ))
}

fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks(2)
        .filter(|chunk| chunk.len() == 2)
        .map(LittleEndian::read_u16)
        .collect();
    String::from_utf16_lossy(&units)
}

struct Verifier {
    version: u8,
    salt: [u8; 16],
    verifier: [u8; 16],
    hash: Vec<u8>,
    second_block: Vec<u8>,
}

fn read_verifier(cursor: &mut &[u8], version: u8) -> Result<Verifier, ExtractError> {
    let salt_size = take_u32(cursor)?;
    if salt_size != 16 {
        return Err(ExtractError::Unsupported(format!(
            "unsupported Office salt size {salt_size}"
        )));
    }
    let salt: [u8; 16] = take(cursor, 16)?.try_into().expect("sixteen-byte salt");
    let verifier: [u8; 16] = take(cursor, 16)?.try_into().expect("sixteen-byte verifier");
    let hash_size = take_u32(cursor)? as usize;
    let hash = take(cursor, hash_size)?.to_vec();
    Ok(Verifier {
        version,
        salt,
        verifier,
        hash,
        second_block: Vec::new(),
    })
}

fn take<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], ExtractError> {
    if cursor.len() < len {
        return Err(ExtractError::Invalid(
            "truncated Office encryption header".to_owned(),
        ));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn take_u16(cursor: &mut &[u8]) -> Result<u16, ExtractError> {
    Ok(LittleEndian::read_u16(take(cursor, 2)?))
}

fn take_u32(cursor: &mut &[u8]) -> Result<u32, ExtractError> {
    Ok(LittleEndian::read_u32(take(cursor, 4)?))
}

/// The version in the hash that names an RC4 key size, as office2john.py writes
/// it.
fn key_version(key_size: u32, kind: &str) -> Result<u8, ExtractError> {
    match key_size {
        0 | 40 => Ok(3),
        // John reads type 5, but pads the key as if it had 40 bits. A file of
        // Apache POI with a known password opens with the plain 7 bytes only.
        56 => Err(ExtractError::Unsupported(format!(
            "{kind} encryption with 56-bit RC4, which no tool cracks"
        ))),
        128 | 256 => Ok(4),
        other => Err(ExtractError::Unsupported(format!(
            "unsupported {kind} key size {other}"
        ))),
    }
}

fn cryptoapi_verifier(data: &[u8], kind: &str) -> Result<Verifier, ExtractError> {
    let mut cursor = data;
    let _flags = take_u32(&mut cursor)?;
    let mut header_len = take_u32(&mut cursor)?;
    let _skip_flags = take_u32(&mut cursor)?;
    header_len = header_len.saturating_sub(4);
    let _size_extra = take_u32(&mut cursor)?;
    header_len = header_len.saturating_sub(4);
    let _alg_id = take_u32(&mut cursor)?;
    header_len = header_len.saturating_sub(4);
    let _alg_hash = take_u32(&mut cursor)?;
    header_len = header_len.saturating_sub(4);
    let key_size = take_u32(&mut cursor)?;
    header_len = header_len.saturating_sub(4);
    let _provider = take_u32(&mut cursor)?;
    header_len = header_len.saturating_sub(4);
    let _unused = take_u32(&mut cursor)?;
    header_len = header_len.saturating_sub(4);
    let _unused = take_u32(&mut cursor)?;
    header_len = header_len.saturating_sub(4);
    if kind == "Excel" {
        let _unused = take_u32(&mut cursor)?;
        header_len = header_len.saturating_sub(4);
    }
    let _csp = take(&mut cursor, header_len as usize)?;
    let version = key_version(key_size, kind)?;
    read_verifier(&mut cursor, version)
}

fn word_table(cfb: &Cfb) -> Result<&'static str, ExtractError> {
    let document = cfb
        .stream_prefix("WordDocument", 64)
        .ok_or_else(|| ExtractError::Unsupported("missing WordDocument stream".to_owned()))?;
    let obfuscated = || {
        ExtractError::Unsupported(
            "Word XOR obfuscation is reversible; no password hash to extract".to_owned(),
        )
    };
    // Word 6 and 95 start with dc a5 and know no other protection.
    let old = document.starts_with(&[0xdc, 0xa5]);
    if document.len() < 12 || !(old || document.starts_with(&[0xec, 0xa5])) {
        return Err(ExtractError::Invalid("invalid Word FIB header".to_owned()));
    }
    let flags = document[11];
    let encrypted = flags & 1 != 0;
    if !encrypted {
        return Err(ExtractError::Unsupported(
            "Word document is not encrypted; no password hash to extract".to_owned(),
        ));
    }
    if old || flags & 0x80 != 0 {
        return Err(obfuscated());
    }
    Ok(if flags & 2 != 0 { "1Table" } else { "0Table" })
}

fn word_verifier(cfb: &Cfb) -> Result<Verifier, ExtractError> {
    let table = word_table(cfb)?;
    let stream = cfb
        .stream_prefix(table, STREAM_START)
        .ok_or_else(|| ExtractError::Unsupported(format!("missing {table} stream")))?;
    let mut cursor = stream.as_slice();
    let major = take_u16(&mut cursor)?;
    let minor = take_u16(&mut cursor)?;
    if major == 1 || minor == 1 {
        let salt: [u8; 16] = take(&mut cursor, 16)?
            .try_into()
            .expect("sixteen-byte salt");
        let verifier: [u8; 16] = take(&mut cursor, 16)?
            .try_into()
            .expect("sixteen-byte verifier");
        let hash = take(&mut cursor, 16)?.to_vec();
        return Ok(Verifier {
            version: 1,
            salt,
            verifier,
            hash,
            second_block: Vec::new(),
        });
    }
    if major < 2 || minor != 2 {
        return Err(ExtractError::Unsupported(
            "unsupported Word encryption, likely XOR obfuscation; no password hash to extract"
                .to_owned(),
        ));
    }
    let mut verifier = cryptoapi_verifier(&stream[4..], "Word")?;
    if verifier.version == 3 {
        verifier.second_block = stream.get(512..544).map_or_else(Vec::new, <[u8]>::to_vec);
    }
    Ok(verifier)
}

fn excel_verifier(cfb: &Cfb) -> Result<Verifier, ExtractError> {
    excel_verifier_stream(cfb, "Workbook")
}

fn excel_verifier_stream(cfb: &Cfb, name: &str) -> Result<Verifier, ExtractError> {
    let stream = cfb
        .stream_prefix(name, STREAM_START)
        .ok_or_else(|| ExtractError::Unsupported(format!("missing {name} stream")))?;
    let mut position = 0usize;
    while position + 4 <= stream.len() {
        let kind = LittleEndian::read_u16(&stream[position..position + 2]);
        let length = LittleEndian::read_u16(&stream[position + 2..position + 4]) as usize;
        let start = position + 4;
        let end = start
            .checked_add(length)
            .ok_or_else(|| ExtractError::Invalid("Excel record length overflow".to_owned()))?;
        let Some(data) = stream.get(start..end) else {
            if stream.len() as u64 == STREAM_START {
                break;
            }
            return Err(ExtractError::Invalid(
                "truncated Excel FILEPASS record".to_owned(),
            ));
        };
        position = end;
        if kind != FILEPASS {
            continue;
        }
        if data.len() == 4 {
            return Err(ExtractError::Unsupported(
                "Excel 95 XOR obfuscation is reversible; no password hash to extract".to_owned(),
            ));
        }
        if data.starts_with(&[0, 0]) {
            return Err(ExtractError::Unsupported(
                "Excel XOR obfuscation is reversible; no password hash to extract".to_owned(),
            ));
        }
        if data.starts_with(&[1, 0, 1, 0, 1, 0]) {
            let payload = &data[6..];
            if payload.len() < 48 {
                return Err(ExtractError::Invalid(
                    "truncated Excel RC4 verifier".to_owned(),
                ));
            }
            return Ok(Verifier {
                version: 0,
                salt: payload[..16].try_into().expect("sixteen-byte salt"),
                verifier: payload[16..32].try_into().expect("sixteen-byte verifier"),
                hash: payload[32..48].to_vec(),
                second_block: Vec::new(),
            });
        }
        if data.starts_with(&[1, 0, 2, 0])
            || data.starts_with(&[1, 0, 3, 0])
            || data.starts_with(&[1, 0, 4, 0])
        {
            let mut verifier = cryptoapi_verifier(data.get(6..).unwrap_or_default(), "Excel")?;
            if verifier.version == 3 {
                verifier.second_block =
                    stream.get(1024..1056).map_or_else(Vec::new, <[u8]>::to_vec);
            }
            return Ok(verifier);
        }
    }
    Err(ExtractError::Unsupported(
        "Excel workbook is not encrypted; no password hash to extract".to_owned(),
    ))
}

/// Finds the encryption container of a presentation: the newest UserEditAtom
/// names its persist ID, and the directory of that edit or of an earlier one
/// ([MS-PPT] 2.3.3 to 2.3.5) its offset.
fn encryption_offset(document: &[u8], current_edit: u32) -> Result<u32, ExtractError> {
    let at = |offset: u32| {
        usize::try_from(offset)
            .ok()
            .and_then(|offset| document.get(offset..))
            .ok_or_else(|| {
                ExtractError::Invalid("PowerPoint edit offset is out of range".to_owned())
            })
    };
    let mut session = None;
    let mut edit = current_edit;
    for _ in 0..MAX_EDITS {
        let mut cursor = at(edit)?;
        let header = take(&mut cursor, 8)?;
        let length = LittleEndian::read_u32(&header[4..]);
        if session.is_none() && (length != 32 || LittleEndian::read_u16(&header[2..]) != 0x0ff5) {
            return Err(ExtractError::Unsupported(
                "PowerPoint document is not encrypted; no password hash to extract".to_owned(),
            ));
        }
        let atom = take(&mut cursor, 28)?;
        let earlier = LittleEndian::read_u32(&atom[8..]);
        let directory = LittleEndian::read_u32(&atom[12..]);
        let wanted = match session {
            Some(wanted) => wanted,
            None => take_u32(&mut cursor)?,
        };
        session = Some(wanted);

        let mut cursor = at(directory)?;
        let header = take(&mut cursor, 8)?;
        let length = LittleEndian::read_u32(&header[4..]) as usize;
        let mut entries = &cursor[..length.min(cursor.len())];
        while entries.len() >= 4 {
            let entry = take_u32(&mut entries)?;
            let (first, count) = (entry & 0x000f_ffff, entry >> 20);
            let size = (count as usize * 4).min(entries.len());
            let offsets = take(&mut entries, size)?;
            let index = wanted.checked_sub(first).map(|index| index as usize * 4);
            if let Some(offset) = index.and_then(|index| offsets.get(index..index + 4)) {
                return Ok(LittleEndian::read_u32(offset));
            }
        }
        if earlier == 0 || earlier >= edit {
            break;
        }
        edit = earlier;
    }
    Err(ExtractError::Invalid(
        "PowerPoint encryption container is not in the persist directory".to_owned(),
    ))
}

const MAX_EDITS: usize = 10_000;

fn power_point_verifier(cfb: &Cfb) -> Result<Verifier, ExtractError> {
    let current_user = cfb
        .stream("Current User")
        .ok_or_else(|| ExtractError::Unsupported("missing Current User stream".to_owned()))?;
    if current_user.len() < 20 {
        return Err(ExtractError::Invalid(
            "truncated PowerPoint Current User stream".to_owned(),
        ));
    }
    let current_edit = LittleEndian::read_u32(&current_user[16..20]);
    let document = cfb
        .stream(PRESENTATION)
        .ok_or_else(|| ExtractError::Unsupported("missing PowerPoint Document".to_owned()))?;
    let persist_offset = encryption_offset(&document, current_edit)?;
    let start = persist_offset as usize;
    let mut cursor = document
        .get(start..)
        .ok_or_else(|| ExtractError::Invalid("PowerPoint persist record".to_owned()))?;
    take(&mut cursor, 8)?;
    let major = take_u16(&mut cursor)?;
    let minor = take_u16(&mut cursor)?;
    if major < 2 || minor != 2 {
        return Err(ExtractError::Unsupported(format!(
            "unsupported PowerPoint encryption version {major}.{minor}"
        )));
    }
    let mut header = cursor;
    let _flags = take_u32(&mut header)?;
    let mut header_len = take_u32(&mut header)?;
    let _skip = take_u32(&mut header)?;
    header_len = header_len.saturating_sub(4);
    for _ in 0..3 {
        take_u32(&mut header)?;
        header_len = header_len.saturating_sub(4);
    }
    let key_size = take_u32(&mut header)?;
    header_len = header_len.saturating_sub(4);
    let _provider = take_u32(&mut header)?;
    header_len = header_len.saturating_sub(4);
    let _unused = take_u32(&mut header)?;
    header_len = header_len.saturating_sub(4);
    let _unused = take_u32(&mut header)?;
    header_len = header_len.saturating_sub(4);
    take(&mut header, header_len as usize)?;
    let version = key_version(key_size, "PowerPoint")?;
    let mut verifier = read_verifier(&mut header, version)?;
    if verifier.version == 3 {
        verifier.second_block = document.get(..32).map_or_else(Vec::new, <[u8]>::to_vec);
    }
    Ok(verifier)
}

fn extract_verifier(cfb: &Cfb) -> Result<Verifier, ExtractError> {
    if cfb.has_stream("EncryptionInfo") {
        return Err(ExtractError::Unsupported(
            "this is an encrypted OOXML document".to_owned(),
        ));
    }
    if cfb.has_stream("Workbook") {
        return excel_verifier(cfb);
    }
    if cfb.has_stream("Book") {
        return excel_verifier_stream(cfb, "Book");
    }
    if cfb.has_stream("WordDocument") {
        return word_verifier(cfb);
    }
    if cfb.has_stream(PRESENTATION) {
        return power_point_verifier(cfb);
    }
    Err(ExtractError::Unsupported(
        "no supported Office stream found".to_owned(),
    ))
}

fn hash_from_verifier(verifier: Verifier) -> Result<OldOffice, ExtractError> {
    let expected = match verifier.version {
        0 | 1 => 16,
        3 | 4 => 20,
        other => {
            return Err(ExtractError::Unsupported(format!(
                "unsupported Office version {other}"
            )));
        }
    };
    if verifier.hash.len() != expected {
        return Err(ExtractError::Invalid(
            "Office verifier hash has the wrong length".to_owned(),
        ));
    }
    Ok(OldOffice {
        version: verifier.version,
        salt: verifier.salt,
        verifier: verifier.verifier,
        key: verifier.hash,
        rc4_key: Vec::new(),
        second_block: verifier.second_block,
    })
}

/// Whether the source is an Access database of version 2007 or later.
fn is_access(source: &dyn ReadAt) -> bool {
    let mut magic = [0; 4 + ACCESS_MAGIC.len()];
    source.read_exact_at(0, &mut magic).is_ok() && magic[4..] == *ACCESS_MAGIC
}

/// Finds the RC4 CryptoAPI header of an Access 2007 database, which is no OLE
/// file, by its algorithm identifiers, in the part that office2john.py reads.
fn access_verifier(source: &dyn ReadAt) -> Result<Verifier, ExtractError> {
    const WINDOW: u64 = 40_960;
    const RC4_SHA1: &[u8] = &[0x01, 0x68, 0, 0, 0x04, 0x80, 0, 0];
    /// Version, flags, header size, flags again and extra size.
    const BEFORE: usize = 20;
    let data = source
        .read_vec(0, source.len().min(WINDOW))
        .map_err(|error| ExtractError::Invalid(format!("cannot read Access file: {error}")))?;
    memchr::memmem::find_iter(&data, RC4_SHA1)
        .filter_map(|at| data.get(at.checked_sub(BEFORE)?..))
        .filter(|header| header[2..4] == [2, 0] && header[16..20] == [0; 4])
        .find_map(|header| cryptoapi_verifier(&header[4..], "Access").ok())
        .ok_or_else(|| {
            ExtractError::Unsupported(
                "Access database without RC4 encryption; `office` reads later versions".to_owned(),
            )
        })
}

fn hashes(source: &dyn ReadAt) -> Result<Vec<OldOffice>, ExtractError> {
    if is_access(source) {
        return Ok(vec![hash_from_verifier(access_verifier(source)?)?]);
    }
    let cfb = Cfb::parse(source)?;
    let verifier = extract_verifier(&cfb)?;
    Ok(vec![hash_from_verifier(verifier)?])
}

impl Extractor for OldOfficeExtractor {
    fn slug(&self) -> &'static str {
        OldOffice::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        if is_access(artifact.primary()) {
            return match hashes(artifact.primary()) {
                Ok(_) => Probe::yes("Access 2007 database with RC4 encryption"),
                Err(_) => Probe::No,
            };
        }
        match Cfb::parse(artifact.primary()) {
            Ok(cfb)
                if !cfb.has_stream("EncryptionInfo")
                    && ["Workbook", "Book", "WordDocument", PRESENTATION]
                        .iter()
                        .any(|name| cfb.has_stream(name)) =>
            {
                const EVIDENCE: &str = "OLE compound file with an Office document stream";
                // Only a whole presentation tells, which can be over the budget
                // of a probe.
                if cfb.stream_size(PRESENTATION) > STREAM_START {
                    return Probe::yes(EVIDENCE);
                }
                match extract_verifier(&cfb).and_then(hash_from_verifier) {
                    Ok(_) => Probe::yes(EVIDENCE),
                    Err(ExtractError::Unsupported(reason)) => Probe::unsupported(reason),
                    Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
                }
            }
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let hashes = hashes(artifact.primary())?;
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
