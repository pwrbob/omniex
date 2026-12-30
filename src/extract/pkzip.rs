//! PKZIP ZipCrypto archive extraction.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use byteorder::{ByteOrder, LittleEndian};

use super::{
    Artifact, ExtractError, Extracted, Extractor, LeftOut, OptionSpec, Probe, ReadAt, bounded,
    budget_exceeded,
};
use crate::types::{Pkzip, PkzipPayload};
use crate::{HashType, HashValue};

pub struct PkzipExtractor;

const LOCAL_HEADER: &[u8] = b"PK\x03\x04";
const CENTRAL_HEADER: &[u8] = b"PK\x01\x02";
const DATA_DESCRIPTOR: &[u8] = b"PK\x07\x08";
const END_OF_CENTRAL: &[u8] = b"PK\x05\x06";
const END_OF_CENTRAL_LENGTH: u64 = 22;
const ZIP64_LOCATOR: &[u8] = b"PK\x06\x07";
const ZIP64_LOCATOR_LENGTH: u64 = 20;
const ZIP64_END_OF_CENTRAL: &[u8] = b"PK\x06\x06";
const ZIP64_END_OF_CENTRAL_LENGTH: u64 = 56;

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_LOCAL_SIZE_UNKNOWN: u16 = 0x0008;
const FLAG_STRONG_ENCRYPTION: u16 = 0x0040;

const AES_METHOD: u16 = 99;
const MAX_CANDIDATES: usize = 8;
const PARTIAL_LENGTH: u64 = 12 + 24;
const MAX_EMBEDDED: u64 = 320 * 1024;
const MAX_CENTRAL_DIRECTORY: u64 = 64 * 1024 * 1024;

const OPTIONS: &[OptionSpec] = &[
    OptionSpec::flag(
        "checksum-only",
        "emit only 2-byte checksum records, like zip2john -c",
    ),
    OptionSpec::flag(
        "full-data",
        "embed the full compressed entry above hashcat's 320 KiB limit",
    ),
    OptionSpec::value(
        "entry",
        "hash only the entry with this name, for archives with several passwords",
    ),
];

struct Entry {
    name: Vec<u8>,
    version: u16,
    cmp_len: u64,
    decomp_len: u64,
    crc: u32,
    offset: u64,
    offex: u64,
    cmptype: u16,
    checksum: String,
}

pub(super) fn at(source: &dyn ReadAt, offset: u64, length: u64) -> io::Result<Vec<u8>> {
    source.read_vec(offset, length)
}

/// Every place of the end-of-central-directory signature that has room for the
/// record, last first. The bytes can also be part of an archive comment.
fn end_records(source: &dyn ReadAt) -> io::Result<Vec<u64>> {
    let length = source.len();
    let tail = length.min(END_OF_CENTRAL_LENGTH + u64::from(u16::MAX));
    let data = source.read_vec(length - tail, tail)?;
    Ok(memchr::memmem::rfind_iter(&data, END_OF_CENTRAL)
        .map(|position| length - tail + position as u64)
        .filter(|position| position + END_OF_CENTRAL_LENGTH <= length)
        .collect())
}

pub(super) struct Directory {
    /// Where the directory starts in the file.
    pub(super) offset: u64,
    size: u64,
    pub(super) entries: u64,
    /// Bytes in front of the archive, such as a self-extracting stub, that
    /// the offsets in the directory do not count.
    pub(super) prefix: u64,
}

/// The zip64 end record and its position, which data in front of the archive
/// moves from the recorded offset to right before the locator.
fn zip64_directory(source: &dyn ReadAt, eocd: u64) -> io::Result<Option<(Directory, u64)>> {
    if eocd < ZIP64_LOCATOR_LENGTH {
        return Ok(None);
    }
    let locator = eocd - ZIP64_LOCATOR_LENGTH;
    let mut header = [0u8; 20];
    source.read_exact_at(locator, &mut header)?;
    if !header.starts_with(ZIP64_LOCATOR) {
        return Ok(None);
    }
    let recorded = LittleEndian::read_u64(&header[8..16]);
    for record in [
        Some(recorded),
        locator.checked_sub(ZIP64_END_OF_CENTRAL_LENGTH),
    ]
    .into_iter()
    .flatten()
    {
        if record >= locator {
            continue;
        }
        let mut end = [0u8; ZIP64_END_OF_CENTRAL_LENGTH as usize];
        source.read_exact_at(record, &mut end)?;
        if end.starts_with(ZIP64_END_OF_CENTRAL) {
            let directory = Directory {
                entries: LittleEndian::read_u64(&end[32..40]),
                size: LittleEndian::read_u64(&end[40..48]),
                offset: LittleEndian::read_u64(&end[48..56]),
                prefix: 0,
            };
            return Ok(Some((directory, record)));
        }
    }
    Ok(None)
}

pub(super) fn central_directory(source: &dyn ReadAt) -> io::Result<Option<Directory>> {
    for eocd in end_records(source)? {
        if let Some(directory) = directory_at(source, eocd)? {
            return Ok(Some(directory));
        }
    }
    Ok(None)
}

fn directory_at(source: &dyn ReadAt, eocd: u64) -> io::Result<Option<Directory>> {
    let mut header = [0u8; END_OF_CENTRAL_LENGTH as usize];
    source.read_exact_at(eocd, &mut header)?;
    let entries = u64::from(LittleEndian::read_u16(&header[10..12]));
    let size = u64::from(LittleEndian::read_u32(&header[12..16]));
    let offset = u64::from(LittleEndian::read_u32(&header[16..20]));

    let plain = Directory {
        offset,
        size,
        entries,
        prefix: 0,
    };
    let (mut directory, end) = if entries == 0xffff || size == 0xffff_ffff || offset == 0xffff_ffff
    {
        zip64_directory(source, eocd)?.unwrap_or((plain, eocd))
    } else {
        (plain, eocd)
    };

    if directory.size > MAX_CENTRAL_DIRECTORY {
        return Ok(None);
    }
    let starts_at = |offset: u64| -> io::Result<bool> {
        if offset.saturating_add(4) > source.len() {
            return Ok(false);
        }
        let mut signature = [0u8; 4];
        source.read_exact_at(offset, &mut signature)?;
        Ok(signature.starts_with(CENTRAL_HEADER))
    };
    if starts_at(directory.offset)? {
        return Ok(Some(directory));
    }
    let Some(moved) = end
        .checked_sub(directory.size)
        .filter(|moved| *moved > directory.offset)
    else {
        return Ok(None);
    };
    if !starts_at(moved)? {
        return Ok(None);
    }
    directory.prefix = moved - directory.offset;
    directory.offset = moved;
    Ok(Some(directory))
}

/// Reads the 64-bit fields of a zip64 extra field, in spec order.
pub(super) fn zip64_extra(
    extra: &[u8],
    decomp_len: &mut u64,
    cmp_len: &mut u64,
    offset: &mut u64,
    disk: &mut u16,
) {
    let mut cursor = 0;
    while cursor + 4 <= extra.len() {
        let id = LittleEndian::read_u16(&extra[cursor..cursor + 2]);
        let size = usize::from(LittleEndian::read_u16(&extra[cursor + 2..cursor + 4]));
        cursor += 4;
        let Some(data) = extra.get(cursor..cursor + size) else {
            return;
        };
        if id == 0x0001 {
            let mut read = 0;
            if *decomp_len == 0xffff_ffff && read + 8 <= data.len() {
                *decomp_len = LittleEndian::read_u64(&data[read..read + 8]);
                read += 8;
            }
            if *cmp_len == 0xffff_ffff && read + 8 <= data.len() {
                *cmp_len = LittleEndian::read_u64(&data[read..read + 8]);
                read += 8;
            }
            if *offset == 0xffff_ffff && read + 8 <= data.len() {
                *offset = LittleEndian::read_u64(&data[read..read + 8]);
                read += 8;
            }
            if *disk == 0xffff && read + 4 <= data.len() {
                *disk = LittleEndian::read_u16(&data[read..read + 2]);
            }
        }
        cursor += size;
    }
}

fn checksum(crc: u32, lastmod_time: u16, local_size_unknown: bool) -> String {
    if local_size_unknown {
        format!("{:02x}{:02x}", lastmod_time >> 8, lastmod_time & 0xff)
    } else {
        format!("{:02x}{:02x}", (crc >> 24) & 0xff, (crc >> 16) & 0xff)
    }
}

/// Whether an entry uses ZipCrypto, and why it cannot be hashed if so. Other
/// extractors read AES entries.
fn zipcrypto(version: u16, flags: u16, cmptype: u16) -> Option<Result<(), &'static str>> {
    if flags & FLAG_ENCRYPTED == 0
        || cmptype == AES_METHOD
        || flags & FLAG_STRONG_ENCRYPTION != 0
        || matches!(version, 51 | 52 | 61..)
    {
        return None;
    }
    Some(if matches!(cmptype, 0 | 8) {
        Ok(())
    } else {
        Err("ZipCrypto entries with a compression other than Deflate")
    })
}

struct RawEntry {
    name: Vec<u8>,
    version: u16,
    cmptype: u16,
    crc: u32,
    cmp_len: u64,
    decomp_len: u64,
    offset: u64,
}

const DAMAGED: &str = "damaged ZipCrypto entries";

fn entry(source: &dyn ReadAt, raw: RawEntry) -> Result<Entry, &'static str> {
    let RawEntry {
        name,
        version,
        cmptype,
        crc,
        cmp_len,
        decomp_len,
        offset,
    } = raw;
    let length = source.len();
    if decomp_len < 4 {
        return Err("ZipCrypto entries of less than four bytes");
    }
    let local = at(source, offset, 30).map_err(|_| DAMAGED)?;
    if !local.starts_with(LOCAL_HEADER) || cmp_len == 0 || cmp_len == 0xffff_ffff {
        return Err(DAMAGED);
    }
    // The check bytes belong to the local header, as zip2john reads them.
    let flags = LittleEndian::read_u16(&local[6..8]);
    let lastmod_time = LittleEndian::read_u16(&local[10..12]);
    let name_len = u64::from(LittleEndian::read_u16(&local[26..28]));
    let extra_len = u64::from(LittleEndian::read_u16(&local[28..30]));
    let offex = 30 + name_len + extra_len;
    if (offset + offex).saturating_add(cmp_len) > length {
        return Err(DAMAGED);
    }
    Ok(Entry {
        name,
        version,
        cmp_len,
        decomp_len,
        crc,
        offset,
        offex,
        cmptype,
        checksum: checksum(crc, lastmod_time, flags & FLAG_LOCAL_SIZE_UNKNOWN != 0),
    })
}

fn central_entries(
    source: &dyn ReadAt,
    directory: &Directory,
    left_out: &mut LeftOut,
) -> io::Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let length = source.len();
    let mut position = directory.offset;
    for _ in 0..directory.entries {
        if position + 46 > length {
            break;
        }
        let header = at(source, position, 46)?;
        if !header.starts_with(CENTRAL_HEADER) {
            break;
        }
        let version = LittleEndian::read_u16(&header[6..8]) & 0xff;
        let flags = LittleEndian::read_u16(&header[8..10]);
        let cmptype = LittleEndian::read_u16(&header[10..12]);
        let crc = LittleEndian::read_u32(&header[16..20]);
        let mut cmp_len = u64::from(LittleEndian::read_u32(&header[20..24]));
        let mut decomp_len = u64::from(LittleEndian::read_u32(&header[24..28]));
        let name_len = u64::from(LittleEndian::read_u16(&header[28..30]));
        let extra_len = u64::from(LittleEndian::read_u16(&header[30..32]));
        let comment_len = u64::from(LittleEndian::read_u16(&header[32..34]));
        let mut disk = LittleEndian::read_u16(&header[34..36]);
        let mut offset = u64::from(LittleEndian::read_u32(&header[42..46]));

        let Ok(name) = at(source, position + 46, name_len) else {
            break;
        };
        position += 46 + name_len + extra_len + comment_len;
        if extra_len > 0 {
            let Ok(extra) = at(source, position - comment_len - extra_len, extra_len) else {
                break;
            };
            zip64_extra(
                &extra,
                &mut decomp_len,
                &mut cmp_len,
                &mut offset,
                &mut disk,
            );
        }

        match zipcrypto(version, flags, cmptype) {
            Some(Ok(())) if disk == 0 => {}
            Some(Ok(())) => {
                left_out.add("ZipCrypto entries on another volume");
                continue;
            }
            Some(Err(reason)) => {
                left_out.add(reason);
                continue;
            }
            None => continue,
        }
        let raw = RawEntry {
            name,
            version,
            cmptype,
            crc,
            cmp_len,
            decomp_len,
            offset: offset.saturating_add(directory.prefix),
        };
        match entry(source, raw) {
            Ok(entry) => entries.push(entry),
            Err(reason) => left_out.add(reason),
        }
    }
    Ok(entries)
}

/// CRC and sizes that a data descriptor gives for the entry before it.
#[derive(Clone, Copy)]
pub(super) struct Descriptor {
    crc: u32,
    pub(super) cmp_len: u64,
    decomp_len: u64,
}

/// Data descriptors by the start of the data they belong to, which their size
/// tells. One pass serves every header of an archive.
pub(super) fn descriptors(source: &dyn ReadAt) -> Result<BTreeMap<u64, Descriptor>, ExtractError> {
    let mut found = BTreeMap::new();
    for position in bounded::find_all(source, DATA_DESCRIPTOR, "ZIP archive")? {
        let available = (source.len() - position).min(24);
        let Ok(data) = at(source, position, available) else {
            continue;
        };
        let mut add = |cmp_len: u64, decomp_len: u64| {
            if let Some(start) = position.checked_sub(cmp_len).filter(|_| cmp_len > 0) {
                found.entry(start).or_insert(Descriptor {
                    crc: LittleEndian::read_u32(&data[4..8]),
                    cmp_len,
                    decomp_len,
                });
            }
        };
        // The compressed size of a zip64 archive has zeros there.
        let is_wide = data.len() == 24 && data[12..16] == [0; 4];
        if data.len() >= 16 && !is_wide {
            add(
                u64::from(LittleEndian::read_u32(&data[8..12])),
                u64::from(LittleEndian::read_u32(&data[12..16])),
            );
        }
        if is_wide {
            add(
                LittleEndian::read_u64(&data[8..16]),
                LittleEndian::read_u64(&data[16..24]),
            );
        }
    }
    Ok(found)
}

fn scanned_entries(
    source: &dyn ReadAt,
    left_out: &mut LeftOut,
) -> Result<Vec<Entry>, ExtractError> {
    let mut entries = Vec::new();
    let mut known = None;
    let mut search = 0;
    while let Some(position) = bounded::find_next(source, search, LOCAL_HEADER, "ZIP archive")? {
        search = position + LOCAL_HEADER.len() as u64;
        let Ok(header) = at(source, position, 30) else {
            break;
        };
        let version = LittleEndian::read_u16(&header[4..6]) & 0xff;
        let flags = LittleEndian::read_u16(&header[6..8]);
        let cmptype = LittleEndian::read_u16(&header[8..10]);
        let mut crc = LittleEndian::read_u32(&header[14..18]);
        let mut cmp_len = u64::from(LittleEndian::read_u32(&header[18..22]));
        let mut decomp_len = u64::from(LittleEndian::read_u32(&header[22..26]));
        let name_len = u64::from(LittleEndian::read_u16(&header[26..28]));
        let extra_len = u64::from(LittleEndian::read_u16(&header[28..30]));
        match zipcrypto(version, flags, cmptype) {
            Some(Ok(())) => {}
            Some(Err(reason)) => {
                left_out.add(reason);
                continue;
            }
            None => continue,
        }
        // An incomplete download can end in any field.
        let (Ok(name), Ok(extra)) = (
            at(source, position + 30, name_len),
            at(source, position + 30 + name_len, extra_len),
        ) else {
            left_out.add(DAMAGED);
            break;
        };
        let (mut ignored, mut disk) = (0u64, 0u16);
        zip64_extra(
            &extra,
            &mut decomp_len,
            &mut cmp_len,
            &mut ignored,
            &mut disk,
        );
        let data_start = position + 30 + name_len + extra_len;
        // The CRC and sizes then follow the data; some programs leave another
        // value in the CRC field.
        if flags & FLAG_LOCAL_SIZE_UNKNOWN != 0 {
            let known = match &known {
                Some(known) => known,
                None => known.insert(descriptors(source)?),
            };
            let Some(descriptor) = known.get(&data_start) else {
                left_out.add(DAMAGED);
                continue;
            };
            (crc, cmp_len, decomp_len) =
                (descriptor.crc, descriptor.cmp_len, descriptor.decomp_len);
        }
        let raw = RawEntry {
            name,
            version,
            cmptype,
            crc,
            cmp_len,
            decomp_len,
            offset: position,
        };
        match entry(source, raw) {
            Ok(entry) => {
                // A signature inside the data is no header.
                search = data_start + entry.cmp_len;
                entries.push(entry);
            }
            Err(reason) => left_out.add(reason),
        }
    }
    Ok(entries)
}

fn read_error(error: &io::Error) -> ExtractError {
    ExtractError::Invalid(format!("cannot read ZIP archive: {error}"))
}

/// The entries of an archive, from its directory or, without one, from its
/// local headers. The probe scans only a file that starts with a header.
fn candidates(
    source: &dyn ReadAt,
    probe: bool,
    left_out: &mut LeftOut,
) -> Result<Vec<Entry>, ExtractError> {
    let directory = central_directory(source).map_err(|error| read_error(&error))?;
    if let Some(directory) = &directory {
        let entries =
            central_entries(source, directory, left_out).map_err(|error| read_error(&error))?;
        if probe || !entries.is_empty() || !left_out.is_empty() {
            return Ok(entries);
        }
    }
    let mut magic = [0u8; 4];
    if probe && (source.read_exact_at(0, &mut magic).is_err() || magic != *LOCAL_HEADER) {
        return Ok(Vec::new());
    }
    scanned_entries(source, left_out)
}

fn partial(source: &dyn ReadAt, entry: &Entry) -> Result<Vec<u8>, ExtractError> {
    at(
        source,
        entry.offset + entry.offex,
        entry.cmp_len.min(PARTIAL_LENGTH),
    )
    .map_err(|error| ExtractError::Invalid(format!("cannot read PKZIP entry: {error}")))
}

fn check_bytes(entries: &[Entry]) -> u8 {
    if entries.iter().any(|entry| entry.version >= 20) {
        1
    } else {
        2
    }
}

fn checksum_field(entry: &Entry) -> String {
    format!(
        "1*0*{:x}*{:x}*{}*",
        entry.cmptype,
        entry.cmp_len.min(PARTIAL_LENGTH),
        entry.checksum
    )
}

fn checksum_payload(source: &dyn ReadAt, entries: &[Entry]) -> Result<String, ExtractError> {
    let mut payload = format!("{:x}*{:x}*", entries.len(), check_bytes(entries));
    for entry in entries {
        payload.push_str(&checksum_field(entry));
        payload.push_str(&crate::format::hex(&partial(source, entry)?));
        payload.push('*');
    }
    Ok(payload)
}

/// Payload text up to and including the data record's header.
fn data_head(source: &dyn ReadAt, entries: &[Entry]) -> Result<String, ExtractError> {
    let mut payload = format!("{:x}*{:x}*", entries.len(), check_bytes(entries));
    for entry in entries.iter().skip(1) {
        payload.push_str(&checksum_field(entry));
        payload.push_str(&crate::format::hex(&partial(source, entry)?));
        payload.push('*');
    }
    let entry = &entries[0];
    payload.push_str(&format!(
        "2*0*{:x}*{:x}*{:x}*{:x}*{:x}*{:x}*{:x}*{}*",
        entry.cmp_len,
        entry.decomp_len,
        entry.crc,
        entry.offset,
        entry.offex,
        entry.cmptype,
        entry.cmp_len,
        entry.checksum
    ));
    Ok(payload)
}

impl Extractor for PkzipExtractor {
    fn slug(&self) -> &'static str {
        Pkzip::SLUG
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let mut left_out = LeftOut::default();
        match candidates(artifact.primary(), true, &mut left_out) {
            Ok(entries) if !entries.is_empty() => Probe::yes("PKZIP ZipCrypto entry"),
            Ok(_) => match left_out.report(artifact, false) {
                Err(reason) => Probe::unsupported(reason.to_string()),
                Ok(()) => Probe::No,
            },
            Err(error) if budget_exceeded(&error) => Probe::maybe(error.to_string()),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let source = artifact.primary();
        let mut left_out = LeftOut::default();
        let mut entries = candidates(source, false, &mut left_out)?;
        left_out.report(artifact, !entries.is_empty())?;
        if entries.is_empty() {
            return Err(ExtractError::Unsupported(
                "no PKZIP ZipCrypto entries found".to_owned(),
            ));
        }
        if let Some(name) = artifact.option("entry") {
            entries.retain(|entry| entry.name == name.as_bytes());
            if entries.is_empty() {
                return Err(ExtractError::Unsupported(
                    "no ZipCrypto entry has the name that `--opt entry=` gives".to_owned(),
                ));
            }
        }
        entries.sort_by_key(|entry| entry.cmp_len);
        entries.truncate(MAX_CANDIDATES);
        if entries.len() > 1 {
            artifact.note_skipped(format!(
                "checking that {} entries share one password, which their joined hash needs; \
                 `--opt entry=NAME` takes one",
                entries.len()
            ));
        }

        let checksum_only = artifact.flag("checksum-only");
        let full_data = artifact.flag("full-data");
        if checksum_only && full_data {
            return Err(ExtractError::Invalid(
                "`checksum-only` and `full-data` cannot be combined".to_owned(),
            ));
        }

        let payload = if checksum_only {
            PkzipPayload::Owned(checksum_payload(source, &entries)?)
        } else {
            let smallest = &entries[0];
            if smallest.cmp_len > MAX_EMBEDDED && !full_data {
                return Err(ExtractError::Unsupported(format!(
                    "smallest encrypted entry is {} bytes, above hashcat's 320 KiB data limit; use `--opt checksum-only` for a data-less hash or `--opt full-data` for John",
                    smallest.cmp_len
                )));
            }
            let head = data_head(source, &entries)?;
            if smallest.cmp_len > MAX_EMBEDDED {
                PkzipPayload::streamed(
                    head,
                    smallest.offset + smallest.offex,
                    smallest.cmp_len,
                    Arc::clone(&artifact.primary_shared()),
                )
            } else {
                let data = at(source, smallest.offset + smallest.offex, smallest.cmp_len).map_err(
                    |error| ExtractError::Invalid(format!("cannot read PKZIP entry: {error}")),
                )?;
                let mut payload = head;
                payload.push_str(&crate::format::hex(&data));
                payload.push('*');
                PkzipPayload::Owned(payload)
            }
        };

        let hash = Pkzip {
            version: "pkzip".to_owned(),
            payload,
        };
        Ok(vec![Box::new(hash) as Box<dyn HashValue>])
    }
}
