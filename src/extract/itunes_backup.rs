//! iTunes and Finder iOS backup `Manifest.plist` keybag extraction.

use byteorder::{BigEndian, ByteOrder};

use super::plist::{self, Value};
use super::{
    Artifact, ExtractError, Extracted, Extractor, MemorySource, Probe, ReadAt, budget_exceeded,
};
use crate::types::ItunesBackup;
use crate::{HashType, HashValue};

pub struct ItunesBackupExtractor;

const TAG_SALT: &[u8] = b"SALT";
const TAG_ITER: &[u8] = b"ITER";
const TAG_WPKY: &[u8] = b"WPKY";
const TAG_DPIC: &[u8] = b"DPIC";
/// Two windows and the records found in them fit the probe budget.
const PROBE_WINDOW: u64 = 900 * 1024;
/// Largest property list read whole.
const MAX_MANIFEST: u64 = 64 * 1024 * 1024;
/// Bytes before `SALT` that hold the keybag's header records.
const HEADER_WINDOW: u64 = 256;
/// `TYPE` of a backup keybag; 0 is a system and 2 an escrow keybag.
const BACKUP_KEYBAG: u32 = 1;
const TAG_DPSL: &[u8] = b"DPSL";
const PLIST_MAGIC: &[u8] = b"bplist00";
const SCAN_CHUNK: usize = 64 * 1024;
const RECORD_WINDOW: usize = 512;
const MAX_SEARCH: usize = 256;

fn read_prefix(source: &dyn ReadAt, offset: u64, len: usize) -> Result<Vec<u8>, ExtractError> {
    let available = source
        .len()
        .saturating_sub(offset)
        .min(u64::try_from(len).unwrap_or(u64::MAX));
    let mut data = vec![0; usize::try_from(available).unwrap_or(0)];
    source
        .read_exact_at(offset, &mut data)
        .map_err(|error| ExtractError::Invalid(format!("cannot read iTunes backup: {error}")))?;
    Ok(data)
}

fn find_tag(data: &[u8], tag: &[u8], from: usize, limit: usize) -> Option<usize> {
    let end = data.len().min(limit);
    if from >= end {
        return None;
    }
    data[from..end]
        .windows(tag.len())
        .position(|window| window == tag)
        .map(|position| from + position)
}

fn tag_value(data: &[u8], tag: usize, expected: usize) -> Option<&[u8]> {
    let length = BigEndian::read_u32(data.get(tag + 4..tag + 8)?);
    if usize::try_from(length).ok()? != expected {
        return None;
    }
    data.get(tag + 8..tag + 8 + expected)
}

fn parse_record(source: &dyn ReadAt, offset: u64) -> Result<ItunesBackup, ExtractError> {
    let data = read_prefix(source, offset, RECORD_WINDOW)?;
    if data.len() < 8 || &data[..4] != TAG_SALT {
        return Err(ExtractError::Unsupported(
            "not an iTunes backup keybag record".to_owned(),
        ));
    }
    let salt = tag_value(&data, 0, 20)
        .ok_or_else(|| ExtractError::Invalid("iTunes backup SALT is not 20 bytes".to_owned()))?;
    let iter = find_tag(&data, TAG_ITER, 28, MAX_SEARCH)
        .ok_or_else(|| ExtractError::Invalid("iTunes backup ITER is missing".to_owned()))?;
    let iter_value = tag_value(&data, iter, 4)
        .ok_or_else(|| ExtractError::Invalid("iTunes backup ITER is not four bytes".to_owned()))?;
    let iterations = BigEndian::read_u32(iter_value);
    if iterations == 0 {
        return Err(ExtractError::Invalid(
            "iTunes backup iteration count is zero".to_owned(),
        ));
    }
    let wpky = find_tag(&data, TAG_WPKY, iter + 8, iter + 8 + MAX_SEARCH)
        .ok_or_else(|| ExtractError::Invalid("iTunes backup WPKY is missing".to_owned()))?;
    let wrapped_key = tag_value(&data, wpky, 40)
        .ok_or_else(|| ExtractError::Invalid("iTunes backup WPKY is not 40 bytes".to_owned()))?;

    let record_end = find_tag(&data, TAG_SALT, TAG_SALT.len(), data.len()).unwrap_or(data.len());
    let dpic = find_tag(&data, TAG_DPIC, 0, record_end);
    let dpsl = dpic.and_then(|dpic| {
        find_tag(&data, TAG_DPSL, dpic + 8, dpic + 8 + MAX_SEARCH).map(|dpsl| (dpic, dpsl))
    });
    let (second_iterations, second_salt) = match dpsl {
        Some((dpic, dpsl)) => {
            let dpic_value = tag_value(&data, dpic, 4).ok_or_else(|| {
                ExtractError::Invalid("iTunes backup DPIC is not four bytes".to_owned())
            })?;
            let dpic = BigEndian::read_u32(dpic_value);
            let dpsl = tag_value(&data, dpsl, 20).ok_or_else(|| {
                ExtractError::Invalid("iTunes backup DPSL is not 20 bytes".to_owned())
            })?;
            if dpic == 0 {
                return Err(ExtractError::Invalid(
                    "iTunes backup DPIC is zero".to_owned(),
                ));
            }
            (Some(dpic), Some(array(dpsl)?))
        }
        None => (None, None),
    };

    Ok(ItunesBackup {
        wrapped_key: array(wrapped_key)?,
        iterations,
        salt: array(salt)?,
        second_iterations,
        second_salt,
    })
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ExtractError> {
    bytes
        .try_into()
        .map_err(|_| ExtractError::Invalid(format!("an iTunes backup value is not {N} bytes")))
}

fn offsets(source: &dyn ReadAt) -> Result<Vec<u64>, ExtractError> {
    offsets_range(source, 0, source.len())
}

fn offsets_range(source: &dyn ReadAt, from: u64, end: u64) -> Result<Vec<u64>, ExtractError> {
    let overlap = TAG_SALT.len().saturating_sub(1);
    let mut found = Vec::new();
    let mut start = from;
    while start < end {
        let read_len = usize::try_from(end - start)
            .unwrap_or(usize::MAX)
            .min(SCAN_CHUNK);
        let mut chunk = vec![0; read_len];
        let read = source
            .read_at(start, &mut chunk)
            .map_err(|error| ExtractError::Invalid(format!("cannot scan artifact: {error}")))?;
        chunk.truncate(read);
        let mut index = 0;
        while index + TAG_SALT.len() <= chunk.len() {
            let Some(position) = chunk[index..]
                .windows(TAG_SALT.len())
                .position(|window| window == TAG_SALT)
            else {
                break;
            };
            found.push(start + u64::try_from(index + position).unwrap_or(0));
            index += position + TAG_SALT.len();
        }
        if read <= overlap {
            break;
        }
        start += u64::try_from(read - overlap).unwrap_or(1);
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

/// Whether `SALT` at `offset` is a keybag tag, with the 20-byte length a
/// salt carries, rather than the same four bytes inside other data.
fn salt_tag(source: &dyn ReadAt, offset: u64) -> Result<bool, ExtractError> {
    let header = read_prefix(source, offset, 8)?;
    Ok(header.len() == 8 && BigEndian::read_u32(&header[4..]) == 20)
}

/// The keybag's `TYPE`, read from its header records before `SALT`.
fn keybag_type(source: &dyn ReadAt, salt: u64) -> Result<Option<u32>, ExtractError> {
    let from = salt.saturating_sub(HEADER_WINDOW);
    let data = read_prefix(source, from, usize::try_from(salt - from).unwrap_or(0))?;
    let Some(start) = data.windows(4).rposition(|window| window == b"VERS") else {
        return Ok(None);
    };
    let mut records = &data[start..];
    while let Some((header, rest)) = records.split_first_chunk::<8>() {
        let length = usize::try_from(BigEndian::read_u32(&header[4..])).unwrap_or(usize::MAX);
        let Some(value) = rest.get(..length) else {
            break;
        };
        if &header[..4] == b"TYPE" && length == 4 {
            return Ok(Some(BigEndian::read_u32(value)));
        }
        records = &rest[length..];
    }
    Ok(None)
}

const UNENCRYPTED: &str =
    "the iOS backup is not encrypted, so its keybag does not depend on a password";

/// Whether the manifest says that the backup has no password.
fn unencrypted(manifest: &Value) -> bool {
    manifest.get("IsEncrypted").and_then(Value::as_bool) == Some(false)
}

/// Reads the keybag whose `SALT` is at `offset`. `None` is a keybag of another
/// kind, whose keys do not depend on a backup password.
fn backup_record(source: &dyn ReadAt, offset: u64) -> Result<Option<ItunesBackup>, ExtractError> {
    if keybag_type(source, offset)?.is_some_and(|kind| kind != BACKUP_KEYBAG) {
        return Ok(None);
    }
    parse_record(source, offset).map(Some)
}

/// The keybags of a manifest in XML form, which holds them as base64.
fn xml_records(data: &[u8]) -> Result<Vec<ItunesBackup>, ExtractError> {
    let manifest = plist::parse(data)?;
    if unencrypted(&manifest) {
        return Err(ExtractError::Unsupported(UNENCRYPTED.to_owned()));
    }
    let keybag = manifest
        .get("BackupKeyBag")
        .and_then(Value::as_data)
        .ok_or_else(|| ExtractError::Unsupported("not an iTunes backup".to_owned()))?;
    let source = MemorySource::new(keybag.to_vec());
    let mut records = Vec::new();
    for offset in offsets(&source)? {
        if salt_tag(&source, offset)? {
            records.extend(backup_record(&source, offset)?);
        }
    }
    if records.is_empty() {
        return Err(no_record());
    }
    Ok(records)
}

fn no_record() -> ExtractError {
    ExtractError::Unsupported("no iTunes backup keybag record".to_owned())
}

/// Reads a manifest small enough to hold, in one of the property list forms.
fn manifest(source: &dyn ReadAt) -> Option<Vec<u8>> {
    let start = read_prefix(source, 0, 1024).ok()?;
    if !plist::is_plist(&start) || source.len() > MAX_MANIFEST {
        return None;
    }
    source.read_all().ok()
}

fn has_plist_magic(source: &dyn ReadAt) -> bool {
    let mut magic = [0; 8];
    source.read_exact_at(0, &mut magic).is_ok() && magic == PLIST_MAGIC
}

fn probe_ranges(length: u64) -> Vec<(u64, u64)> {
    if length <= 2 * PROBE_WINDOW {
        vec![(0, length)]
    } else {
        vec![(0, PROBE_WINDOW), (length - PROBE_WINDOW, length)]
    }
}

fn probe(source: &dyn ReadAt) -> Result<Probe, ExtractError> {
    if plist::is_xml(&read_prefix(source, 0, 1024)?) {
        let Some(data) = manifest(source) else {
            return Ok(Probe::No);
        };
        return Ok(match xml_records(&data) {
            Ok(_) => Probe::yes("iTunes backup XML plist keybag"),
            Err(ExtractError::Unsupported(reason)) if reason == UNENCRYPTED => {
                Probe::unsupported(reason)
            }
            Err(_) => Probe::No,
        });
    }
    let mut found = Vec::new();
    for (from, end) in probe_ranges(source.len()) {
        found.append(&mut offsets_range(source, from, end)?);
    }
    let mut tagged = false;
    let mut readable = false;
    for offset in found {
        if !salt_tag(source, offset)?
            || keybag_type(source, offset)?.is_some_and(|kind| kind != BACKUP_KEYBAG)
        {
            continue;
        }
        tagged = true;
        if parse_record(source, offset).is_ok() {
            readable = true;
            break;
        }
    }
    Ok(if !tagged {
        Probe::No
    } else if !has_plist_magic(source) {
        Probe::maybe("iTunes backup keybag records are present without a bplist header")
    } else if readable {
        Probe::yes("iTunes backup binary plist keybag")
    } else {
        Probe::No
    })
}

impl Extractor for ItunesBackupExtractor {
    fn slug(&self) -> &'static str {
        ItunesBackup::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let source = artifact.primary();
        let result = match probe(source) {
            Ok(result) => result,
            Err(error) if budget_exceeded(&error) && has_plist_magic(source) => {
                Probe::maybe("the iOS keybag lies beyond the part the probe reads")
            }
            Err(_) => Probe::No,
        };
        // The flag needs a second look at the file, so it is checked last and
        // left to the extraction when the file is too large to read twice.
        if matches!(result, Probe::Yes(_))
            && source.len() <= PROBE_WINDOW / 2
            && manifest(source)
                .and_then(|data| plist::parse(&data).ok())
                .is_some_and(|manifest| unencrypted(&manifest))
        {
            return Probe::unsupported(UNENCRYPTED);
        }
        result
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let source = artifact.primary();
        if let Some(data) = manifest(source) {
            if plist::is_xml(&data) {
                return Ok(xml_records(&data)?
                    .into_iter()
                    .map(|value| Box::new(value) as Box<dyn HashValue>)
                    .collect());
            }
            if plist::parse(&data).is_ok_and(|manifest| unencrypted(&manifest)) {
                return Err(ExtractError::Unsupported(UNENCRYPTED.to_owned()));
            }
        }
        let found = offsets(source)?;
        if found.is_empty() {
            return Err(ExtractError::Unsupported("not an iTunes backup".to_owned()));
        }
        let mut hashes = Vec::new();
        let mut errors = Vec::new();
        for offset in found {
            if !salt_tag(source, offset)? {
                continue;
            }
            match backup_record(source, offset) {
                Ok(Some(value)) => hashes.push(Box::new(value) as Box<dyn HashValue>),
                Ok(None) => {}
                Err(error) => errors.push(error),
            }
        }
        if hashes.is_empty() {
            return Err(errors.into_iter().next().unwrap_or_else(no_record));
        }
        for error in errors {
            artifact.note_skipped(format!("an iOS backup keybag: {error}"));
        }
        Ok(hashes)
    }
}
