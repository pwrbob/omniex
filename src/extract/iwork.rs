//! Apple iWork 2009 and 2013/2014 password verifier extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Iwork;
use crate::{HashType, HashValue};

pub struct IworkExtractor;

const VERIFIER_LENGTH: usize = 104;
/// A ZIP end record and the longest comment behind it.
const END_WINDOW: u64 = 22 + 65_535;
const DIRECTORY_LIMIT: u64 = 16 * 1024 * 1024;

/// iWork stores 100,000, so a count far above it is not a verifier.
const ITERATIONS: std::ops::RangeInclusive<u32> = 1..=100_000_000;

const NO_VERIFIER: &str = "no iWork password verifier found";

fn unreadable(error: impl std::fmt::Display) -> ExtractError {
    ExtractError::Invalid(format!("cannot read iWork file: {error}"))
}

/// Verifiers of the archive's `.iwpv2` members, or the iWork 2009 verifiers in
/// its central directory, with the reasons why others cannot be read.
fn parse(source: &dyn ReadAt) -> Result<(Vec<Iwork>, Vec<ExtractError>), ExtractError> {
    let mut start = [0; 4];
    let head = source.read_at(0, &mut start).map_err(unreadable)?;
    // The verifier file of a document in package form, which is a folder.
    if source.len() == VERIFIER_LENGTH as u64 && start == [2, 0, 1, 0] {
        let data = source.read_all().map_err(unreadable)?;
        return Ok((vec![parse_modern(&data)?], Vec::new()));
    }
    if head < 4 || !start.starts_with(b"PK") {
        return Err(ExtractError::Unsupported("not an iWork ZIP".to_owned()));
    }

    let mut hashes: Vec<Iwork> = Vec::new();
    let mut errors = Vec::new();
    let archive = zip::ZipArchive::new(bounded::SourceReader::new(source));
    if let Ok(mut archive) = archive {
        for index in 0..archive.len() {
            let Ok(entry) = archive.by_index(index) else {
                continue;
            };
            if !entry.name().is_ok_and(|name| name.ends_with(".iwpv2")) {
                continue;
            }
            match bounded::read_limited(entry, VERIFIER_LENGTH as u64, "iWork password verifier")
                .and_then(|data| parse_modern(&data))
            {
                Ok(hash) if hashes.contains(&hash) => {}
                Ok(hash) => hashes.push(hash),
                Err(error) => errors.push(error),
            }
        }
    }
    if hashes.is_empty() && errors.is_empty() {
        hashes = parse_legacy(source)?;
    }
    match errors.first() {
        Some(error) if hashes.is_empty() => Err(error.clone()),
        _ => Ok((hashes, errors)),
    }
}

fn iterations(bytes: &[u8]) -> Result<u32, ExtractError> {
    let count = LittleEndian::read_u32(bytes);
    if !ITERATIONS.contains(&count) {
        return Err(ExtractError::Invalid(format!(
            "iWork password verifier has the iteration count {count}"
        )));
    }
    Ok(count)
}

fn parse_modern(data: &[u8]) -> Result<Iwork, ExtractError> {
    if data.len() != VERIFIER_LENGTH {
        return Err(ExtractError::Invalid(
            "iWork password verifier has the wrong length".to_owned(),
        ));
    }
    let version = LittleEndian::read_u16(&data[0..2]);
    let format = LittleEndian::read_u16(&data[2..4]);
    if version != 2 || format != 1 {
        return Err(ExtractError::Unsupported(format!(
            "unsupported iWork verifier version {version} format {format}"
        )));
    }
    Ok(Iwork {
        hash_version: 1,
        file_version: 2,
        format_version: 1,
        iterations: iterations(&data[4..8])?,
        salt: data[8..24].to_vec(),
        iv: data[24..40].try_into().expect("16-byte IV"),
        data: data[40..104].try_into().expect("64-byte verifier"),
    })
}

/// Reads the verifiers that iWork 2009 keeps in the extra fields of its central
/// directory. The entries use an encryption method the `zip` crate does not
/// know, so the directory is read here.
fn parse_legacy(source: &dyn ReadAt) -> Result<Vec<Iwork>, ExtractError> {
    let tail_start = source.len().saturating_sub(END_WINDOW);
    let tail = source
        .read_vec(tail_start, source.len() - tail_start)
        .map_err(unreadable)?;
    let end = tail
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .ok_or_else(|| ExtractError::Unsupported("no iWork 2009 ZIP end record".to_owned()))?;
    let truncated = |what: &str| ExtractError::Invalid(format!("truncated iWork {what}"));
    let record = tail
        .get(end..end + 20)
        .ok_or_else(|| truncated("ZIP end record"))?;
    let central = u64::from(LittleEndian::read_u32(&record[16..20]));
    let size = (tail_start + end as u64)
        .checked_sub(central)
        .ok_or_else(|| truncated("central directory"))?
        .min(DIRECTORY_LIMIT);
    let data = source.read_vec(central, size).map_err(unreadable)?;

    let mut hashes = Vec::new();
    let mut position = 0;
    while let Some(entry) = data.get(position..position + 46) {
        if !entry.starts_with(b"PK\x01\x02") {
            break;
        }
        let length = |offset: usize| LittleEndian::read_u16(&entry[offset..offset + 2]) as usize;
        let extra = position + 46 + length(28);
        let extra_end = extra + length(30);
        let field = data
            .get(extra..extra_end)
            .ok_or_else(|| truncated("central directory entry"))?;
        position = extra_end + length(32);
        if field.len() < 96 || field[8..12] != [1, 0, 1, 0] {
            continue;
        }
        let verifier = &field[16..96];
        let hash = Iwork {
            hash_version: 2,
            file_version: 1,
            format_version: 1,
            iterations: iterations(&field[12..16])?,
            salt: b"someSalt".to_vec(),
            iv: verifier[..16].try_into().expect("16-byte IV"),
            data: verifier[16..].try_into().expect("64-byte verifier"),
        };
        if !hashes.contains(&hash) {
            hashes.push(hash);
        }
    }
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(NO_VERIFIER.to_owned()));
    }
    Ok(hashes)
}

impl Extractor for IworkExtractor {
    fn slug(&self) -> &'static str {
        Iwork::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact.primary()) {
            Ok((hashes, _)) if hashes.iter().any(|hash| hash.file_version == 1) => {
                Probe::yes("iWork 2009 password verifier")
            }
            Ok(_) => Probe::yes("iWork password verifier"),
            Err(ExtractError::Invalid(reason)) if reason.contains("verifier") => {
                Probe::maybe(reason)
            }
            Err(ExtractError::Unsupported(reason)) if reason.contains("verifier version") => {
                Probe::unsupported(reason)
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (hashes, errors) = parse(artifact.primary())?;
        for error in errors {
            artifact.note_skipped(format!("an iWork password verifier: {error}"));
        }
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
