//! LUKS version 1 volume header extraction.

use byteorder::{BigEndian, ByteOrder};

use super::container::{Container, Window};
use super::partitions::partition_offsets;
use super::{
    Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe, ReadAt, budget_exceeded,
    found_or,
};
use crate::types::LuksV1;
use crate::{HashType, HashValue};

pub struct LuksV1Extractor;

const MAGIC: &[u8] = b"LUKS\xba\xbe";
const HEADER_SIZE: usize = 592;
const KEYS_COUNT: usize = 8;
const KEYS_OFFSET: usize = 208;
const KEYS_SLOT_SIZE: usize = 48;
const ENABLED: u32 = 0x00ac_71f3;
const ENABLED_OLD: u32 = 0x0000_cafe;

fn number<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], ExtractError> {
    data.get(offset..offset + N)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| ExtractError::Invalid("truncated LUKS v1 header".to_owned()))
}

fn text(data: &[u8], offset: usize, len: usize) -> Result<String, ExtractError> {
    let raw = data
        .get(offset..offset + len)
        .ok_or_else(|| ExtractError::Invalid("truncated LUKS v1 header".to_owned()))?;
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    String::from_utf8(raw[..end].to_vec())
        .map_err(|_| ExtractError::Invalid("invalid LUKS v1 text field".to_owned()))
}

pub(super) const COMPANIONS: &[CompanionSpec] = &[CompanionSpec::optional(
    "data",
    "encrypted device, when the header is detached",
)];

const DETACHED: &str = "the encrypted data of a detached LUKS header is not in this file; pass it with `--companion data=PATH`";

pub(super) fn read(
    source: &dyn ReadAt,
    offset: u64,
    len: usize,
    what: &str,
) -> Result<Vec<u8>, ExtractError> {
    source
        .read_vec(offset, len as u64)
        .map_err(|error| ExtractError::Invalid(format!("cannot read {what}: {error}")))
}

/// Reads the first encrypted sector, on which the tools check a password. A
/// detached header gives an offset into another device, usually 0.
pub(super) fn payload(
    artifact: &Artifact,
    volume: &dyn ReadAt,
    offset: u64,
    header: u64,
    what: &str,
) -> Result<[u8; 512], ExtractError> {
    let source = match artifact.member("data") {
        Some(data) => data,
        None if offset < header => return Err(ExtractError::Unsupported(DETACHED.to_owned())),
        None => volume,
    };
    let data = read(source, offset, 512, what)?;
    if data.iter().all(|byte| *byte == 0) {
        return Err(ExtractError::Unsupported(format!(
            "{what} is not initialized"
        )));
    }
    data.try_into()
        .map_err(|_| ExtractError::Invalid(format!("truncated {what}")))
}

/// Reads the LUKS volumes of one version at the start of the artifact and of
/// its partitions, looking through virtual disk formats.
pub(super) fn volumes<T>(
    artifact: &Artifact,
    version: u16,
    parse: impl Fn(&dyn ReadAt) -> Result<Vec<T>, ExtractError>,
) -> Result<Vec<T>, ExtractError> {
    let disk = Container::open(artifact)?;
    let mut offsets = vec![0];
    offsets.extend(partition_offsets(&disk));
    offsets.sort_unstable();
    offsets.dedup();

    let mut found = Vec::new();
    let mut left_out = Vec::new();
    let mut magic = false;
    for offset in offsets {
        let mut header = [0; 8];
        if disk.read_exact_at(offset, &mut header).is_err() || !header.starts_with(MAGIC) {
            continue;
        }
        magic = true;
        if BigEndian::read_u16(&header[6..]) != version {
            continue;
        }
        match parse(&Window::new(&disk, offset, disk.len() - offset)) {
            Ok(values) => found.extend(values),
            Err(error) => left_out.push(error.to_string()),
        }
    }
    let none = if magic {
        format!("no LUKS v{version} keyslot found")
    } else {
        "LUKS magic not found".to_owned()
    };
    found_or(artifact, found, left_out, &none)
}

pub(super) fn probe<T>(result: &Result<Vec<T>, ExtractError>, evidence: &str) -> Probe {
    match result {
        Ok(_) => Probe::yes(evidence),
        Err(error) if error.to_string().contains(DETACHED) => Probe::maybe(DETACHED),
        Err(error) if budget_exceeded(error) => Probe::maybe(error.to_string()),
        // With the magic and the version found, the reason follows a colon.
        Err(ExtractError::Unsupported(reason)) if reason.contains(NO_KEYSLOT) => {
            Probe::unsupported(reason.clone())
        }
        Err(_) => Probe::No,
    }
}

const NO_KEYSLOT: &str = "keyslot found: ";

fn parse(artifact: &Artifact, volume: &dyn ReadAt) -> Result<Vec<LuksV1>, ExtractError> {
    let header = read(volume, 0, HEADER_SIZE, "LUKS v1 header")?;

    let hash = text(&header, 72, 32)?;
    let cipher = text(&header, 8, 32)?;
    let cipher_mode = text(&header, 40, 32)?;
    if !matches!(hash.as_str(), "sha1" | "sha256" | "sha512" | "ripemd160") {
        return Err(ExtractError::Unsupported(format!(
            "unsupported LUKS v1 hash {hash}"
        )));
    }
    if !matches!(cipher.as_str(), "aes" | "serpent" | "twofish") {
        return Err(ExtractError::Unsupported(format!(
            "unsupported LUKS v1 cipher {cipher}"
        )));
    }
    if !matches!(
        cipher_mode.as_str(),
        "cbc-essiv:sha256" | "cbc-plain" | "cbc-plain64" | "xts-plain" | "xts-plain64"
    ) {
        return Err(ExtractError::Unsupported(format!(
            "unsupported LUKS v1 cipher mode {cipher_mode}"
        )));
    }

    let payload_offset = u64::from(BigEndian::read_u32(&number::<4>(&header, 104)?));
    let key_bytes = BigEndian::read_u32(&number::<4>(&header, 108)?);
    if !matches!(key_bytes, 16 | 32 | 64) {
        return Err(ExtractError::Unsupported(format!(
            "unsupported LUKS v1 key size {key_bytes}"
        )));
    }
    let ciphertext = payload(
        artifact,
        volume,
        payload_offset * 512,
        HEADER_SIZE as u64,
        "LUKS v1 payload",
    )?;

    let keyslot = |base: usize| -> Result<LuksV1, ExtractError> {
        let iterations = BigEndian::read_u32(&number::<4>(&header, base + 4)?);
        if iterations == 0 {
            return Err(ExtractError::Invalid(
                "LUKS v1 keyslot iteration count is zero".to_owned(),
            ));
        }
        let material_offset = u64::from(BigEndian::read_u32(&number::<4>(&header, base + 40)?));
        let stripes = BigEndian::read_u32(&number::<4>(&header, base + 44)?);
        let af_len = usize::try_from(key_bytes)
            .ok()
            .and_then(|bytes| bytes.checked_mul(stripes as usize))
            .ok_or_else(|| ExtractError::Invalid("LUKS v1 keyslot is too large".to_owned()))?;
        if !(64_000..=256_000).contains(&af_len) {
            return Err(ExtractError::Unsupported(format!(
                "LUKS v1 keyslot data length {af_len} is unsupported"
            )));
        }
        Ok(LuksV1 {
            hash: hash.clone(),
            cipher: cipher.clone(),
            cipher_mode: cipher_mode.clone(),
            key_bytes: u16::try_from(key_bytes * 8)
                .map_err(|_| ExtractError::Invalid("LUKS v1 key size is too large".to_owned()))?,
            iterations,
            salt: number::<32>(&header, base + 8)?,
            af: read(
                volume,
                material_offset * 512,
                af_len,
                "LUKS v1 keyslot data",
            )?,
            ciphertext,
        })
    };
    let mut values = Vec::new();
    let mut left_out = Vec::new();
    for index in 0..KEYS_COUNT {
        let base = KEYS_OFFSET + index * KEYS_SLOT_SIZE;
        let active = BigEndian::read_u32(&number::<4>(&header, base)?);
        if active != ENABLED && active != ENABLED_OLD {
            continue;
        }
        match keyslot(base) {
            Ok(value) => values.push(value),
            Err(error) => left_out.push(format!("LUKS v1 keyslot {index}: {error}")),
        }
    }
    found_or(artifact, values, left_out, "no active LUKS v1 keyslot")
}

fn extract(artifact: &Artifact) -> Result<Vec<LuksV1>, ExtractError> {
    volumes(artifact, 1, |volume| parse(artifact, volume))
}

impl Extractor for LuksV1Extractor {
    fn slug(&self) -> &'static str {
        LuksV1::SLUG
    }

    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe(&extract(artifact), "LUKS v1 header")
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract(artifact)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
