//! LUKS version 2 volume header extraction.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use super::luks_v1::{COMPANIONS, payload, probe, read, volumes};
use super::{Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe, ReadAt, found_or};
use crate::types::LuksV2;
use crate::{HashType, HashValue};

pub struct LuksV2Extractor;

const JSON_OFFSET: u64 = 0x1000;
const JSON_SIZE: usize = 32768;

fn number(value: &Value, name: &str) -> Result<u32, ExtractError> {
    let raw = value
        .get(name)
        .ok_or_else(|| ExtractError::Invalid(format!("LUKS v2 header is missing {name}")))?;
    if let Some(number) = raw.as_u64() {
        return u32::try_from(number)
            .map_err(|_| ExtractError::Invalid(format!("LUKS v2 {name} is too large")));
    }
    raw.as_str()
        .and_then(|text| text.parse::<u32>().ok())
        .ok_or_else(|| ExtractError::Invalid(format!("invalid LUKS v2 {name}")))
}

fn string<'a>(value: &'a Value, name: &str) -> Result<&'a str, ExtractError> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| ExtractError::Invalid(format!("LUKS v2 header is missing {name}")))
}

fn object<'a>(value: &'a Value, name: &str) -> Result<&'a Value, ExtractError> {
    value
        .get(name)
        .filter(|value| value.is_object())
        .ok_or_else(|| ExtractError::Invalid(format!("LUKS v2 header is missing {name}")))
}

fn keyslot(
    volume: &dyn ReadAt,
    slot: &Value,
    ciphertext: [u8; 512],
) -> Result<Option<LuksV2>, ExtractError> {
    if slot.get("type").and_then(Value::as_str) == Some("reencrypt") {
        return Ok(None);
    }
    let area = object(slot, "area")?;
    let af = object(slot, "af")?;
    let kdf = object(slot, "kdf")?;

    let key_size = number(slot, "key_size")?;
    if !matches!(key_size, 16 | 32 | 64) {
        return Err(ExtractError::Unsupported(format!(
            "unsupported LUKS v2 key size {key_size}"
        )));
    }
    let stripes = number(af, "stripes")?;
    if stripes == 0 {
        return Err(ExtractError::Invalid(
            "LUKS v2 keyslot stripe count is zero".to_owned(),
        ));
    }
    let af_len = usize::try_from(key_size)
        .ok()
        .and_then(|bytes| bytes.checked_mul(stripes as usize))
        .ok_or_else(|| ExtractError::Invalid("LUKS v2 keyslot is too large".to_owned()))?;
    if !(64_000..=256_000).contains(&af_len) {
        return Err(ExtractError::Unsupported(format!(
            "LUKS v2 keyslot data length {af_len} is unsupported"
        )));
    }
    let offset = u64::from(number(area, "offset")?);
    let data = read(volume, offset, af_len, "LUKS v2 keyslot data")?;

    let encryption = string(area, "encryption")?;
    let (cipher, cipher_mode) = encryption.split_once('-').ok_or_else(|| {
        ExtractError::Invalid(format!("invalid LUKS v2 keyslot encryption {encryption}"))
    })?;
    if cipher != "aes"
        || !matches!(
            cipher_mode,
            "cbc-essiv:sha256" | "cbc-plain" | "cbc-plain64" | "xts-plain" | "xts-plain64"
        )
    {
        return Err(ExtractError::Unsupported(format!(
            "unsupported LUKS v2 keyslot encryption {encryption}"
        )));
    }

    let kdf_type = string(kdf, "type")?;
    if !matches!(kdf_type, "argon2i" | "argon2id") {
        return Err(ExtractError::Unsupported(format!(
            "unsupported LUKS v2 KDF {kdf_type}"
        )));
    }
    let hash = string(af, "hash")?;
    if hash != "sha256" {
        return Err(ExtractError::Unsupported(format!(
            "unsupported LUKS v2 anti-forensic hash {hash}"
        )));
    }
    let salt = STANDARD
        .decode(string(kdf, "salt")?)
        .map_err(|_| ExtractError::Invalid("invalid LUKS v2 base64 salt".to_owned()))?;
    let salt: [u8; 32] = salt
        .try_into()
        .map_err(|_| ExtractError::Invalid("LUKS v2 salt must be 32 bytes".to_owned()))?;

    Ok(Some(LuksV2 {
        kdf: kdf_type.to_owned(),
        hash: hash.to_owned(),
        cipher: cipher.to_owned(),
        cipher_mode: cipher_mode.to_owned(),
        key_bytes: u16::try_from(key_size * 8)
            .map_err(|_| ExtractError::Invalid("LUKS v2 key size is too large".to_owned()))?,
        memory: number(kdf, "memory")?,
        iterations: number(kdf, "time")?,
        parallelism: number(kdf, "cpus")?,
        salt,
        af: data,
        ciphertext,
    }))
}

fn parse(artifact: &Artifact, volume: &dyn ReadAt) -> Result<Vec<LuksV2>, ExtractError> {
    let mut json = read(volume, JSON_OFFSET, JSON_SIZE, "LUKS v2 JSON header")?;
    if let Some(end) = json.iter().position(|byte| *byte == 0) {
        json.truncate(end);
    }
    let header: Value = serde_json::from_slice(&json)
        .map_err(|error| ExtractError::Invalid(format!("invalid LUKS v2 JSON header: {error}")))?;
    let keyslots = object(&header, "keyslots")?;
    let keyslots = keyslots
        .as_object()
        .filter(|slots| !slots.is_empty())
        .ok_or_else(|| ExtractError::Unsupported("no LUKS v2 keyslots".to_owned()))?;
    let segments = object(&header, "segments")?;
    let segment = segments
        .get("0")
        .ok_or_else(|| ExtractError::Invalid("LUKS v2 header is missing segment 0".to_owned()))?;
    let ciphertext = payload(
        artifact,
        volume,
        u64::from(number(segment, "offset")?),
        JSON_OFFSET,
        "LUKS v2 segment",
    )?;

    let mut values = Vec::new();
    let mut left_out = Vec::new();
    for (name, slot) in keyslots {
        match keyslot(volume, slot, ciphertext) {
            Ok(value) => values.extend(value),
            Err(error) => {
                left_out.push(format!("LUKS v2 keyslot {}: {error}", name.escape_debug()))
            }
        }
    }
    found_or(artifact, values, left_out, "no LUKS v2 keyslot")
}

fn extract(artifact: &Artifact) -> Result<Vec<LuksV2>, ExtractError> {
    volumes(artifact, 2, |volume| parse(artifact, volume))
}

impl Extractor for LuksV2Extractor {
    fn slug(&self) -> &'static str {
        LuksV2::SLUG
    }

    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe(&extract(artifact), "LUKS v2 JSON header")
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract(artifact)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
