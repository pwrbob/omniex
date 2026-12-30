//! OpenBSD softraid crypto metadata extraction.

use pgp::crypto::hash::HashAlgorithm;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt};
use crate::types::OpenbsdSoftraid;
use crate::{HashType, HashValue};

pub struct OpenbsdSoftraidExtractor;

/// `SR_MAGIC` in the byte order of the machine that created the volume.
const MAGIC: u64 = 0x4d41_5243_6372_616d;
/// softraid(4) reads its metadata 16 blocks into the partition; a whole
/// disk has it at some later sector boundary.
const META_OFFSET: u64 = 16 * 512;
const META_BYTES: usize = 64 * 512;
const SECTOR: u64 = 512;
const SCAN_CHUNK: usize = 1 << 20;

const INVARIANT_SIZE: usize = 96;
const METADATA_SIZE: usize = 72;
const CHUNK_SIZE: usize = 92;
const OPT_HEADER_SIZE: usize = 24;
const CRYPTO_SIZE: usize = 2456;
/// Before version 5 each optional part was a fixed 2480 bytes with its
/// fields 8 bytes in.
const OLD_OPT_SIZE: usize = 2480;
const OLD_OPT_OFFSET: usize = 8;

const OPT_CRYPTO: u32 = 1;
const MASK_AES_ECB_256: u32 = 1;
const CHECK_HMAC_SHA1: u32 = 1;
const KDF_PBKDF2: u32 = 1;
const KDF_KEYDISK: u32 = 2;
const KDF_BCRYPT: u32 = 3;

struct Block<'a> {
    data: &'a [u8],
    big_endian: bool,
}

impl Block<'_> {
    fn u32(&self, offset: usize) -> u32 {
        let bytes: [u8; 4] = self.data[offset..offset + 4]
            .try_into()
            .expect("four bytes");
        if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    }
}

fn md5(data: &[u8]) -> Result<Vec<u8>, ExtractError> {
    let mut hasher = HashAlgorithm::MD5
        .new_hasher()
        .map_err(|error| ExtractError::Invalid(format!("cannot create MD5: {error}")))?;
    hasher.update(data);
    Ok(hasher.finish())
}

/// Decodes one metadata block as openbsd_softraid2hashcat does: `Ok(None)`
/// where there is no intact softraid metadata, `Err` where there is but no
/// passphrase opens it.
fn decode(data: &[u8]) -> Result<Option<OpenbsdSoftraid>, ExtractError> {
    let Some(magic) = data.get(..8) else {
        return Ok(None);
    };
    let big_endian = if magic == MAGIC.to_le_bytes() {
        false
    } else if magic == MAGIC.to_be_bytes() {
        true
    } else {
        return Ok(None);
    };
    if data.len() < INVARIANT_SIZE + METADATA_SIZE {
        return Ok(None);
    }
    if md5(&data[..INVARIANT_SIZE])? != data[INVARIANT_SIZE..INVARIANT_SIZE + 16] {
        return Ok(None);
    }
    let block = Block { data, big_endian };
    let chunks = block.u32(32) as usize;
    let options = block.u32(40);
    let mut pos =
        (INVARIANT_SIZE + METADATA_SIZE).saturating_add(chunks.saturating_mul(CHUNK_SIZE));
    for _ in 0..options {
        if pos + OPT_HEADER_SIZE > data.len() {
            break;
        }
        let kind = block.u32(pos);
        let length = block.u32(pos + 4) as usize;
        let (body, step) = if length == 0 {
            (pos + OLD_OPT_OFFSET, OLD_OPT_SIZE)
        } else {
            (pos + OPT_HEADER_SIZE, length)
        };
        if kind == OPT_CRYPTO {
            if body + CRYPTO_SIZE > data.len() {
                return Err(ExtractError::Invalid(
                    "softraid CRYPTO metadata runs past the metadata block".to_owned(),
                ));
            }
            return crypto(&block, body).map(Some);
        }
        pos = pos.saturating_add(step);
    }
    Err(ExtractError::Unsupported(
        "softraid metadata, but not of a CRYPTO volume".to_owned(),
    ))
}

/// Reads `sr_meta_crypto`, refusing what no passphrase can open.
fn crypto(block: &Block<'_>, body: usize) -> Result<OpenbsdSoftraid, ExtractError> {
    if block.u32(body + 8) != MASK_AES_ECB_256 {
        return Err(ExtractError::Unsupported(
            "softraid key masking is not AES-256-ECB".to_owned(),
        ));
    }
    if block.u32(body + 2384) != CHECK_HMAC_SHA1 {
        return Err(ExtractError::Unsupported(
            "softraid key check is not HMAC-SHA1".to_owned(),
        ));
    }
    let hint = body + 2128;
    let kdf = block.u32(hint + 4);
    match kdf {
        KDF_PBKDF2 | KDF_BCRYPT => {}
        KDF_KEYDISK => {
            return Err(ExtractError::Unsupported(
                "softraid volume opens with a key disk, not a passphrase".to_owned(),
            ));
        }
        other => {
            return Err(ExtractError::Unsupported(format!(
                "unsupported softraid KDF type {other}"
            )));
        }
    }
    let rounds = block.u32(hint + 8);
    if rounds == 0 {
        return Err(ExtractError::Invalid(
            "softraid KDF hint holds no round count".to_owned(),
        ));
    }
    let data = block.data;
    let mut salt = [0; 128];
    salt.copy_from_slice(&data[hint + 12..hint + 140]);
    let mut checksum = [0; 20];
    checksum.copy_from_slice(&data[body + 2392..body + 2412]);
    Ok(OpenbsdSoftraid {
        iterations: rounds,
        salt,
        masked_keys: data[body + 80..body + 2128].to_vec(),
        checksum,
        kdf: kdf as u8,
    })
}

/// Offsets that may hold metadata: a partition's offset first, then every
/// sector of the file that starts with the magic, in either byte order.
fn candidates(source: &dyn ReadAt) -> Result<Vec<u64>, ExtractError> {
    let mut offsets = vec![META_OFFSET];
    let mut base = 0;
    while base < source.len() {
        let mut chunk = vec![0; SCAN_CHUNK];
        let read = source
            .read_at(base, &mut chunk)
            .map_err(|error| ExtractError::Invalid(format!("cannot scan for softraid: {error}")))?;
        if read == 0 {
            break;
        }
        let mut sector = 0;
        while sector + 8 <= read {
            let magic = &chunk[sector..sector + 8];
            if magic == MAGIC.to_le_bytes() || magic == MAGIC.to_be_bytes() {
                offsets.push(base + sector as u64);
            }
            sector += SECTOR as usize;
        }
        base += read as u64;
    }
    offsets.dedup();
    Ok(offsets)
}

fn volume_at(source: &dyn ReadAt, offset: u64) -> Result<Option<OpenbsdSoftraid>, ExtractError> {
    if offset >= source.len() {
        return Ok(None);
    }
    let len = (source.len() - offset).min(META_BYTES as u64);
    let data = source
        .read_vec(offset, len)
        .map_err(|error| ExtractError::Invalid(format!("cannot read softraid: {error}")))?;
    decode(&data)
}

const NOT_FOUND: &str = "softraid metadata not found";

/// Every CRYPTO volume that a passphrase opens. A disk can hold other
/// softraid metadata too, such as a RAID 1 chunk or a key disk.
fn parse(artifact: &Artifact) -> Result<Vec<OpenbsdSoftraid>, ExtractError> {
    let source = artifact.primary();
    let mut found = Vec::new();
    let mut left_out = Vec::new();
    let mut tried = std::collections::HashSet::new();
    for offset in candidates(source)? {
        if !tried.insert(offset) {
            continue;
        }
        match volume_at(source, offset) {
            Ok(Some(value)) if !found.contains(&value) => found.push(value),
            Ok(_) => {}
            Err(error) => left_out.push(error),
        }
    }
    if found.is_empty() {
        return Err(left_out
            .into_iter()
            .next()
            .unwrap_or_else(|| ExtractError::Unsupported(NOT_FOUND.to_owned())));
    }
    for error in left_out {
        artifact.note_skipped(error.to_string());
    }
    Ok(found)
}

impl Extractor for OpenbsdSoftraidExtractor {
    fn slug(&self) -> &'static str {
        OpenbsdSoftraid::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        const EVIDENCE: &str = "OpenBSD softraid crypto metadata";
        if matches!(volume_at(artifact.primary(), META_OFFSET), Ok(Some(_))) {
            return Probe::yes(EVIDENCE);
        }
        match parse(artifact) {
            Ok(_) => Probe::yes(EVIDENCE),
            Err(ExtractError::Unsupported(reason)) if reason != NOT_FOUND => {
                Probe::unsupported(reason)
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
