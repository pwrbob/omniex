//! Telegram Desktop local storage extraction.

use pgp::crypto::hash::HashAlgorithm;

use super::filevault2::Aes;
use super::{Artifact, ExtractError, Extracted, Extractor, Probe, found_or};
use crate::types::Telegram;
use crate::{HashType, HashValue};

pub struct TelegramExtractor;

const MAGIC: &[u8; 4] = b"TDF$";
const SALT_SIZE: usize = 32;
const KEY_SIZE: usize = 288;
/// Everything up to the length of the key.
const RECORD_HEADER: usize = 4 + 4 + 4 + SALT_SIZE + 4;
/// Telegram Desktop 2.1.14, the first version with the SHA-512 key derivation.
const STRONG_KDF_VERSION: u32 = 2_001_014;
const PROBE_WINDOW: u64 = 1 << 20;

/// Reads the record at `offset`, or tells why no tool takes it.
fn record_at(artifact: &Artifact, offset: u64) -> Option<Result<Telegram, &'static str>> {
    if offset + RECORD_HEADER as u64 > artifact.primary().len() {
        return None;
    }
    let mut header = [0; 8];
    artifact.primary().read_exact_at(offset, &mut header).ok()?;
    if &header[..4] != MAGIC {
        return None;
    }

    let app_version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let (version, iterations) = if app_version >= STRONG_KDF_VERSION {
        (2, 100_000)
    } else {
        (1, 4000)
    };

    let mut length = [0; 4];
    artifact
        .primary()
        .read_exact_at(offset + 8, &mut length)
        .ok()?;
    if u32::from_be_bytes(length) as usize != SALT_SIZE {
        return None;
    }
    let mut salt = [0; SALT_SIZE];
    artifact
        .primary()
        .read_exact_at(offset + 12, &mut salt)
        .ok()?;

    artifact
        .primary()
        .read_exact_at(offset + 12 + SALT_SIZE as u64, &mut length)
        .ok()?;
    let key_length = u32::from_be_bytes(length);
    if matches!(key_length, 0 | u32::MAX) && has_new_wraps(artifact, offset) {
        return Some(Err(
            "a Telegram Desktop passcode under Argon2 or scrypt, which no tool reads",
        ));
    }
    if key_length as usize != KEY_SIZE {
        return None;
    }
    let mut key = [0; KEY_SIZE];
    artifact
        .primary()
        .read_exact_at(offset + 16 + SALT_SIZE as u64, &mut key)
        .ok()?;

    let found = Telegram {
        version,
        iterations,
        salt: salt.to_vec(),
        digest: key.to_vec(),
    };
    Some(if without_passcode(version, &salt, &key) {
        Err("a Telegram Desktop profile without a local passcode")
    } else {
        Ok(found)
    })
}

/// Whether a file with an empty key has the trailer of newer versions, which
/// holds the key wrapped under the passcode: after the encrypted account list
/// one more blob that starts with a magic number. The version in the header does
/// not tell (tdesktop, storage_domain.cpp).
fn has_new_wraps(artifact: &Artifact, offset: u64) -> bool {
    const TRAILER_MAGIC: u32 = 0x4b44_3200;
    let source = artifact.primary();
    let number = |at: u64| {
        let bytes = source.read_vec(at, 4).ok()?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    };
    let accounts = offset + 16 + SALT_SIZE as u64;
    let trailer = number(accounts)
        .filter(|length| *length != u32::MAX)
        .map(|length| accounts + 4 + u64::from(length));
    trailer.is_some_and(|trailer| number(trailer + 4) == Some(TRAILER_MAGIC))
}

/// Derives the 136 bytes of a key with a single block-wise PBKDF2, as Telegram
/// does for an empty passcode.
fn empty_key(version: u8, salt: &[u8]) -> Option<Vec<u8>> {
    let (algorithm, block, secret, rounds) = if version == 1 {
        (HashAlgorithm::SHA1, 64, Vec::new(), 4)
    } else {
        let secret = digest(HashAlgorithm::SHA2_512, &[salt, salt])?;
        (HashAlgorithm::SHA2_512, 128, secret, 1)
    };
    let hmac = |message: &[&[u8]]| {
        let pad = |mask: u8| {
            let mut pad = vec![mask; block];
            for (pad, byte) in pad.iter_mut().zip(&secret) {
                *pad ^= byte;
            }
            pad
        };
        let inner = digest(algorithm, &[&[&pad(0x36)[..]], message].concat())?;
        digest(algorithm, &[&pad(0x5c), &inner])
    };
    let mut out = Vec::new();
    for index in 1_u32.. {
        let mut round = hmac(&[salt, &index.to_be_bytes()])?;
        let mut sum = round.clone();
        for _ in 1..rounds {
            round = hmac(&[&round])?;
            for (sum, byte) in sum.iter_mut().zip(&round) {
                *sum ^= byte;
            }
        }
        out.extend(sum);
        if out.len() >= DERIVED_KEY {
            break;
        }
    }
    Some(out)
}

const DERIVED_KEY: usize = 136;

fn digest(algorithm: HashAlgorithm, parts: &[&[u8]]) -> Option<Vec<u8>> {
    let mut hasher = algorithm.new_hasher().ok()?;
    for part in parts {
        hasher.update(part);
    }
    Some(hasher.finish())
}

/// Whether the empty passcode opens the key, as telegram2john.py checks it:
/// AES-256-IGE under a key and vector made from the derived key and the
/// checksum, which is the start of the SHA-1 of the plain text.
fn without_passcode(version: u8, salt: &[u8], data: &[u8; KEY_SIZE]) -> bool {
    let check = || {
        let key = empty_key(version, salt)?;
        let (checksum, encrypted) = data.split_at(16);
        let sha1 = |parts: &[&[u8]]| digest(HashAlgorithm::SHA1, parts);
        let a = sha1(&[checksum, &key[8..40]])?;
        let b = sha1(&[&key[40..56], checksum, &key[56..72]])?;
        let c = sha1(&[&key[72..104], checksum])?;
        let d = sha1(&[checksum, &key[104..136]])?;
        let aes = Aes::new(&[&a[..8], &b[8..20], &c[4..16]].concat())?;
        let vector = [&a[8..20], &b[..8], &c[16..20], &d[..8]].concat();
        let (mut previous, mut plain) = (vector[..16].to_vec(), vector[16..].to_vec());
        let mut out = Vec::with_capacity(encrypted.len());
        for chunk in encrypted.chunks_exact(16) {
            let mut block: [u8; 16] = std::array::from_fn(|index| chunk[index] ^ plain[index]);
            aes.decrypt_block(&mut block);
            plain = block.iter().zip(&previous).map(|(a, b)| a ^ b).collect();
            out.extend(&plain);
            previous = chunk.to_vec();
        }
        Some(sha1(&[&out])?[..16] == *checksum)
    };
    check().unwrap_or(false)
}

fn scan(artifact: &Artifact, window: u64) -> Result<Vec<Telegram>, ExtractError> {
    let len = artifact.primary().len().min(window);
    let mut hashes = Vec::new();
    let mut left_out = Vec::new();
    let mut offsets = Vec::new();
    let mut start = 0;
    let chunk_size = 1024 * 1024;

    while start + 4 <= len {
        let read_len = usize::try_from((len - start).min(chunk_size as u64))
            .map_err(|_| ExtractError::Invalid("artifact is too large".to_owned()))?;
        let mut chunk = vec![0; read_len];
        artifact
            .primary()
            .read_exact_at(start, &mut chunk)
            .map_err(|error| {
                ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
            })?;

        for index in 0..chunk.len().saturating_sub(3) {
            if &chunk[index..index + 4] != MAGIC {
                continue;
            }
            let offset = start + index as u64;
            if offsets.contains(&offset) {
                continue;
            }
            match record_at(artifact, offset) {
                Some(Ok(hash)) => {
                    offsets.push(offset);
                    hashes.push(hash);
                }
                Some(Err(reason)) => left_out.push(reason.to_owned()),
                None => {}
            }
        }

        if start + read_len as u64 >= len {
            break;
        }
        start += (read_len - 3) as u64;
    }

    if hashes.is_empty()
        && let Some(reason) = left_out.first()
    {
        return Err(ExtractError::Unsupported(reason.clone()));
    }
    found_or(
        artifact,
        hashes,
        left_out,
        "no Telegram Desktop local storage record found",
    )
}

impl Extractor for TelegramExtractor {
    fn slug(&self) -> &'static str {
        Telegram::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match scan(artifact, PROBE_WINDOW) {
            Ok(_) => Probe::yes("Telegram Desktop local storage map"),
            Err(ExtractError::Unsupported(reason)) if reason.contains("passcode") => {
                Probe::unsupported(reason)
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(scan(artifact, u64::MAX)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
