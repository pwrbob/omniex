//! Cardano legacy secret key (`secret.key`) extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe};
use crate::types::CardanoByron;
use crate::{HashType, HashValue};

pub struct CardanoByronExtractor;

/// Secret key, public key and chain code: 64 + 32 + 32 bytes.
const ESK_LEN: usize = 128;
/// Deepest nesting read; a key file has less than ten levels.
const MAX_DEPTH: usize = 64;

enum Cbor {
    Bytes(Vec<u8>),
    Array(Vec<Cbor>),
    Other,
}

fn length(data: &[u8], additional: u8) -> Result<(usize, &[u8]), ExtractError> {
    let (value, rest) = match additional {
        0..=23 => (u64::from(additional), data),
        24 => {
            let value = *data
                .first()
                .ok_or_else(|| ExtractError::Invalid("truncated Cardano CBOR".to_owned()))?;
            (u64::from(value), &data[1..])
        }
        25 => {
            let bytes = data
                .get(..2)
                .ok_or_else(|| ExtractError::Invalid("truncated Cardano CBOR".to_owned()))?;
            (
                u64::from(u16::from_be_bytes([bytes[0], bytes[1]])),
                &data[2..],
            )
        }
        26 => {
            let bytes = data
                .get(..4)
                .ok_or_else(|| ExtractError::Invalid("truncated Cardano CBOR".to_owned()))?;
            (
                u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                &data[4..],
            )
        }
        27 => {
            let bytes = data
                .get(..8)
                .ok_or_else(|| ExtractError::Invalid("truncated Cardano CBOR".to_owned()))?;
            (
                u64::from_be_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]),
                &data[8..],
            )
        }
        _ => {
            return Err(ExtractError::Invalid(
                "unsupported Cardano CBOR length".to_owned(),
            ));
        }
    };
    let value = usize::try_from(value)
        .map_err(|_| ExtractError::Invalid("Cardano CBOR length is too large".to_owned()))?;
    Ok((value, rest))
}

fn value(data: &[u8], depth: usize) -> Result<(Cbor, &[u8]), ExtractError> {
    if depth > MAX_DEPTH {
        return Err(ExtractError::Invalid(
            "Cardano CBOR is nested too deeply".to_owned(),
        ));
    }
    let depth = depth + 1;
    let (&initial, rest) = data
        .split_first()
        .ok_or_else(|| ExtractError::Invalid("truncated Cardano CBOR".to_owned()))?;
    if initial == 0xff {
        return Err(ExtractError::Invalid(
            "unexpected Cardano CBOR break".to_owned(),
        ));
    }
    let major = initial >> 5;
    let additional = initial & 0x1f;
    match major {
        0 | 1 => {
            let (_, rest) = length(rest, additional)?;
            Ok((Cbor::Other, rest))
        }
        2 | 3 if additional == 31 => {
            let mut bytes = Vec::new();
            let mut rest = rest;
            loop {
                if rest.first() == Some(&0xff) {
                    return Ok((Cbor::Bytes(bytes), &rest[1..]));
                }
                let (item, next) = value(rest, depth)?;
                let Cbor::Bytes(chunk) = item else {
                    return Err(ExtractError::Invalid(
                        "invalid Cardano CBOR indefinite string".to_owned(),
                    ));
                };
                bytes.extend_from_slice(&chunk);
                rest = next;
            }
        }
        2 | 3 => {
            let (length, rest) = length(rest, additional)?;
            let bytes = rest
                .get(..length)
                .ok_or_else(|| ExtractError::Invalid("truncated Cardano CBOR".to_owned()))?;
            Ok((Cbor::Bytes(bytes.to_vec()), &rest[length..]))
        }
        4 if additional == 31 => {
            let mut items = Vec::new();
            let mut rest = rest;
            loop {
                if rest.first() == Some(&0xff) {
                    return Ok((Cbor::Array(items), &rest[1..]));
                }
                let (item, next) = value(rest, depth)?;
                items.push(item);
                rest = next;
            }
        }
        4 => {
            let (count, mut rest) = length(rest, additional)?;
            let mut items = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                let (item, next) = value(rest, depth)?;
                items.push(item);
                rest = next;
            }
            Ok((Cbor::Array(items), rest))
        }
        5 if additional == 31 => {
            let mut rest = rest;
            loop {
                if rest.first() == Some(&0xff) {
                    return Ok((Cbor::Other, &rest[1..]));
                }
                let (_, next) = value(rest, depth)?;
                let (_, next) = value(next, depth)?;
                rest = next;
            }
        }
        5 => {
            let (count, mut rest) = length(rest, additional)?;
            let pairs = count
                .checked_mul(2)
                .ok_or_else(|| ExtractError::Invalid("Cardano CBOR map is too large".to_owned()))?;
            for _ in 0..pairs {
                let (_, next) = value(rest, depth)?;
                rest = next;
            }
            Ok((Cbor::Other, rest))
        }
        6 => {
            let (_, rest) = length(rest, additional)?;
            value(rest, depth)
        }
        7 => {
            let (_, rest) = length(rest, additional)?;
            Ok((Cbor::Other, rest))
        }
        _ => unreachable!(),
    }
}

/// Whether an array is an encrypted key: the key itself and the hash of its
/// passphrase.
fn encrypted_key(item: &Cbor) -> Option<&[u8]> {
    match item {
        Cbor::Array(key) => match key.first() {
            Some(Cbor::Bytes(bytes)) => Some(bytes),
            _ => None,
        },
        _ => None,
    }
}

fn parse(artifact: &Artifact) -> Result<Vec<CardanoByron>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let (root, rest) = value(&data, 0)?;
    if !rest.is_empty() {
        return Err(ExtractError::Invalid(
            "trailing Cardano CBOR data".to_owned(),
        ));
    }
    let Cbor::Array(items) = root else {
        return Err(ExtractError::Unsupported(
            "not a Cardano secret key".to_owned(),
        ));
    };
    if items.len() < 4 {
        return Err(ExtractError::Unsupported(
            "not a Cardano secret key".to_owned(),
        ));
    }
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    for item in [&items[2], &items[3]] {
        let Cbor::Array(entries) = item else {
            continue;
        };
        for entry in entries {
            // A wallet set starts with its root key, and is not a key itself.
            let key = encrypted_key(entry).or_else(|| match entry {
                Cbor::Array(set) => set.first().and_then(encrypted_key),
                _ => None,
            });
            match key {
                Some(key) if key.len() == ESK_LEN => {
                    let hash = CardanoByron {
                        encrypted_key: key.to_vec(),
                    };
                    if !hashes.contains(&hash) {
                        hashes.push(hash);
                    }
                }
                Some(key) => left_out.add(format!(
                    "Cardano keys of {} bytes instead of {ESK_LEN}",
                    key.len()
                )),
                None => left_out.add("Cardano entries without an encrypted key"),
            }
        }
    }
    left_out.report(artifact, !hashes.is_empty())?;
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no Cardano keys found".to_owned(),
        ));
    }
    Ok(hashes)
}

impl Extractor for CardanoByronExtractor {
    fn slug(&self) -> &'static str {
        CardanoByron::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Cardano secret key"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
