//! Wallet files of bitcoinj, which MultiBit Classic and Bisq write: a
//! `Wallet` message of its `wallet.proto`.

use super::{Artifact, ExtractError, LeftOut, budget_exceeded};

const NETWORK_PREFIX: &[u8] = b"org.bitcoin";
/// `Wallet.EncryptionType`: unencrypted, or AES with a key from scrypt.
const UNENCRYPTED: u64 = 1;
const ENCRYPTED_SCRYPT_AES: u64 = 2;
/// `Key.Type` of a key encrypted with scrypt and AES, and of an HD key.
const KEY_ENCRYPTED: u64 = 2;
const KEY_DETERMINISTIC: u64 = 4;
/// A 32-byte private key and its padding.
const ENCRYPTED_KEY_LEN: usize = 48;

/// An encrypted wallet: its scrypt parameters and, for each private key, the
/// last two blocks of its ciphertext.
pub(crate) struct Wallet {
    pub(crate) n: u32,
    pub(crate) r: u32,
    pub(crate) p: u32,
    pub(crate) salt: [u8; 8],
    pub(crate) keys: Vec<[u8; 32]>,
}

pub(crate) enum Found {
    Encrypted(Wallet),
    /// A bitcoinj wallet from which no hash can be made, and why.
    NoKey(ExtractError),
}

fn invalid(message: &str) -> ExtractError {
    ExtractError::Invalid(format!("bitcoinj wallet: {message}"))
}

#[derive(Clone, Copy)]
enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64, ExtractError> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let (byte, rest) = self
                .data
                .split_first()
                .ok_or_else(|| invalid("truncated"))?;
            self.data = rest;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("a number is too long"))
    }

    fn take(&mut self, length: u64) -> Result<&'a [u8], ExtractError> {
        let (bytes, rest) = usize::try_from(length)
            .ok()
            .and_then(|length| self.data.split_at_checked(length))
            .ok_or_else(|| invalid("truncated"))?;
        self.data = rest;
        Ok(bytes)
    }
}

fn fields(data: &[u8]) -> Result<Vec<(u64, Field<'_>)>, ExtractError> {
    let mut reader = Reader { data };
    let mut fields = Vec::new();
    while !reader.data.is_empty() {
        let key = reader.varint()?;
        let value = match key & 7 {
            0 => Field::Varint(reader.varint()?),
            1 => reader.take(8).map(|_| Field::Fixed)?,
            2 => {
                let length = reader.varint()?;
                Field::Bytes(reader.take(length)?)
            }
            5 => reader.take(4).map(|_| Field::Fixed)?,
            _ => return Err(invalid("unsupported wire type")),
        };
        fields.push((key >> 3, value));
    }
    Ok(fields)
}

fn number(fields: &[(u64, Field<'_>)], wanted: u64) -> Option<u64> {
    fields.iter().rev().find_map(|field| match field {
        (number, Field::Varint(value)) if *number == wanted => Some(*value),
        _ => None,
    })
}

fn bytes<'a>(fields: &[(u64, Field<'a>)], wanted: u64) -> Option<&'a [u8]> {
    fields.iter().rev().find_map(|field| match field {
        (number, Field::Bytes(value)) if *number == wanted => Some(*value),
        _ => None,
    })
}

/// The ciphertext tail of a `Key` message, or `None` for a key without one.
fn key(data: &[u8]) -> Result<Option<[u8; 32]>, ExtractError> {
    let key = fields(data)?;
    if !matches!(number(&key, 1), Some(KEY_ENCRYPTED | KEY_DETERMINISTIC)) {
        return Ok(None);
    }
    let Some(encrypted) = bytes(&key, 6) else {
        return Ok(None);
    };
    // `EncryptedData`: the IV is field 1, the encrypted private key field 2.
    let encrypted = bytes(&fields(encrypted)?, 2)
        .ok_or_else(|| invalid("a key has no encrypted private key"))?;
    // Other lengths are those of an encrypted seed phrase.
    if encrypted.len() != ENCRYPTED_KEY_LEN {
        return Ok(None);
    }
    Ok(encrypted.last_chunk().copied())
}

fn wallet(artifact: &Artifact, message: &[(u64, Field<'_>)]) -> Result<Wallet, ExtractError> {
    match number(message, 5) {
        Some(ENCRYPTED_SCRYPT_AES) => {}
        None | Some(UNENCRYPTED) => {
            return Err(ExtractError::Unsupported(
                "the bitcoinj wallet is not encrypted".to_owned(),
            ));
        }
        Some(other) => {
            return Err(ExtractError::Unsupported(format!(
                "unsupported bitcoinj encryption type {other}"
            )));
        }
    }
    let parameters = bytes(message, 6).ok_or_else(|| invalid("no scrypt parameters"))?;
    let parameters = fields(parameters)?;
    let salt = bytes(&parameters, 1)
        .and_then(|salt| salt.try_into().ok())
        .ok_or_else(|| invalid("the scrypt salt is not 8 bytes"))?;
    // The defaults of `ScryptParameters` in wallet.proto.
    let parameter = |field, default| {
        u32::try_from(number(&parameters, field).unwrap_or(default))
            .map_err(|_| invalid("a scrypt parameter is too large"))
    };
    let (n, r, p) = (parameter(2, 16_384)?, parameter(3, 8)?, parameter(4, 1)?);
    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
        return Err(invalid("invalid scrypt parameters"));
    }
    let mut keys = Vec::new();
    let mut left_out = LeftOut::default();
    for field in message {
        let (3, Field::Bytes(data)) = field else {
            continue;
        };
        match key(data) {
            Ok(Some(tail)) => keys.push(tail),
            Ok(None) => {}
            Err(error) => left_out.add(format!("keys that cannot be used: {error}")),
        }
    }
    left_out.report(artifact, !keys.is_empty())?;
    if keys.is_empty() {
        return Err(ExtractError::Unsupported(
            "the bitcoinj wallet has no encrypted private keys".to_owned(),
        ));
    }
    Ok(Wallet {
        n,
        r,
        p,
        salt,
        keys,
    })
}

/// Reads a wallet file; an error means that it is not one.
pub(crate) fn read(artifact: &Artifact) -> Result<Found, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let message = fields(&data)?;
    if !bytes(&message, 1).is_some_and(|network| network.starts_with(NETWORK_PREFIX)) {
        return Err(ExtractError::Unsupported(
            "not a bitcoinj wallet".to_owned(),
        ));
    }
    Ok(match wallet(artifact, &message) {
        Ok(wallet) => Found::Encrypted(wallet),
        Err(error) => Found::NoKey(error),
    })
}

/// Whether reading failed only because the wallet is too large to probe.
pub(crate) fn is_large_wallet(artifact: &Artifact, error: &ExtractError) -> bool {
    let mut head = [0; 2 + NETWORK_PREFIX.len()];
    budget_exceeded(error)
        && artifact.primary().read_exact_at(0, &mut head).is_ok()
        && head[0] == 0x0a
        && head[2..] == *NETWORK_PREFIX
}
