//! GNOME Keyring file extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, found_or};
use crate::types::Keyring;
use crate::{HashType, HashValue};

pub struct KeyringExtractor;

const MAGIC: &[u8] = b"GnomeKeyring\n\r\0\n";

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

/// Reads the keyring at `start` and returns it with the offset of its end.
fn parse_at(data: &[u8], start: usize) -> Result<(Keyring, usize), ExtractError> {
    let mut offset = start + MAGIC.len();
    let version = data
        .get(offset..offset + 2)
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring version".to_owned()))?;
    if version != [0, 1] && version != [0, 0] {
        return Err(ExtractError::Unsupported(
            "unsupported GNOME Keyring version".to_owned(),
        ));
    }
    offset += 2;
    let crypto = *data
        .get(offset)
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring crypto".to_owned()))?;
    let hash = *data
        .get(offset + 1)
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring hash".to_owned()))?;
    if crypto != 0 || hash != 0 {
        return Err(ExtractError::Unsupported(
            "unsupported GNOME Keyring cipher or hash".to_owned(),
        ));
    }
    offset += 2;
    let name_length = be_u32(data, offset)
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring name length".to_owned()))?
        as usize;
    offset += 4;
    offset = offset
        .checked_add(name_length)
        .filter(|offset| *offset <= data.len())
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring name".to_owned()))?;
    offset = offset
        .checked_add(8 + 8 + 4 + 4)
        .filter(|offset| *offset <= data.len())
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring timestamps".to_owned()))?;
    let iterations = be_u32(data, offset)
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring iterations".to_owned()))?;
    offset += 4;
    let salt = data
        .get(offset..offset + 8)
        .and_then(|salt| salt.try_into().ok())
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring salt".to_owned()))?;
    offset += 8;
    offset = offset
        .checked_add(16)
        .filter(|offset| *offset <= data.len())
        .ok_or_else(|| ExtractError::Invalid("truncated Keyring header".to_owned()))?;
    let mut reader = Reader { data, offset };
    let items = reader.u32()?;
    for _ in 0..items {
        reader.u32()?;
        reader.u32()?;
        let attributes = reader.u32()?;
        for _ in 0..attributes {
            reader.string()?;
            match reader.u32()? {
                0 => reader.string()?,
                1 => {
                    reader.u32()?;
                }
                other => {
                    return Err(ExtractError::Invalid(format!(
                        "unknown Keyring attribute type {other}"
                    )));
                }
            }
        }
    }
    let size = reader.u32()? as usize;
    if size < 16 || !size.is_multiple_of(16) {
        return Err(ExtractError::Invalid(
            "Keyring encrypted data is not whole AES blocks".to_owned(),
        ));
    }
    let encrypted = reader.take(size)?;
    let keyring = Keyring {
        salt,
        iterations,
        inlined: 0,
        data: encrypted.to_vec(),
    };
    Ok((keyring, reader.offset))
}

/// Reads the big-endian fields of the keyring's item table, which lists
/// each item's id, type and hashed attributes ahead of the encrypted data.
struct Reader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], ExtractError> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| ExtractError::Invalid("truncated Keyring item table".to_owned()))?;
        let value = &self.data[self.offset..end];
        self.offset = end;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, ExtractError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }

    /// A length-prefixed string; a length of all ones marks a null string.
    fn string(&mut self) -> Result<(), ExtractError> {
        let len = self.u32()?;
        if len != u32::MAX {
            self.take(len as usize)?;
        }
        Ok(())
    }
}

fn parse(artifact: &Artifact) -> Result<Vec<Keyring>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let mut hashes = Vec::new();
    let mut left_out = Vec::new();
    let mut offset = 0;
    while let Some(position) = data[offset..]
        .windows(MAGIC.len())
        .position(|window| window == MAGIC)
    {
        let start = offset + position;
        match parse_at(&data, start) {
            Ok((hash, end)) => {
                hashes.push(hash);
                offset = end;
            }
            Err(error) => {
                left_out.push(error.to_string());
                offset = start + MAGIC.len();
            }
        }
    }
    let none = if left_out.is_empty() {
        "not a GNOME Keyring file"
    } else {
        "no readable GNOME Keyring"
    };
    found_or(artifact, hashes, left_out, none)
}

impl Extractor for KeyringExtractor {
    fn slug(&self) -> &'static str {
        Keyring::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("GNOME Keyring header"),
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
