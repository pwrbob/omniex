//! Bouncy Castle BKS and UBER keystore extraction.

use std::str;

use byteorder::{BigEndian, ByteOrder};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, looks_random};
use crate::types::Bks;
use crate::{HashType, HashValue};

pub struct BksExtractor;

const SALT_LEN: u32 = 20;
const MAX_ITERATIONS: u32 = 10_000_000;

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ExtractError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| ExtractError::Invalid("truncated BKS keystore".to_owned()))?;
        let value = &self.data[self.pos..end];
        self.pos = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, ExtractError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ExtractError> {
        Ok(BigEndian::read_u16(self.take(2)?))
    }

    fn u32(&mut self) -> Result<u32, ExtractError> {
        Ok(BigEndian::read_u32(self.take(4)?))
    }

    fn utf(&mut self) -> Result<String, ExtractError> {
        let len = self.u16()? as usize;
        let value = self.take(len)?;
        str::from_utf8(value)
            .map(str::to_owned)
            .map_err(|_| ExtractError::Invalid("invalid BKS UTF-8 string".to_owned()))
    }

    fn data(&mut self) -> Result<&'a [u8], ExtractError> {
        let len = self.u32()? as usize;
        self.take(len)
    }
}

fn parse(artifact: &Artifact) -> Result<Bks, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let mut reader = Reader::new(&data);
    let version = reader.u32()?;
    if !matches!(version, 1 | 2) {
        return Err(ExtractError::Unsupported(format!(
            "unsupported BKS keystore version {version}"
        )));
    }
    // Bouncy Castle always writes a salt of the size of SHA-1 and picks 1024
    // to 2047 iterations.
    if reader.u32()? != SALT_LEN {
        return Err(ExtractError::Invalid("invalid BKS salt length".to_owned()));
    }
    let salt = reader.take(SALT_LEN as usize)?;
    let iterations = reader.u32()?;
    if !(1..=MAX_ITERATIONS).contains(&iterations) {
        return Err(ExtractError::Invalid(
            "implausible BKS iteration count".to_owned(),
        ));
    }

    let store_start = reader.pos;
    let store = match bks_entries(&mut reader) {
        Ok(()) => {
            let hmac = reader
                .take(20)?
                .try_into()
                .map_err(|_| ExtractError::Invalid("truncated BKS HMAC".to_owned()))?;
            Bks {
                format: 0,
                version: version as u8,
                key_size: if version == 1 { 20 } else { 160 },
                iterations,
                salt: salt.to_vec(),
                data: data[store_start..reader.pos - 20].to_vec(),
                digest: hmac,
            }
        }
        // An UBER store has the same header and encrypts the rest with
        // Twofish. bks2john gives the unused fields these values.
        Err(_) if version == 1 && is_ciphertext(&data[store_start..]) => Bks {
            format: 1,
            version: 1,
            key_size: 20,
            iterations,
            salt: salt.to_vec(),
            data: data[store_start..].to_vec(),
            digest: [0; 20],
        },
        Err(error) => return Err(error),
    };
    if !store.fits() {
        return Err(ExtractError::Unsupported(
            "the BKS salt or keystore is too long".to_owned(),
        ));
    }
    Ok(store)
}

fn is_ciphertext(data: &[u8]) -> bool {
    data.len() >= 32 && data.len().is_multiple_of(16) && looks_random(data)
}

/// Reads the entries of a BKS store up to its check value, which must be the
/// end of the file.
fn bks_entries(reader: &mut Reader<'_>) -> Result<(), ExtractError> {
    loop {
        let entry_type = reader.u8()?;
        if entry_type == 0 {
            break;
        }
        let _alias = reader.utf()?;
        reader.take(8)?;
        let chain_length = reader.u32()?;
        for _ in 0..chain_length {
            let _cert_type = reader.utf()?;
            let _cert = reader.data()?;
        }
        match entry_type {
            1 => {
                let _cert_type = reader.utf()?;
                let _cert = reader.data()?;
            }
            2 => {
                let _key_type = reader.u8()?;
                let _format = reader.utf()?;
                let _algorithm = reader.utf()?;
                let _key = reader.data()?;
            }
            3 | 4 => {
                let _entry = reader.data()?;
            }
            other => {
                return Err(ExtractError::Invalid(format!(
                    "unsupported BKS entry type {other}"
                )));
            }
        }
    }
    if reader.data.len() != reader.pos + 20 {
        return Err(ExtractError::Invalid(
            "the BKS keystore does not end behind its check value".to_owned(),
        ));
    }
    Ok(())
}

impl Extractor for BksExtractor {
    fn slug(&self) -> &'static str {
        Bks::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Bouncy Castle keystore structure"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
