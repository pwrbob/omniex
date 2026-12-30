//! Legacy KDE KWallet extraction.

use byteorder::{BigEndian, ByteOrder};

use super::{Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe};
use crate::types::Kwallet;
use crate::{HashType, HashValue};

pub struct KwalletExtractor;

const MAGIC: &[u8] = b"KWALLET\n\r\0\r\n";

const NEEDS_SALT: &str = "missing KWallet .salt sidecar; pass it with `--companion salt=PATH`";

fn parse(artifact: &Artifact) -> Result<Kwallet, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if data.get(..MAGIC.len()) != Some(MAGIC) {
        return Err(ExtractError::Unsupported(
            "not a KDE KWallet file".to_owned(),
        ));
    }
    let version = data
        .get(12..16)
        .ok_or_else(|| ExtractError::Invalid("truncated KWallet header".to_owned()))?;
    if version[0] != 0 {
        return Err(ExtractError::Unsupported(
            "unsupported KWallet major version".to_owned(),
        ));
    }
    let modern = version[1] == 1;
    if version[1] > 1 {
        return Err(ExtractError::Unsupported(
            "unsupported KWallet minor version".to_owned(),
        ));
    }
    let hash = version[3];
    // John decrypts a line without a salt as ECB, cipher 0.
    let supported = if modern {
        matches!(version[2], 0 | 3) && matches!(hash, 0 | 2)
    } else {
        version[2] == 0 && hash == 0
    };
    if !supported {
        return Err(ExtractError::Unsupported(
            "unsupported KWallet cipher or hash".to_owned(),
        ));
    }

    let mut offset = 16;
    let count = data
        .get(offset..offset + 4)
        .map(BigEndian::read_u32)
        .ok_or_else(|| ExtractError::Invalid("truncated KWallet folder count".to_owned()))?
        as usize;
    offset += 4;
    if count > 0xffff {
        return Err(ExtractError::Invalid(
            "KWallet folder count is unreasonable".to_owned(),
        ));
    }
    for _ in 0..count {
        offset = offset
            .checked_add(16)
            .ok_or_else(|| ExtractError::Invalid("truncated KWallet folder".to_owned()))?;
        let size = data
            .get(offset..offset + 4)
            .map(BigEndian::read_u32)
            .ok_or_else(|| ExtractError::Invalid("truncated KWallet entry".to_owned()))?
            as usize;
        offset += 4;
        offset = offset
            .checked_add(size.saturating_mul(16))
            .filter(|offset| *offset <= data.len())
            .ok_or_else(|| ExtractError::Invalid("truncated KWallet entries".to_owned()))?;
    }

    let encrypted = &data[offset..];
    if encrypted.len() < 88 || encrypted.len() % 8 != 0 {
        return Err(ExtractError::Invalid(
            "invalid KWallet encrypted payload length".to_owned(),
        ));
    }
    let size = u32::try_from(encrypted.len())
        .map_err(|_| ExtractError::Invalid("KWallet payload is too large".to_owned()))?;
    let prefix = &encrypted[..65.min(encrypted.len())];
    let (salt, iterations) = if modern {
        let salt = artifact
            .member("salt")
            .ok_or_else(|| ExtractError::Unsupported(NEEDS_SALT.to_owned()))?
            .read_all()
            .map_err(|error| ExtractError::Invalid(format!("cannot read KWallet salt: {error}")))?;
        if !(1..=256).contains(&salt.len()) {
            return Err(ExtractError::Invalid(
                "KWallet salt is not 1 to 256 bytes".to_owned(),
            ));
        }
        (Some(salt), Some(50_000))
    } else {
        (None, None)
    };
    Ok(Kwallet {
        length: size,
        ciphertext: prefix.to_vec(),
        salt,
        iterations,
    })
}

const COMPANIONS: &[CompanionSpec] = &[CompanionSpec::optional(
    "salt",
    "KWallet `.salt` sidecar, which wallets of KDE 4.13 and later need; a `<base>.salt` sibling is loaded automatically",
)];

impl Extractor for KwalletExtractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn slug(&self) -> &'static str {
        Kwallet::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("legacy KWallet file"),
            Err(ExtractError::Unsupported(reason)) if reason == NEEDS_SALT => Probe::maybe(reason),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
