//! eCryptfs wrapped-passphrase extraction.

use super::{Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe};
use crate::parse;
use crate::types::Ecryptfs;
use crate::{HashType, HashValue};

pub struct EcryptfsExtractor;

fn parse(artifact: &Artifact) -> Result<Ecryptfs, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if data.get(..2) == Some(b":\x02") {
        return parse_version_two(&data);
    }
    let mut value = parse_version_one(&data)?;
    if let Some(salt) = ecryptfsrc_salt(artifact)? {
        value.salt = salt;
    }
    Ok(value)
}

/// Reads the `salt=` line of an `.ecryptfsrc`, which replaces the default
/// salt for version 1 wrapped passphrases; ecryptfs2john keeps its first 16
/// hex digits.
fn ecryptfsrc_salt(artifact: &Artifact) -> Result<Option<[u8; 8]>, ExtractError> {
    let Some(source) = artifact.member("ecryptfsrc") else {
        return Ok(None);
    };
    let data = source
        .read_all()
        .map_err(|error| ExtractError::Invalid(format!("cannot read .ecryptfsrc: {error}")))?;
    let text = String::from_utf8_lossy(&data);
    let Some(value) = text
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("salt="))
    else {
        return Ok(None);
    };
    let value = value.trim();
    let salt = value
        .get(..16)
        .and_then(|salt| parse::decode_hex_array::<8>(salt, 0).ok())
        .ok_or_else(|| {
            ExtractError::Invalid("`.ecryptfsrc` salt must start with 16 hex digits".to_owned())
        })?;
    Ok(Some(salt))
}

const COMPANIONS: &[CompanionSpec] = &[CompanionSpec::optional(
    "ecryptfsrc",
    "`.ecryptfsrc` whose `salt=` replaces the default version 1 salt",
)];

fn parse_version_two(data: &[u8]) -> Result<Ecryptfs, ExtractError> {
    let salt = data
        .get(2..10)
        .ok_or_else(|| ExtractError::Invalid("truncated eCryptfs salt".to_owned()))?;
    let signature = data
        .get(10..26)
        .ok_or_else(|| ExtractError::Invalid("truncated eCryptfs signature".to_owned()))?;
    let signature = std::str::from_utf8(signature)
        .map_err(|_| ExtractError::Invalid("invalid eCryptfs signature text".to_owned()))?;
    let signature = parse::decode_hex_field::<8>(signature, 10, "signature")
        .map_err(|error| ExtractError::Invalid(format!("invalid eCryptfs signature: {error}")))?;
    Ok(Ecryptfs {
        salt: salt.try_into().expect("8-byte salt"),
        signature,
    })
}

fn parse_version_one(data: &[u8]) -> Result<Ecryptfs, ExtractError> {
    let Some(signature) = data.get(..16) else {
        return Err(ExtractError::Unsupported(
            "not an eCryptfs version 1 wrapped passphrase".to_owned(),
        ));
    };
    let signature = std::str::from_utf8(signature)
        .map_err(|_| ExtractError::Unsupported("not an eCryptfs wrapped passphrase".to_owned()))?;
    let signature = parse::decode_hex_field::<8>(signature, 0, "signature")
        .map_err(|error| ExtractError::Invalid(format!("invalid eCryptfs signature: {error}")))?;
    Ok(Ecryptfs {
        salt: Ecryptfs::DEFAULT_SALT,
        signature,
    })
}

impl Extractor for EcryptfsExtractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn slug(&self) -> &'static str {
        Ecryptfs::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let data = match artifact.primary().read_all() {
            Ok(data) => data,
            Err(_) => return Probe::No,
        };
        if data.get(..2) != Some(b":\x02") {
            return match parse_version_one(&data) {
                Ok(_) => Probe::maybe("a file that starts with an eCryptfs version 1 signature"),
                Err(_) => Probe::No,
            };
        }
        match parse_version_two(&data) {
            Ok(_) => Probe::yes("eCryptfs version 2 wrapped passphrase"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
