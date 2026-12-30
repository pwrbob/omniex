//! ENCDataVault vault extraction.

use std::path::Path;

use super::{
    Artifact, CompanionSpec, ExtractError, Extracted, Extractor, MemberRole, Probe, ReadAt,
};
use crate::types::{EncDataVaultMd5, EncDataVaultPbkdf2};
use crate::{HashType, HashValue};

const MAGIC: [u8; 4] = [0xd2, 0xc3, 0xb4, 0xa1];
const HEADER_SIZE: usize = 28;
const KEYCHAIN_TAIL_SIZE: usize = 132;
const KEYCHAIN_SIZE: u32 = 128;
const MAX_SALT: u64 = 128;

/// Extractor for vaults whose key is derived with MD5.
pub struct EncDataVaultMd5Extractor;

/// Extractor for vaults with an `enckey.dat`, which selects PBKDF2.
pub struct EncDataVaultPbkdf2Extractor;

fn label_name(label: &str) -> String {
    Path::new(label)
        .file_name()
        .map_or_else(
            || label.to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
        .to_ascii_lowercase()
}

fn member_named<'a>(artifact: &'a Artifact, target: &str) -> Option<&'a dyn ReadAt> {
    artifact.members().iter().find_map(|member| {
        let name = match &member.role {
            MemberRole::Primary => label_name(artifact.label()),
            MemberRole::Named(role) => role.to_ascii_lowercase(),
        };
        let stem = name.strip_suffix(".dat").unwrap_or(&name);
        let matches = stem == target
            || stem
                .strip_prefix(target)
                .is_some_and(|suffix| suffix.starts_with('-'));
        matches.then_some(&*member.source)
    })
}

fn read_u32_be(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

struct Header {
    version: u8,
    parameter: u8,
    salt: [u8; 8],
    check: [u8; 8],
}

fn header(source: &dyn ReadAt) -> Result<Header, ExtractError> {
    if source.len() < HEADER_SIZE as u64 {
        return Err(ExtractError::Invalid(
            "ENCDataVault header is too small".to_owned(),
        ));
    }
    let mut data = [0u8; HEADER_SIZE];
    source.read_exact_at(0, &mut data).map_err(|error| {
        ExtractError::Invalid(format!("cannot read ENCDataVault header: {error}"))
    })?;
    if data[..4] != MAGIC {
        return Err(ExtractError::Unsupported(
            "ENCDataVault header not found".to_owned(),
        ));
    }
    let version = match u32::from_le_bytes([data[4], data[5], data[6], data[7]]) {
        1 => 1,
        3 => 3,
        other => {
            return Err(ExtractError::Unsupported(format!(
                "unsupported ENCDataVault version {other}"
            )));
        }
    };
    let parameter = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let parameter = u8::try_from(parameter).map_err(|_| {
        ExtractError::Invalid("ENCDataVault cipher parameter is invalid".to_owned())
    })?;
    Ok(Header {
        version,
        parameter,
        salt: data[12..20].try_into().expect("eight-byte salt"),
        check: data[20..28].try_into().expect("eight-byte check value"),
    })
}

/// Reads the PBKDF2 salt and iteration count.
fn key_derivation(source: &dyn ReadAt) -> Result<(Vec<u8>, u32), ExtractError> {
    let len = source.len();
    if len <= 12 {
        return Err(ExtractError::Invalid(
            "ENCDataVault enckey.dat is too small".to_owned(),
        ));
    }
    let mut prefix = [0u8; 8];
    source.read_exact_at(0, &mut prefix).map_err(|error| {
        ExtractError::Invalid(format!("cannot read ENCDataVault enckey.dat: {error}"))
    })?;
    let length = u64::from(read_u32_be(&prefix, 4));
    if length == 0 || length + 12 > len {
        return Err(ExtractError::Invalid(
            "ENCDataVault enckey.dat salt length is invalid".to_owned(),
        ));
    }
    let salt = source.read_vec(8, length).map_err(|error| {
        ExtractError::Invalid(format!("cannot read ENCDataVault salt: {error}"))
    })?;
    let mut iterations = [0u8; 4];
    source
        .read_exact_at(8 + length, &mut iterations)
        .map_err(|error| {
            ExtractError::Invalid(format!("cannot read ENCDataVault iterations: {error}"))
        })?;
    let iterations = read_u32_be(&iterations, 0);
    if length > MAX_SALT || iterations == 0 {
        return Err(ExtractError::Unsupported(
            "ENCDataVault salt is over 128 bytes, or there are no iterations".to_owned(),
        ));
    }
    Ok((salt, iterations))
}

fn keychain_tail(source: &dyn ReadAt) -> Result<Vec<u8>, ExtractError> {
    if source.len() < KEYCHAIN_TAIL_SIZE as u64 {
        return Err(ExtractError::Invalid(
            "ENCDataVault keychain.dat is too small".to_owned(),
        ));
    }
    let mut tail = [0u8; KEYCHAIN_TAIL_SIZE];
    source
        .read_exact_at(source.len() - KEYCHAIN_TAIL_SIZE as u64, &mut tail)
        .map_err(|error| {
            ExtractError::Invalid(format!("cannot read ENCDataVault keychain: {error}"))
        })?;
    if read_u32_be(&tail, 0) != KEYCHAIN_SIZE {
        return Err(ExtractError::Invalid(
            "ENCDataVault keychain length is invalid".to_owned(),
        ));
    }
    Ok(tail[4..].to_vec())
}

const NEEDS_KEYCHAIN: &str =
    "the ENCDataVault keychain.dat is required; pass it with `--companion keychain=PATH`";

struct Vault {
    version: u8,
    header: Header,
    key_derivation: Option<(Vec<u8>, u32)>,
    keychain: Option<Vec<u8>>,
}

fn vault(artifact: &Artifact) -> Result<Vault, ExtractError> {
    let source = member_named(artifact, "filesystem")
        .or_else(|| member_named(artifact, "index"))
        .unwrap_or_else(|| artifact.primary());
    let header = header(source)?;
    let version = header.version;

    let key_derivation = match member_named(artifact, "enckey") {
        Some(enckey) => Some(key_derivation(enckey)?),
        None => None,
    };
    let keychain = if version == 3 {
        let keychain = member_named(artifact, "keychain")
            .ok_or_else(|| ExtractError::Unsupported(NEEDS_KEYCHAIN.to_owned()))?;
        Some(keychain_tail(keychain)?)
    } else {
        None
    };
    Ok(Vault {
        version,
        header,
        key_derivation,
        keychain,
    })
}

fn md5_vault(artifact: &Artifact) -> Result<EncDataVaultMd5, ExtractError> {
    let vault = vault(artifact)?;
    if vault.key_derivation.is_some() {
        return Err(ExtractError::Unsupported(
            "the ENCDataVault has an enckey.dat; use `--type encdatavault-pbkdf2`".to_owned(),
        ));
    }
    Ok(EncDataVaultMd5 {
        version: vault.version,
        algorithm: vault.header.parameter,
        nonce: vault.header.salt,
        header: vault.header.check.to_vec(),
        keychain: vault.keychain,
    })
}

fn pbkdf2_vault(artifact: &Artifact) -> Result<EncDataVaultPbkdf2, ExtractError> {
    if member_named(artifact, "enckey").is_none() {
        return Err(ExtractError::Unsupported(
            "the ENCDataVault has no enckey.dat".to_owned(),
        ));
    }
    let vault = vault(artifact)?;
    let (salt, iterations) = vault.key_derivation.ok_or_else(|| {
        ExtractError::Unsupported("the ENCDataVault has no enckey.dat".to_owned())
    })?;
    Ok(EncDataVaultPbkdf2 {
        version: vault.version,
        algorithm: vault.header.parameter,
        nonce: vault.header.salt,
        header: vault.header.check.to_vec(),
        salt,
        iterations,
        keychain: vault.keychain,
    })
}

const COMPANIONS: &[CompanionSpec] = &[
    CompanionSpec::optional(
        "enckey",
        "PBKDF2 salt and iteration count; required when the vault contains enckey.dat",
    ),
    CompanionSpec::optional(
        "keychain",
        "keychain tail; required when the vault uses index.dat",
    ),
];

macro_rules! vault_extractor {
    ($name:ident, $ty:ty, $parse:ident) => {
        impl Extractor for $name {
            fn companions(&self) -> &'static [CompanionSpec] {
                COMPANIONS
            }

            fn slug(&self) -> &'static str {
                <$ty>::SLUG
            }

            fn probe(&self, artifact: &Artifact) -> Probe {
                match $parse(artifact) {
                    Ok(_) => Probe::yes("ENCDataVault encrypted vault header"),
                    Err(ExtractError::Unsupported(reason)) if reason == NEEDS_KEYCHAIN => {
                        Probe::maybe(reason)
                    }
                    Err(_) => Probe::No,
                }
            }

            fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
                Ok(vec![Box::new($parse(artifact)?) as Box<dyn HashValue>])
            }
        }
    };
}

vault_extractor!(EncDataVaultMd5Extractor, EncDataVaultMd5, md5_vault);
vault_extractor!(
    EncDataVaultPbkdf2Extractor,
    EncDataVaultPbkdf2,
    pbkdf2_vault
);
