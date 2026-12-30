//! KeePass KDBX v4 database extraction.

use super::keepass::{array, key_file};
use super::{Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe};
use crate::types::{KDF_AES, KDF_ARGON2D, KDF_ARGON2ID, Keepass4};
use crate::{HashType, HashValue};

const SIGNATURE_PRIMARY: u32 = 0x9AA2_D903;
const SIGNATURE_SECONDARY: u32 = 0xB54B_FB67;
const SIGNATURE_SECONDARY_PRE: u32 = 0xB54B_FB66;
const VERSION_4: u32 = 0x0004_0000;

const FIELD_MASTER_SEED: u8 = 4;
const FIELD_KDF: u8 = 11;

const VARIANT_TYPE_U32: u8 = 0x04;
const VARIANT_TYPE_U64: u8 = 0x05;
const VARIANT_TYPE_BYTES: u8 = 0x42;

/// Start of the UUID 7c02bb82-79a7-4ac0-927d-114a00648238, which KeePassXC
/// gives AES-KDF in KDBX 4. The key derivation is that of [`KDF_AES`].
const KDF_AES_KDBX4: [u8; 4] = [0x7c, 0x02, 0xbb, 0x82];

pub struct Keepass4Extractor;

struct Cursor<'a> {
    source: &'a dyn super::ReadAt,
    offset: u64,
    len: u64,
}

impl<'a> Cursor<'a> {
    fn new(source: &'a dyn super::ReadAt) -> Self {
        Self {
            source,
            offset: 0,
            len: source.len(),
        }
    }

    fn bytes(&mut self, count: usize) -> Result<Vec<u8>, ExtractError> {
        let data = self
            .source
            .read_vec(self.offset, count as u64)
            .map_err(|error| ExtractError::Invalid(format!("truncated KeePass header: {error}")))?;
        self.offset += count as u64;
        Ok(data)
    }

    fn u8(&mut self) -> Result<u8, ExtractError> {
        Ok(self.bytes(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, ExtractError> {
        let data = self.bytes(4)?;
        Ok(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    }

    fn remaining(&self) -> u64 {
        self.len.saturating_sub(self.offset)
    }

    fn position(&self) -> u64 {
        self.offset
    }
}

fn little_endian(data: &[u8]) -> u64 {
    let mut value = 0;
    for (shift, byte) in data.iter().take(8).enumerate() {
        value |= u64::from(*byte) << (8 * shift);
    }
    value
}

struct Kdf {
    uuid: Vec<u8>,
    seed: Vec<u8>,
    iterations: u64,
    memory: u64,
    version: u32,
    parallelism: u32,
}

fn kdf_parameters(data: &[u8]) -> Result<Kdf, ExtractError> {
    if data.len() < 2 {
        return Err(ExtractError::Invalid(
            "truncated KeePass KDF parameters".to_owned(),
        ));
    }
    let version = u16::from_le_bytes([data[0], data[1]]);
    if version >> 8 != 1 {
        return Err(ExtractError::Unsupported(
            "unsupported KeePass VariantDictionary version".to_owned(),
        ));
    }
    let mut uuid = None;
    let mut seed = None;
    let mut iterations = None;
    let mut memory = 0;
    let mut kdf_version = 0;
    let mut parallelism = 0;
    let mut offset = 2;
    loop {
        let Some(kind) = data.get(offset).copied() else {
            return Err(ExtractError::Invalid(
                "truncated KeePass KDF parameters".to_owned(),
            ));
        };
        offset += 1;
        if kind == 0 {
            break;
        }
        let key_length = data
            .get(offset..offset + 4)
            .map(little_endian)
            .ok_or_else(|| ExtractError::Invalid("truncated KeePass KDF key".to_owned()))?
            as usize;
        offset += 4;
        let key = data
            .get(offset..offset + key_length)
            .ok_or_else(|| ExtractError::Invalid("truncated KeePass KDF key".to_owned()))?;
        offset += key_length;
        let value_length = data
            .get(offset..offset + 4)
            .map(little_endian)
            .ok_or_else(|| ExtractError::Invalid("truncated KeePass KDF value".to_owned()))?
            as usize;
        offset += 4;
        let value = data
            .get(offset..offset + value_length)
            .ok_or_else(|| ExtractError::Invalid("truncated KeePass KDF value".to_owned()))?;
        offset += value_length;

        match (kind, key) {
            (VARIANT_TYPE_U64, b"R" | b"I") => iterations = Some(little_endian(value)),
            (VARIANT_TYPE_U64, b"M") => memory = little_endian(value),
            (VARIANT_TYPE_U32, b"P") => {
                parallelism = u32::try_from(little_endian(value)).unwrap_or(u32::MAX)
            }
            (VARIANT_TYPE_U32, b"V") => {
                kdf_version = u32::try_from(little_endian(value)).unwrap_or(u32::MAX)
            }
            (VARIANT_TYPE_BYTES, b"$UUID") => uuid = Some(value.to_vec()),
            (VARIANT_TYPE_BYTES, b"S") => seed = Some(value.to_vec()),
            _ => {}
        }
    }

    Ok(Kdf {
        uuid: uuid.ok_or_else(|| ExtractError::Invalid("missing KeePass KDF UUID".to_owned()))?,
        seed: seed.ok_or_else(|| ExtractError::Invalid("missing KeePass KDF seed".to_owned()))?,
        iterations: iterations
            .ok_or_else(|| ExtractError::Invalid("missing KeePass KDF iterations".to_owned()))?,
        memory,
        version: kdf_version,
        parallelism,
    })
}

fn parse(artifact: &Artifact) -> Result<Keepass4, ExtractError> {
    let mut cursor = Cursor::new(artifact.primary());
    if cursor.remaining() < 12 {
        return Err(ExtractError::Invalid(
            "KeePass database is truncated".to_owned(),
        ));
    }
    if cursor.u32()? != SIGNATURE_PRIMARY {
        return Err(ExtractError::Unsupported(
            "missing KeePass signature".to_owned(),
        ));
    }
    let signature = cursor.u32()?;
    if signature != SIGNATURE_SECONDARY && signature != SIGNATURE_SECONDARY_PRE {
        return Err(ExtractError::Unsupported(
            "missing KeePass signature".to_owned(),
        ));
    }
    let version = cursor.u32()?;
    if version & 0xffff_0000 < VERSION_4 {
        return Err(ExtractError::Unsupported(
            "KeePass KDBX v2/v3 database".to_owned(),
        ));
    }

    let mut master_seed = None;
    let mut kdf = None;
    loop {
        let id = cursor.u8()?;
        let size = cursor.u32()? as usize;
        if id == 0 {
            if size != 4 {
                return Err(ExtractError::Invalid(
                    "invalid KeePass end-of-header field".to_owned(),
                ));
            }
            // KeePass ignores the content, usually two line ends.
            cursor.bytes(size)?;
            break;
        }
        if size == 0 {
            return Err(ExtractError::Invalid(
                "zero-length KeePass header field".to_owned(),
            ));
        }
        let data = cursor.bytes(size)?;
        match id {
            FIELD_MASTER_SEED => master_seed = Some(data),
            FIELD_KDF => kdf = Some(data),
            _ => {}
        }
    }
    let header_end = cursor.position();

    let master_seed = master_seed
        .ok_or_else(|| ExtractError::Invalid("missing KeePass master seed".to_owned()))?;
    let kdf = kdf_parameters(
        &kdf.ok_or_else(|| ExtractError::Invalid("missing KeePass KDF parameters".to_owned()))?,
    )?;
    if kdf.iterations == 0 {
        return Err(ExtractError::Invalid(
            "KeePass KDF iterations cannot be zero".to_owned(),
        ));
    }
    if master_seed.len() != 32 {
        return Err(ExtractError::Invalid(
            "KeePass master seed must be 32 bytes".to_owned(),
        ));
    }
    if kdf.seed.len() != 32 {
        return Err(ExtractError::Invalid(
            "KeePass KDF seed must be 32 bytes".to_owned(),
        ));
    }
    if kdf.uuid.len() < 4 {
        return Err(ExtractError::Invalid(
            "KeePass KDF UUID is too short".to_owned(),
        ));
    }

    let header = artifact
        .primary()
        .read_vec(0, header_end)
        .map_err(|error| ExtractError::Invalid(format!("cannot read KeePass header: {error}")))?;

    cursor.bytes(32)?;
    let header_hmac = cursor.bytes(32)?;

    let kdf_id = [
        (KDF_AES, KDF_AES),
        (KDF_AES_KDBX4, KDF_AES),
        (KDF_ARGON2D, KDF_ARGON2D),
        (KDF_ARGON2ID, KDF_ARGON2ID),
    ]
    .into_iter()
    .find_map(|(uuid, id)| kdf.uuid.starts_with(&uuid).then_some(id))
    .ok_or_else(|| ExtractError::Unsupported("unknown KeePass KDF".to_owned()))?;
    Ok(Keepass4 {
        iterations: u32::try_from(kdf.iterations).map_err(|_| {
            ExtractError::Invalid("KeePass KDF iterations are too large".to_owned())
        })?,
        kdf_id,
        memory: kdf.memory,
        kdf_version: kdf.version,
        parallelism: kdf.parallelism,
        master_seed: array(&master_seed, "master seed")?,
        salt: array(&kdf.seed, "KDF salt")?,
        header,
        digest: array(&header_hmac, "header HMAC")?,
        key_file: key_file(artifact, true)?,
    })
}

const COMPANIONS: &[CompanionSpec] = &[CompanionSpec::optional(
    "keyfile",
    "key file used in addition to the password",
)];

impl Extractor for Keepass4Extractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn slug(&self) -> &'static str {
        Keepass4::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let mut signature = [0; 8];
        match artifact.primary().read_at(0, &mut signature) {
            Ok(8) => {}
            Ok(_) => return Probe::No,
            Err(error) => return Probe::maybe(format!("cannot read artifact: {error}")),
        }
        let primary = u32::from_le_bytes([signature[0], signature[1], signature[2], signature[3]]);
        let secondary =
            u32::from_le_bytes([signature[4], signature[5], signature[6], signature[7]]);
        if primary != SIGNATURE_PRIMARY
            || (secondary != SIGNATURE_SECONDARY && secondary != SIGNATURE_SECONDARY_PRE)
        {
            return Probe::No;
        }
        match parse(artifact) {
            Ok(_) => Probe::yes("KeePass KDBX v4 header"),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
