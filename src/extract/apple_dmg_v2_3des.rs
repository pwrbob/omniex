//! Apple DMG `encrcdsa` (header version 2) extraction for key blobs wrapped
//! with 3DES, as dmg2john reads them.

use byteorder::{BigEndian, ByteOrder};

use super::{Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe};
use crate::types::AppleDmgV2Des;
use crate::{HashType, HashValue};

pub struct AppleDmgV2DesExtractor;

const HEADER_SIZE: usize = 76;
const POINTER_SIZE: u64 = 20;
const PASSWORD_HEADER_TYPE: u32 = 1;
const PASSWORD_HEADER_SIZE: usize = 104;
/// Largest salt and key blob John's DMG format accepts.
const MAX_SALT: usize = 20;
const MAX_KEYBLOB: usize = 128;
const MAGIC: &[u8] = b"encrcdsa";
/// CSSM_ALGID_3DES_3KEY_EDE, the key-blob cipher John's DMG format unwraps.
const DES3_ALGORITHM: u32 = 0x11;

fn number<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], ExtractError> {
    data.get(offset..offset + N)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| ExtractError::Invalid("truncated DMG header".to_owned()))
}

pub(super) struct PasswordHeader {
    pub(super) algorithm: u32,
    pub(super) key_bits: u32,
    pub(super) iterations: u32,
    pub(super) salt: Vec<u8>,
    pub(super) iv: Vec<u8>,
    pub(super) keyblob: Vec<u8>,
}

/// Follows the key header pointers to the first password header, as
/// dmg2john does; images can also carry recovery or certificate keys.
pub(super) fn password_header(
    source: &dyn super::ReadAt,
    keycount: u32,
) -> Result<PasswordHeader, ExtractError> {
    for index in 0..u64::from(keycount.min(256)) {
        let mut pointer = [0; POINTER_SIZE as usize];
        source
            .read_exact_at(HEADER_SIZE as u64 + index * POINTER_SIZE, &mut pointer)
            .map_err(|error| ExtractError::Invalid(format!("truncated DMG key table: {error}")))?;
        if BigEndian::read_u32(&pointer[..4]) != PASSWORD_HEADER_TYPE {
            continue;
        }
        let offset = u64::from(BigEndian::read_u32(&pointer[8..12]));
        let mut header = [0; PASSWORD_HEADER_SIZE];
        source.read_exact_at(offset, &mut header).map_err(|error| {
            ExtractError::Invalid(format!("truncated DMG password header: {error}"))
        })?;
        let iterations = BigEndian::read_u32(&header[8..12]);
        let salt_len = BigEndian::read_u32(&header[12..16]) as usize;
        let keyblob_len = BigEndian::read_u32(&header[100..104]) as usize;
        if salt_len > MAX_SALT {
            return Err(ExtractError::Unsupported(
                "DMG salt length is too large".to_owned(),
            ));
        }
        if keyblob_len > MAX_KEYBLOB {
            return Err(ExtractError::Unsupported(
                "DMG key blob is too large".to_owned(),
            ));
        }
        let mut keyblob = vec![0; keyblob_len];
        source
            .read_exact_at(offset + PASSWORD_HEADER_SIZE as u64, &mut keyblob)
            .map_err(|error| ExtractError::Invalid(format!("truncated DMG key blob: {error}")))?;
        return Ok(PasswordHeader {
            algorithm: BigEndian::read_u32(&header[88..92]),
            key_bits: BigEndian::read_u32(&header[84..88]),
            iterations,
            salt: header[16..16 + salt_len].to_vec(),
            iv: header[52..84].to_vec(),
            keyblob,
        });
    }
    Err(ExtractError::Unsupported(
        "DMG has no password key header".to_owned(),
    ))
}

fn parse(artifact: &Artifact) -> Result<AppleDmgV2Des, ExtractError> {
    let source = artifact.primary();
    let mut header = vec![0; HEADER_SIZE];
    source.read_exact_at(0, &mut header).map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if &header[..8] != MAGIC {
        return Err(ExtractError::Unsupported("not an encrypted DMG".to_owned()));
    }
    let datasize = BigEndian::read_u64(&number::<8>(&header, 56)?);
    let dataoffset = BigEndian::read_u64(&number::<8>(&header, 64)?);
    let keycount = BigEndian::read_u32(&number::<4>(&header, 72)?);
    let password = password_header(source, keycount)?;
    let PasswordHeader {
        algorithm,
        iterations,
        salt,
        iv: blob_iv,
        keyblob,
        ..
    } = password;
    if algorithm != DES3_ALGORITHM {
        return Err(ExtractError::Unsupported(format!(
            "DMG key blob uses algorithm {algorithm:#x}, not 3DES (0x11), which John's format unwraps; an AES-192 key blob is apple-dmg-v2-aes"
        )));
    }
    let sparsebundle = artifact.member("data").is_some();
    if !sparsebundle && source.len() <= dataoffset {
        return Err(ExtractError::Unsupported(NEEDS_DATA.to_owned()));
    }
    let (chunks, data_size, dataoffset) = if sparsebundle {
        (1, 8192, 0)
    } else if artifact.label().contains(".sparseimage") {
        // The last chunks of a sparse image can be unused, as dmg2john notes.
        (1, 8192, dataoffset)
    } else {
        let chunks = datasize
            .div_ceil(4096)
            .checked_sub(2)
            .ok_or_else(|| ExtractError::Invalid("DMG data size is too small".to_owned()))?;
        let data_size = datasize
            .checked_sub(chunks * 4096)
            .ok_or_else(|| ExtractError::Invalid("invalid DMG data layout".to_owned()))?;
        (chunks, data_size, dataoffset)
    };
    let chunk1_offset = dataoffset
        .checked_add(chunks * 4096)
        .ok_or_else(|| ExtractError::Invalid("DMG data offset overflow".to_owned()))?;
    let chunk1_len = usize::try_from(data_size)
        .map_err(|_| ExtractError::Invalid("DMG chunk is too large".to_owned()))?;
    let data_source = artifact.member("data").unwrap_or(source);
    let mut chunk1 = vec![0; chunk1_len];
    data_source
        .read_exact_at(chunk1_offset, &mut chunk1)
        .map_err(|error| ExtractError::Invalid(format!("cannot read DMG data: {error}")))?;
    let mut chunk2 = [0; 4096];
    data_source
        .read_exact_at(dataoffset, &mut chunk2)
        .map_err(|error| ExtractError::Invalid(format!("cannot read DMG data: {error}")))?;

    Ok(AppleDmgV2Des {
        salt,
        iv: blob_iv,
        key_blob: keyblob,
        chunk_number: u32::try_from(chunks)
            .map_err(|_| ExtractError::Invalid("DMG has too many chunks".to_owned()))?,
        chunk: chunk1,
        first_chunk: Some(chunk2.to_vec()),
        iterations: Some(iterations),
    })
}

const NEEDS_DATA: &str =
    "the token of an encrypted sparse bundle; pass its `bands/0` with `--companion data=PATH`";

const COMPANIONS: &[CompanionSpec] = &[CompanionSpec::optional("data", "sparsebundle data fork")];

impl Extractor for AppleDmgV2DesExtractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn slug(&self) -> &'static str {
        AppleDmgV2Des::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Apple DMG encrcdsa header"),
            Err(ExtractError::Unsupported(reason)) if reason == NEEDS_DATA => Probe::maybe(reason),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
