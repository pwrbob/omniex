//! VirtualBox VDI encryption extraction from .vbox XML.

use std::str;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use byteorder::{ByteOrder, LittleEndian};
use roxmltree::Document;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, found_or};
use crate::types::Virtualbox;
use crate::{HashType, HashValue};

pub struct VirtualboxExtractor;

fn parse(artifact: &Artifact) -> Result<Vec<Virtualbox>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let text = str::from_utf8(&data)
        .map_err(|_| ExtractError::Invalid("VirtualBox XML is not UTF-8".to_owned()))?;
    let document = Document::parse(text)
        .map_err(|error| ExtractError::Invalid(format!("invalid VirtualBox XML: {error}")))?;

    let mut found = Vec::new();
    let mut left_out = Vec::new();
    for property in document.descendants().filter(|node| {
        node.has_tag_name("Property") && node.attribute("name") == Some("CRYPT/KeyStore")
    }) {
        match key_store(property.attribute("value").unwrap_or_default()) {
            Ok(hash) if !found.contains(&hash) => found.push(hash),
            Ok(_) => {}
            Err(error) => left_out.push(error.to_string()),
        }
    }
    found_or(artifact, found, left_out, "no VirtualBox key store found")
}

/// Reads the key store of one disk. VirtualBox wraps the base64 text.
fn key_store(text: &str) -> Result<Virtualbox, ExtractError> {
    let text: String = text.split_ascii_whitespace().collect();
    let blob = STANDARD
        .decode(text)
        .map_err(|_| ExtractError::Invalid("invalid VirtualBox key store base64".to_owned()))?;
    let version = blob.get(4..6).map(LittleEndian::read_u16);
    if blob.get(..4) != Some(b"SCNE") || version != Some(0x100) {
        return Err(ExtractError::Unsupported(
            "unsupported VirtualBox key store version".to_owned(),
        ));
    }
    let rest = &blob[6..];
    if rest.len() < 32 + 32 + 4 + 32 + 4 + 32 + 4 + 32 + 4 + 4 {
        return Err(ExtractError::Invalid(
            "truncated VirtualBox key store".to_owned(),
        ));
    }
    let algo = &rest[..32];
    let kdf = &rest[32..64];
    let final_hash = &rest[68..100];
    let salt2 = &rest[104..136];
    let salt2_iter = LittleEndian::read_u32(&rest[136..140]);
    let salt1 = &rest[140..172];
    let salt1_iter = LittleEndian::read_u32(&rest[172..176]);
    let evp_len = LittleEndian::read_u32(&rest[176..180]) as usize;
    let enc_pass = rest.get(180..180 + evp_len).ok_or_else(|| {
        ExtractError::Invalid("truncated VirtualBox encrypted password".to_owned())
    })?;
    let algorithm = std::str::from_utf8(algo)
        .map_err(|_| ExtractError::Invalid("invalid VirtualBox algorithm".to_owned()))?
        .trim_end_matches('\0');
    let kdf = std::str::from_utf8(kdf)
        .map_err(|_| ExtractError::Invalid("invalid VirtualBox KDF".to_owned()))?
        .trim_end_matches('\0');
    if !matches!(algorithm, "AES-XTS128-PLAIN64" | "AES-XTS256-PLAIN64") || kdf != "PBKDF2-SHA256" {
        return Err(ExtractError::Unsupported(
            "unsupported VirtualBox algorithm or KDF".to_owned(),
        ));
    }

    // The cipher names the size of the disk key, and the salts are always the
    // size of the digest.
    let key_size = if algorithm == "AES-XTS128-PLAIN64" {
        32
    } else {
        64
    };
    if enc_pass.len() != key_size || salt1_iter == 0 || salt2_iter == 0 {
        return Err(ExtractError::Invalid(
            "VirtualBox key store does not match its cipher".to_owned(),
        ));
    }
    let array = |bytes: &[u8]| -> Result<[u8; 32], ExtractError> {
        bytes
            .try_into()
            .map_err(|_| ExtractError::Invalid("truncated VirtualBox key store".to_owned()))
    };
    Ok(Virtualbox {
        iterations: salt1_iter,
        salt: array(salt1)?,
        encrypted_key: enc_pass.to_vec(),
        second_iterations: salt2_iter,
        second_salt: array(salt2)?,
        digest: array(final_hash)?,
    })
}

impl Extractor for VirtualboxExtractor {
    fn slug(&self) -> &'static str {
        Virtualbox::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("VirtualBox encrypted key store"),
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
