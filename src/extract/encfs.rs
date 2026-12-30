//! EncFS configuration extraction.

use std::str;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use roxmltree::{Document, Node};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, parse_xml};
use crate::types::{ENCFS_MAX_DATA, ENCFS_MAX_SALT, Encfs};
use crate::{HashType, HashValue};

pub struct EncfsExtractor;

fn text<'a>(document: &'a Document, tag: &str) -> Option<&'a str> {
    document
        .descendants()
        .find(|node| node.is_element() && node.has_tag_name(tag))
        .and_then(|node: Node<'a, 'a>| node.text())
        .map(str::trim)
}

fn values(document: &Document) -> Result<Encfs, ExtractError> {
    let cipher = text(document, "name")
        .ok_or_else(|| ExtractError::Invalid("missing EncFS cipher name".to_owned()))?;
    if !cipher.to_ascii_uppercase().contains("AES") {
        return Err(ExtractError::Unsupported(format!(
            "unsupported EncFS cipher `{cipher}`"
        )));
    }
    let number = |tag: &str| -> Result<u32, ExtractError> {
        text(document, tag)
            .ok_or_else(|| ExtractError::Invalid(format!("missing EncFS {tag}")))?
            .parse::<u32>()
            .map_err(|_| ExtractError::Invalid(format!("invalid EncFS {tag}")))
    };
    let key_size = number("keySize")?;
    let iterations = number("kdfIterations")?;
    let salt_len = number("saltLen")? as usize;
    let data_len = number("encodedKeySize")? as usize;

    let decode = |tag: &str| -> Result<Vec<u8>, ExtractError> {
        let value = text(document, tag)
            .ok_or_else(|| ExtractError::Invalid(format!("missing EncFS {tag}")))?;
        let value: String = value.split_whitespace().collect();
        STANDARD
            .decode(value)
            .map_err(|_| ExtractError::Invalid(format!("invalid EncFS {tag} base64")))
    };
    let salt = decode("saltData")?;
    let data = decode("encodedKeyData")?;
    if salt.len() != salt_len {
        return Err(ExtractError::Invalid(
            "EncFS salt length does not match saltLen".to_owned(),
        ));
    }
    if data.len() != data_len {
        return Err(ExtractError::Invalid(
            "EncFS key length does not match encodedKeySize".to_owned(),
        ));
    }

    if !(128..=256).contains(&key_size)
        || iterations == 0
        || salt.len() > ENCFS_MAX_SALT
        || data.len() > ENCFS_MAX_DATA
    {
        return Err(ExtractError::Unsupported(
            "EncFS key parameters are out of range".to_owned(),
        ));
    }
    Ok(Encfs {
        key_size,
        iterations,
        cipher: 0,
        salt,
        data,
    })
}

fn parse(artifact: &Artifact) -> Result<Encfs, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let text = str::from_utf8(&data)
        .map_err(|_| ExtractError::Invalid("EncFS configuration is not UTF-8".to_owned()))?;
    let document = parse_xml(text)
        .map_err(|error| ExtractError::Invalid(format!("invalid EncFS XML: {error}")))?;
    values(&document)
}

impl Extractor for EncfsExtractor {
    fn slug(&self) -> &'static str {
        Encfs::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("EncFS configuration"),
            Err(ExtractError::Invalid(_) | ExtractError::Unsupported(_)) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
