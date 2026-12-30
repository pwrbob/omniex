//! Signal Android secure preference extraction.
//!
//! Old versions kept the master secret, encrypted with the passphrase, in
//! `SecureSMS-Preferences.xml`. Backup files are another format, whose key is
//! no user password.

use std::str;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use roxmltree::Node;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, json};
use crate::types::Signal;
use crate::{HashType, HashValue};

pub struct SignalExtractor;

/// The value of a preference by its name, or of the only one of its kind.
fn preference<'a>(map: Node<'a, '_>, tag: &str, name: &str) -> Option<&'a str> {
    let nodes = || {
        map.children()
            .filter(|node| node.is_element() && node.has_tag_name(tag))
    };
    nodes()
        .find(|node| node.attribute("name") == Some(name))
        .or_else(|| nodes().next().filter(|_| nodes().count() == 1))
        .and_then(|node| node.attribute("value"))
        .map(str::trim)
}

fn string_field<'a>(map: Node<'a, '_>, name: &str) -> Option<&'a str> {
    map.children()
        .filter(|node| node.is_element() && node.has_tag_name("string"))
        .find(|node| node.attribute("name") == Some(name))
        .and_then(|node| node.text())
        .map(str::trim)
}

fn decode(value: &str, field: &str) -> Result<Vec<u8>, ExtractError> {
    STANDARD
        .decode(value)
        .map_err(|_| ExtractError::Invalid(format!("invalid Signal {field} base64")))
}

fn record(map: Node) -> Result<Option<Signal>, ExtractError> {
    let Some(master_secret) = string_field(map, "master_secret") else {
        return Ok(None);
    };
    if preference(map, "boolean", "passphrase_initialized") == Some("false") {
        return Ok(None);
    }
    let iterations = preference(map, "int", "passphrase_iterations")
        .ok_or_else(|| ExtractError::Invalid("missing Signal password iteration count".to_owned()))?
        .parse::<u32>()
        .map_err(|_| ExtractError::Invalid("invalid Signal password iteration count".to_owned()))?;

    let encryption_salt = string_field(map, "encryption_salt")
        .ok_or_else(|| ExtractError::Invalid("missing Signal encryption salt".to_owned()))?;
    let mac_salt = string_field(map, "mac_salt")
        .ok_or_else(|| ExtractError::Invalid("missing Signal MAC salt".to_owned()))?;

    let salt: [u8; 16] = decode(encryption_salt, "encryption salt")?
        .try_into()
        .map_err(|_| ExtractError::Invalid("Signal encryption salt is not 16 bytes".to_owned()))?;
    let digest: [u8; 16] = decode(mac_salt, "MAC salt")?
        .try_into()
        .map_err(|_| ExtractError::Invalid("Signal MAC salt is not 16 bytes".to_owned()))?;
    let secret = decode(master_secret, "master secret")?;
    let (master_secret, mac) = Signal::split_secret(&secret).ok_or_else(|| {
        ExtractError::Invalid("Signal master secret has an invalid length".to_owned())
    })?;

    Ok(Some(Signal {
        iterations,
        encryption_salt: salt,
        mac_salt: digest,
        master_secret,
        mac,
    }))
}

/// Whether XML is worth parsing. The parser's time grows with the cube of
/// nested namespace declarations and the square of a tag's attributes, of
/// which preference files have none and two.
fn plain_xml(text: &str) -> bool {
    const MAX_ATTRIBUTES: usize = 64;
    text.contains("master_secret")
        && !text.contains("xmlns")
        && text
            .split('<')
            .all(|tag| tag.bytes().filter(|byte| *byte == b'=').count() <= MAX_ATTRIBUTES)
}

fn parse(artifact: &Artifact) -> Result<Vec<Signal>, ExtractError> {
    let none = || {
        ExtractError::Unsupported(
            "no Signal password record found; only the `SecureSMS-Preferences.xml` of old \
             Android versions can be read, not backups"
                .to_owned(),
        )
    };
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let text = str::from_utf8(json::skip_bom(&data))
        .ok()
        .filter(|text| plain_xml(text))
        .ok_or_else(none)?;
    let document = roxmltree::Document::parse(text).map_err(|error| {
        ExtractError::Invalid(format!("invalid Signal preferences XML: {error}"))
    })?;

    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    for map in document
        .descendants()
        .filter(|node| node.is_element() && node.has_tag_name("map"))
    {
        match record(map) {
            Ok(hash) => hashes.extend(hash),
            Err(error) => {
                left_out.add(format!(
                    "Signal password records that cannot be used: {error}"
                ));
            }
        }
    }
    left_out.report(artifact, !hashes.is_empty())?;
    if hashes.is_empty() {
        return Err(none());
    }
    Ok(hashes)
}

impl Extractor for SignalExtractor {
    fn slug(&self) -> &'static str {
        Signal::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("Signal Android secure preferences"),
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
