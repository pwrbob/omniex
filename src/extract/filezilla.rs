//! FileZilla Server configuration extraction.

use std::str;

use roxmltree::Node;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, found_or, parse_xml};
use crate::parse;
use crate::types::FilezillaServer;
use crate::{HashType, HashValue};

pub struct FileZillaServerExtractor;

/// FileZilla Server salts have 64 printable characters.
const SALT_LENGTH: usize = 64;

fn user_hash(user: Node) -> Result<FilezillaServer, String> {
    let option = |name: &str| {
        user.children()
            .find(|node| node.has_tag_name("Option") && node.attribute("Name") == Some(name))
            .and_then(|node| node.text())
            .map(str::trim)
    };
    let digest = option("Pass").unwrap_or_default().to_ascii_lowercase();
    let digest = parse::decode_hex_field::<64>(&digest, 0, "digest")
        .map_err(|error| format!("invalid FileZilla digest: {error}"))?;
    let salt = option("Salt").unwrap_or_default();
    if salt.len() != SALT_LENGTH {
        return Err(format!(
            "FileZilla salt has {} characters, not {SALT_LENGTH}",
            salt.len()
        ));
    }
    Ok(FilezillaServer {
        digest,
        salt: salt.to_owned(),
    })
}

fn hashes(artifact: &Artifact) -> Result<Vec<FilezillaServer>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let text = str::from_utf8(&data)
        .map_err(|_| ExtractError::Invalid("FileZilla configuration is not UTF-8".to_owned()))?;
    let document = parse_xml(text)
        .map_err(|error| ExtractError::Invalid(format!("invalid FileZilla XML: {error}")))?;
    if !document.root_element().has_tag_name("FileZillaServer") {
        return Err(ExtractError::Unsupported(
            "not a FileZilla Server configuration".to_owned(),
        ));
    }

    let mut found = Vec::new();
    let mut left_out = Vec::new();
    for user in document
        .descendants()
        .filter(|node| node.has_tag_name("User"))
    {
        match user_hash(user) {
            Ok(hash) => found.push(hash),
            Err(reason) => {
                let name = user.attribute("Name").unwrap_or_default().escape_debug();
                left_out.push(format!("FileZilla user `{name}`: {reason}"));
            }
        }
    }
    found_or(
        artifact,
        found,
        left_out,
        "no supported FileZilla Server hashes found",
    )
}

impl Extractor for FileZillaServerExtractor {
    fn slug(&self) -> &'static str {
        FilezillaServer::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match hashes(artifact) {
            Ok(_) => Probe::yes("FileZilla Server XML root"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(hashes(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
