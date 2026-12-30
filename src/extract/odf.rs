//! OpenDocument encrypted package extraction.

use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use roxmltree::Node;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Odf;
use crate::{HashType, HashValue};

pub struct OdfExtractor;

/// Largest `META-INF/manifest.xml` accepted.
///
/// A manifest holds one short entry per package member, so this allows tens
/// of thousands of encrypted members while keeping the parsed tree small.
const MANIFEST_LIMIT: u64 = 8 * 1024 * 1024;

fn attribute<'a>(node: Node<'a, 'a>, name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|attribute| attribute.name() == name)
        .map(|attribute| attribute.value())
}

fn child<'a>(node: Node<'a, 'a>, tag: &str) -> Option<Node<'a, 'a>> {
    node.children()
        .find(|child| child.is_element() && child.tag_name().name() == tag)
}

fn nested_required<'a>(node: Node<'a, 'a>, tag: &str, name: &str) -> Result<&'a str, ExtractError> {
    child(node, tag)
        .and_then(|child| attribute(child, name))
        .or_else(|| attribute(node, name))
        .ok_or_else(|| ExtractError::Invalid(format!("missing ODF manifest attribute `{name}`")))
}

/// One encrypted member of the package: its name and `encryption-data`.
struct Entry<'a> {
    name: &'a str,
    data: Node<'a, 'a>,
}

const CONTENT: &str = "content.xml";
/// Bytes of a member that the checksum covers and the tools hash.
const HASHED: u64 = 1024;
/// ODF 1.0 and 1.1 leave out the start key generation and the key size, and
/// StarOffice's format the checksum type; they mean these.
const DEFAULT_DIGEST: &str = "SHA1";
const DEFAULT_KEY_SIZE: u32 = 16;

fn digest_type(name: &str, what: &str) -> Result<u8, ExtractError> {
    let upper = name.to_ascii_uppercase();
    if upper.contains("SHA256") {
        Ok(1)
    } else if upper.contains("SHA1") {
        Ok(0)
    } else {
        Err(ExtractError::Unsupported(format!(
            "unsupported ODF {what} `{name}`"
        )))
    }
}

fn nested<'a>(node: Node<'a, 'a>, tag: &str, name: &str) -> Option<&'a str> {
    child(node, tag)
        .and_then(|child| attribute(child, name))
        .or_else(|| attribute(node, name))
}

fn parse_entry(archive: &mut Archive<'_>, entry: &Entry<'_>) -> Result<Odf, ExtractError> {
    let encryption = entry.data;
    if nested(encryption, "key-derivation", "key-derivation-name") == Some("PGP") {
        return Err(ExtractError::Unsupported(
            "the OpenDocument file is encrypted for OpenPGP keys, not with a password".to_owned(),
        ));
    }
    let algorithm = nested_required(encryption, "algorithm", "algorithm-name")?;
    let cipher_type = if algorithm.contains("aes256-cbc") {
        1
    } else if algorithm.contains("Blowfish CFB") || algorithm.ends_with("#blowfish") {
        0
    } else {
        return Err(ExtractError::Unsupported(format!(
            "unsupported ODF algorithm `{algorithm}`"
        )));
    };
    let checksum_type = digest_type(
        attribute(encryption, "checksum-type").unwrap_or(DEFAULT_DIGEST),
        "checksum",
    )?;
    let start_key_type = digest_type(
        nested(
            encryption,
            "start-key-generation",
            "start-key-generation-name",
        )
        .unwrap_or(DEFAULT_DIGEST),
        "start-key generation",
    )?;
    if start_key_type != checksum_type {
        return Err(ExtractError::Unsupported(
            "unsupported combination of ODF checksum and start-key algorithms".to_owned(),
        ));
    }
    let number = |name: &str| {
        nested(encryption, "key-derivation", name)
            .map(|value| {
                value
                    .parse::<u32>()
                    .map_err(|_| ExtractError::Invalid(format!("invalid ODF `{name}`")))
            })
            .transpose()
    };
    let iterations = number("iteration-count")?.ok_or_else(|| {
        ExtractError::Invalid("missing ODF manifest attribute `iteration-count`".to_owned())
    })?;
    let key_size = number("key-size")?.unwrap_or(DEFAULT_KEY_SIZE);
    let decode = |tag: &str, name: &str| -> Result<Vec<u8>, ExtractError> {
        STANDARD
            .decode(nested_required(encryption, tag, name)?)
            .map_err(|_| ExtractError::Invalid(format!("invalid ODF `{name}`")))
    };
    let checksum = decode("key-derivation", "checksum")?;
    let iv = decode("algorithm", "initialisation-vector")?;
    let salt = decode("key-derivation", "salt")?;

    let member = archive
        .by_name(entry.name)
        .map_err(|_| ExtractError::Invalid(format!("missing ODF {}", entry.name)))?;
    let size = member.size();
    let mut content = Vec::new();
    member
        .take(HASHED)
        .read_to_end(&mut content)
        .map_err(|error| ExtractError::Invalid(format!("cannot read ODF content: {error}")))?;

    if cipher_type != checksum_type || iv.len() > 16 || salt.len() > 32 {
        return Err(ExtractError::Unsupported(
            "unsupported combination of ODF algorithms or value sizes".to_owned(),
        ));
    }
    // AES members end with 1 to 16 bytes of padding, which the checksum does
    // not cover but the tools hash when it is among the first 1024 bytes.
    let enough = if cipher_type == 1 {
        size > HASHED
    } else {
        size >= HASHED
    };
    if !enough {
        return Err(ExtractError::Unsupported(format!(
            "the encrypted OpenDocument file has no member of at least {HASHED} bytes, which hashcat and John need"
        )));
    }
    Ok(Odf {
        algorithm: cipher_type,
        iterations,
        key_size: u8::try_from(key_size)
            .ok()
            .filter(|size| matches!(size, 16 | 32))
            .ok_or_else(|| ExtractError::Unsupported("unsupported ODF key size".to_owned()))?,
        checksum,
        iv,
        salt,
        original_length: 0,
        data: content,
    })
}

type Archive<'a> = zip::ZipArchive<bounded::SourceReader<'a>>;

fn open(source: &dyn ReadAt) -> Result<(Archive<'_>, String), ExtractError> {
    let mut archive = zip::ZipArchive::new(bounded::SourceReader::new(source))
        .map_err(|error| ExtractError::Invalid(format!("invalid ODF ZIP: {error}")))?;
    let entry = archive
        .by_name("META-INF/manifest.xml")
        .map_err(|_| ExtractError::Unsupported("missing ODF manifest".to_owned()))?;
    let manifest = bounded::read_limited_string(entry, MANIFEST_LIMIT, "ODF manifest")?;
    Ok((archive, manifest))
}

/// Reads the first member that gives a usable hash; all have the same
/// password. `None` is a document that is not encrypted.
fn parse_manifest(archive: &mut Archive<'_>, manifest: &str) -> Result<Option<Odf>, ExtractError> {
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..roxmltree::ParsingOptions::default()
    };
    let document = roxmltree::Document::parse_with_options(manifest, options)
        .map_err(|error| ExtractError::Invalid(format!("invalid ODF manifest XML: {error}")))?;
    let mut entries = Vec::new();
    for node in document
        .descendants()
        .filter(|node| node.is_element() && node.tag_name().name() == "file-entry")
    {
        let Some(name) = attribute(node, "full-path") else {
            continue;
        };
        if name == "encrypted-package" {
            return Err(ExtractError::Unsupported(
                "unsupported encrypted ODF package".to_owned(),
            ));
        }
        if let Some(data) = node
            .descendants()
            .find(|node| node.is_element() && node.tag_name().name() == "encryption-data")
        {
            entries.push(Entry { name, data });
        }
    }
    entries.sort_by_key(|entry| entry.name != CONTENT);
    let mut first_error = None;
    for entry in &entries {
        match parse_entry(archive, entry) {
            Ok(hash) => return Ok(Some(hash)),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    first_error.map_or(Ok(None), Err)
}

impl Extractor for OdfExtractor {
    fn slug(&self) -> &'static str {
        Odf::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let Ok((mut archive, manifest)) = open(artifact.primary()) else {
            return Probe::No;
        };
        match parse_manifest(&mut archive, &manifest) {
            Ok(Some(_)) => Probe::yes("encrypted OpenDocument manifest"),
            Ok(None) => Probe::No,
            Err(ExtractError::Unsupported(reason)) => Probe::unsupported(reason),
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (mut archive, manifest) = open(artifact.primary())?;
        let hash = parse_manifest(&mut archive, &manifest)?.ok_or_else(|| {
            ExtractError::Unsupported("the OpenDocument file is not encrypted".to_owned())
        })?;
        Ok(vec![Box::new(hash) as Box<dyn HashValue>])
    }
}
