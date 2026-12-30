//! LDAP LDIF password attribute extraction.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, for_each_list_part, probe_text};
use crate::types::{LdapSha1, LdapSsha1, LdapSsha256, LdapSsha512};
use crate::{HashType, HashValue, Parse, ParseOptions};

pub struct LdapSha1Extractor;
pub struct LdapSsha1Extractor;
pub struct LdapSsha256Extractor;
pub struct LdapSsha512Extractor;

const ATTRIBUTE: &str = "userPassword:";

fn values(artifact: &Artifact) -> Result<Vec<String>, ExtractError> {
    let mut values = Vec::new();
    for_each_list_part(artifact, "LDIF file", |part| collect(part, &mut values))?;
    Ok(values)
}

fn collect(text: &str, values: &mut Vec<String>) {
    // RFC 2849: a line that starts with a space continues the one before.
    let text = text.replace("\r\n", "\n").replace("\n ", "");
    for line in text.lines() {
        let Some((name, rest)) = line.split_at_checked(ATTRIBUTE.len()) else {
            continue;
        };
        if !name.eq_ignore_ascii_case(ATTRIBUTE) {
            continue;
        }
        let value = if let Some(encoded) = rest.strip_prefix(':') {
            STANDARD
                .decode(encoded.trim())
                .ok()
                .and_then(|value| String::from_utf8(value).ok())
        } else {
            Some(rest.trim().to_owned())
        };
        if let Some(value) = value {
            values.push(value);
        }
    }
}

fn extract<T: Parse>(artifact: &Artifact) -> Result<Vec<T>, ExtractError> {
    let opts = ParseOptions::default();
    let mut hashes = Vec::new();
    for value in values(artifact)? {
        if let Ok(hash) = T::parse(&value, &opts) {
            hashes.push(hash);
        }
    }
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no matching LDAP password attributes found".to_owned(),
        ));
    }
    Ok(hashes)
}

fn probe<T: Parse>(artifact: &Artifact) -> Probe {
    probe_text(artifact, "LDAP LDIF password attribute", extract::<T>)
}

impl Extractor for LdapSha1Extractor {
    fn slug(&self) -> &'static str {
        LdapSha1::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        probe::<LdapSha1>(artifact)
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract::<LdapSha1>(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}

impl Extractor for LdapSsha1Extractor {
    fn slug(&self) -> &'static str {
        LdapSsha1::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        probe::<LdapSsha1>(artifact)
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract::<LdapSsha1>(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}

impl Extractor for LdapSsha256Extractor {
    fn slug(&self) -> &'static str {
        LdapSsha256::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        probe::<LdapSsha256>(artifact)
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract::<LdapSsha256>(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}

impl Extractor for LdapSsha512Extractor {
    fn slug(&self) -> &'static str {
        LdapSsha512::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        probe::<LdapSsha512>(artifact)
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract::<LdapSsha512>(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
