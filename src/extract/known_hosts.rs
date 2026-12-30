//! SSH hashed known_hosts extraction.

use std::str;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::KnownHosts;
use crate::{HashType, HashValue, Parse, ParseOptions};

pub struct KnownHostsExtractor;

fn hashed_entry(line: &[u8]) -> Option<KnownHosts> {
    // `@revoked` and `@cert-authority` stand in front of the host.
    let token = line
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty())
        .find(|word| !word.starts_with(b"@"))?;
    let token = str::from_utf8(token).ok()?;
    KnownHosts::parse(&format!("$known_hosts${token}"), &ParseOptions::default()).ok()
}

fn entries(data: &[u8]) -> impl Iterator<Item = KnownHosts> {
    data.split(|byte| *byte == b'\n').filter_map(hashed_entry)
}

impl Extractor for KnownHostsExtractor {
    fn slug(&self) -> &'static str {
        KnownHosts::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let artifact = match artifact.text_prefix(super::TEXT_PROBE_PREFIX) {
            Ok(prefix) => prefix,
            Err(error) => return Probe::maybe(format!("cannot read artifact: {error}")),
        };
        let artifact = &artifact;
        let data = match artifact.primary().read_all() {
            Ok(data) => data,
            Err(error) => return Probe::maybe(format!("cannot read artifact: {error}")),
        };
        if entries(&data).next().is_some() {
            Probe::yes("hashed SSH known_hosts entry")
        } else {
            Probe::No
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let data = artifact.primary().read_all().map_err(|error| {
            ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
        })?;
        let hashes: Extracted = entries(&data)
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect();
        if hashes.is_empty() {
            return Err(ExtractError::Unsupported(
                "no hashed known_hosts entries found".to_owned(),
            ));
        }
        Ok(hashes)
    }
}
