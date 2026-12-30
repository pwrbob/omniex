//! Flask signed session cookie extraction.

use std::collections::HashSet;
use std::str;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe};
use crate::types::FlaskSession;
use crate::{HashType, HashValue, Parse, ParseOptions};

pub struct FlaskSessionExtractor;

fn decode(segment: &str) -> Option<Vec<u8>> {
    if segment.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD.decode(segment.trim_end_matches('=')).ok()
}

/// Reads a cookie, or says why one is left out. `None` is other text.
fn cookie(candidate: &str) -> Option<Result<FlaskSession, String>> {
    // Flask puts a dot in front of a compressed payload.
    let compressed = candidate.starts_with('.');
    let parts = candidate
        .strip_prefix('.')
        .unwrap_or(candidate)
        .split('.')
        .collect::<Vec<_>>();
    if parts.len() != 3 {
        return None;
    }
    let payload = decode(parts[0])?;
    let timestamp = decode(parts[1])?;
    if !(3..=8).contains(&timestamp.len()) || timestamp.iter().all(|byte| *byte == 0) {
        return None;
    }
    if compressed {
        let zlib = payload.starts_with(&[0x78]) && decode(parts[2])?.len() == 20;
        return zlib
            .then(|| Err("compressed Flask session cookies, which no tool reads".to_owned()));
    }
    if !payload.starts_with(b"{") || !serde_json::from_slice::<Value>(&payload).ok()?.is_object() {
        return None;
    }
    match FlaskSession::parse(candidate, &ParseOptions::default()) {
        Ok(hash) => Some(Ok(hash)),
        Err(_) if decode(parts[2])?.len() != 20 => None,
        Err(error) => Some(Err(format!(
            "Flask session cookies that hashcat does not read: {}",
            error.message
        ))),
    }
}

fn read(artifact: &Artifact) -> Result<(Vec<FlaskSession>, LeftOut), ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let text = str::from_utf8(&data)
        .map_err(|_| ExtractError::Invalid("Flask session cookie file is not UTF-8".to_owned()))?;
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    let mut seen = HashSet::new();
    for raw in text.split(|character: char| {
        character.is_whitespace() || matches!(character, ';' | '"' | '\'' | ',' | '<' | '>')
    }) {
        let token = raw.rsplit('=').next().unwrap_or(raw);
        let token = token.trim_matches(|character: char| {
            matches!(character, '&' | ':' | '\\' | ')' | '(' | '[' | ']')
        });
        let Some(result) = cookie(token) else {
            continue;
        };
        if !seen.insert(token) {
            continue;
        }
        match result {
            Ok(hash) => hashes.push(hash),
            Err(reason) => left_out.add(reason),
        }
    }
    if hashes.is_empty() && left_out.is_empty() {
        return Err(ExtractError::Unsupported(
            "no Flask signed session cookie found".to_owned(),
        ));
    }
    Ok((hashes, left_out))
}

impl Extractor for FlaskSessionExtractor {
    fn slug(&self) -> &'static str {
        FlaskSession::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match read(artifact) {
            Ok((hashes, left_out)) => match left_out.report(artifact, !hashes.is_empty()) {
                Ok(()) => Probe::yes("Flask signed session cookie"),
                Err(error) => Probe::unsupported(error.to_string()),
            },
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (hashes, left_out) = read(artifact)?;
        left_out.report(artifact, !hashes.is_empty())?;
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
