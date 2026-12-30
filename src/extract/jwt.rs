//! JSON Web Token extraction.

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, TEXT_PROBE_PREFIX, read_text};
use crate::types::Jwt;
use crate::{HashType, HashValue, Parse, ParseOptions};

pub struct JwtExtractor;

fn decode(segment: &str) -> Option<Value> {
    let data = URL_SAFE_NO_PAD.decode(segment).ok()?;
    serde_json::from_slice(&data).ok().filter(Value::is_object)
}

/// Reads one token, or returns why no tool takes it. Anything that is no token
/// gives `None`.
fn token(text: &str) -> Option<Result<Jwt, String>> {
    let mut segments = text.split('.');
    let (header, payload, _) = (segments.next()?, segments.next()?, segments.next()?);
    let header = decode(header)?;
    decode(payload)?;
    let algorithm = header.get("alg")?.as_str()?;
    let length = match algorithm {
        "HS256" => 32,
        "HS384" => 48,
        "HS512" => 64,
        _ => {
            return Some(Err(format!(
                "a JWT signed with `{}`, not with a password",
                algorithm.escape_debug()
            )));
        }
    };
    match Jwt::parse(text, &ParseOptions::default()) {
        Ok(jwt) if jwt.signature.len() == length => Some(Ok(jwt)),
        Ok(_) => None,
        Err(error) => Some(Err(format!("a JWT that hashcat does not read: {error}"))),
    }
}

/// The tokens in a text, such as a list, a log or an HTTP header.
fn tokens(artifact: &Artifact) -> Result<Vec<Jwt>, ExtractError> {
    let text = read_text(artifact, "JWT file")?;
    let mut found = Vec::new();
    let mut left_out = Vec::new();
    let mut seen = HashSet::new();
    for piece in text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | '='))
    }) {
        // A name such as `token=` may stand before it.
        let piece = piece.trim_matches(['.', '=']);
        let piece = piece.rsplit_once('=').map_or(piece, |(_, value)| value);
        if !seen.insert(piece) {
            continue;
        }
        match token(piece) {
            Some(Ok(jwt)) => found.push(jwt),
            Some(Err(reason)) => left_out.push(reason),
            None => {}
        }
    }
    if found.is_empty()
        && let Some(reason) = left_out.first()
    {
        return Err(ExtractError::Unsupported(reason.clone()));
    }
    if found.is_empty() {
        return Err(ExtractError::Invalid("invalid JWT".to_owned()));
    }
    for reason in left_out {
        artifact.note_skipped(reason);
    }
    Ok(found)
}

impl Extractor for JwtExtractor {
    fn slug(&self) -> &'static str {
        Jwt::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match artifact.text_prefix(TEXT_PROBE_PREFIX) {
            Ok(prefix) => match tokens(&prefix) {
                Ok(_) => Probe::yes("JWT HMAC header, payload, and signature structure"),
                Err(ExtractError::Unsupported(reason)) => Probe::unsupported(reason),
                Err(ExtractError::Invalid(_)) => Probe::No,
            },
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(tokens(artifact)?
            .into_iter()
            .map(|jwt| Box::new(jwt) as Box<dyn HashValue>)
            .collect())
    }
}
