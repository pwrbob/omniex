//! JSON Web Token extraction.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, TEXT_PROBE_PREFIX, read_text};
use crate::types::Jwt;
use crate::{HashType, HashValue, Parse, ParseOptions};

pub struct JwtExtractor;

/// The tokens in a text, such as a list, a log or an HTTP header. Tokens with
/// an HMAC signature are preferred; the tools read no other.
fn tokens(artifact: &Artifact) -> Result<Vec<Jwt>, ExtractError> {
    let text = read_text(artifact, "JWT file")?;
    let opts = ParseOptions::default();
    let mut hmac = Vec::new();
    let mut others = Vec::new();
    for piece in text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | '='))
    }) {
        // A name such as `token=` may stand before it.
        let piece = piece.trim_matches(['.', '=']);
        let piece = piece.rsplit_once('=').map_or(piece, |(_, value)| value);
        let Ok(jwt) = Jwt::parse(piece, &opts) else {
            continue;
        };
        match classify(&jwt) {
            Probe::Yes(_) if !hmac.contains(&jwt) => hmac.push(jwt),
            Probe::Maybe(reason) => others.push((jwt, reason)),
            _ => {}
        }
    }
    if hmac.is_empty() {
        if others.is_empty() {
            return Err(ExtractError::Invalid("invalid JWT".to_owned()));
        }
        return Ok(others.into_iter().map(|(jwt, _)| jwt).collect());
    }
    for (_, reason) in others {
        artifact.note_skipped(reason);
    }
    Ok(hmac)
}

fn decode(segment: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(segment.trim_end_matches('=')).ok()
}

fn classify(jwt: &Jwt) -> Probe {
    let Some(header) =
        decode(&jwt.header).and_then(|data| serde_json::from_slice::<Value>(&data).ok())
    else {
        return Probe::No;
    };
    let Some(payload) =
        decode(&jwt.payload).and_then(|data| serde_json::from_slice::<Value>(&data).ok())
    else {
        return Probe::No;
    };
    if !header.is_object() || !payload.is_object() {
        return Probe::No;
    }
    let Some(algorithm) = header.get("alg").and_then(Value::as_str) else {
        return Probe::No;
    };
    let expected = match algorithm {
        "HS256" => 32,
        "HS384" => 48,
        "HS512" => 64,
        _ => {
            return Probe::maybe(format!(
                "JWT structure with unsupported signing algorithm `{algorithm}`"
            ));
        }
    };
    if jwt.signature.len() != expected {
        return Probe::No;
    }
    Probe::yes("JWT HMAC header, payload, and signature structure")
}

impl Extractor for JwtExtractor {
    fn slug(&self) -> &'static str {
        Jwt::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        artifact
            .text_prefix(TEXT_PROBE_PREFIX)
            .ok()
            .and_then(|prefix| tokens(&prefix).ok())
            .and_then(|tokens| tokens.first().map(classify))
            .unwrap_or(Probe::No)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(tokens(artifact)?
            .into_iter()
            .map(|jwt| Box::new(jwt) as Box<dyn HashValue>)
            .collect())
    }
}
