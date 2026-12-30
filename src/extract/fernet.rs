//! Fernet token extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, probe_text, read_text};
use crate::types::Fernet;
use crate::{HashType, HashValue, Parse, ParseOptions};

pub struct FernetExtractor;

/// The tokens in a text, such as a list, a log or a configuration.
fn tokens(artifact: &Artifact) -> Result<Vec<Fernet>, ExtractError> {
    let text = read_text(artifact, "Fernet token file")?;
    let opts = ParseOptions::default();
    let mut found = Vec::new();
    for piece in text.split(|character: char| {
        !(character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '='))
    }) {
        // Version 0x80 makes every token start with these characters.
        let Some(start) = piece.find("gAAAA") else {
            continue;
        };
        if let Ok(token) = Fernet::parse(&piece[start..], &opts)
            && !found.contains(&token)
        {
            found.push(token);
        }
    }
    if found.is_empty() {
        return Err(ExtractError::Invalid("invalid Fernet token".to_owned()));
    }
    Ok(found)
}

impl Extractor for FernetExtractor {
    fn slug(&self) -> &'static str {
        Fernet::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        probe_text(artifact, "Fernet token structure", tokens)
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(tokens(artifact)?
            .into_iter()
            .map(|token| Box::new(token) as Box<dyn HashValue>)
            .collect())
    }
}
