//! RACF KDFAES passphrase record extraction.

use std::str;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::RacfKdfaesPassphrase;
use crate::{HashType, HashValue, Parse, ParseOptions};

pub struct RacfKdfaesPassphraseExtractor;

const PREFIX: &str = "$racf-kdfaes$*";
/// Longer than any valid record, so that repeated prefixes without an end are
/// not read to the end of the file each time.
const MAX_RECORD: usize = 160;

fn header(value: &str) -> Option<&str> {
    value.strip_prefix(PREFIX)?.split('*').nth(1)
}

fn passphrase_header_shape(header: &str) -> bool {
    header.len() == 32 && header.starts_with("E7D7E66D0001") && header.as_bytes()[12] == b'4'
}

fn parse(artifact: &Artifact) -> Result<Vec<RacfKdfaesPassphrase>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let text = str::from_utf8(&data)
        .map_err(|_| ExtractError::Invalid("RACF record export is not UTF-8".to_owned()))?;

    let opts = ParseOptions::default();
    let mut hashes = Vec::new();
    let mut malformed = Vec::new();
    for (index, _) in text.match_indices(PREFIX) {
        let rest = &text[index..];
        let end = rest
            .char_indices()
            .find(|(index, character)| {
                *index >= MAX_RECORD
                    || character.is_whitespace()
                    || matches!(character, '"' | '\'' | ',' | ';' | '<' | '>')
            })
            .map_or(rest.len(), |(index, _)| index);
        let candidate = &rest[..end];
        if let Ok(hash) = RacfKdfaesPassphrase::parse(candidate, &opts) {
            hashes.push(hash);
        } else if header(candidate).is_some_and(passphrase_header_shape) {
            malformed.push(format!(
                "invalid RACF KDFAES passphrase record `{candidate}`"
            ));
        }
    }

    if hashes.is_empty() {
        return Err(match malformed.into_iter().next() {
            Some(reason) => ExtractError::Invalid(reason),
            None => ExtractError::Unsupported("no RACF KDFAES passphrase record found".to_owned()),
        });
    }
    for reason in malformed {
        artifact.note_skipped(reason);
    }
    Ok(hashes)
}

impl Extractor for RacfKdfaesPassphraseExtractor {
    fn slug(&self) -> &'static str {
        RacfKdfaesPassphrase::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("RACF KDFAES passphrase record"),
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
