//! RACF CRACF.TXT extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, read_list, text_start};
use crate::parse;
use crate::types::Racf;
use crate::{HashType, HashValue};

pub struct RacfExtractor;

/// Whether a word can be a RACF user ID, which is also the salt.
fn is_user(word: &str) -> bool {
    (1..=8).contains(&word.len())
        && !word.starts_with(|first: char| first.is_ascii_digit())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'#' | b'$' | b'@'))
}

fn parse(artifact: &Artifact) -> Result<Vec<Racf>, ExtractError> {
    let text = read_list(artifact, "CRACF.TXT")?;
    let mut hashes = Vec::new();
    for line in text.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 {
            continue;
        }
        let salt = fields[0];
        let digest = fields[fields.len() - 1];
        if !is_user(salt) || digest.len() != 16 {
            continue;
        }
        let Ok(digest) = parse::decode_hex_field::<8>(digest, 0, "digest") else {
            continue;
        };
        hashes.push(Racf {
            salt: salt.to_owned(),
            digest,
        });
    }
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no RACF records found".to_owned(),
        ));
    }
    Ok(hashes)
}

impl Extractor for RacfExtractor {
    fn slug(&self) -> &'static str {
        Racf::SLUG
    }
    fn probe(&self, artifact: &Artifact) -> Probe {
        let Some(start) = text_start(artifact) else {
            return Probe::No;
        };
        let (Ok(found), Ok(text)) = (parse(&start), read_list(&start, "CRACF.TXT")) else {
            return Probe::No;
        };
        // A word and 16 hex digits are in many texts. CRACF writes nothing else.
        let lines = text.lines().filter(|line| !line.trim().is_empty()).count();
        if found.len() == lines {
            Probe::yes("RACF CRACF record")
        } else {
            Probe::maybe("some lines look like RACF CRACF records")
        }
    }
    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
