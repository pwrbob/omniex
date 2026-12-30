//! STRIP database extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, looks_random, sqlite};
use crate::types::{STRIP_HEADER_LEN, Strip};
use crate::{HashType, HashValue};

const DATABASE_PAGE_ALIGNMENT: u64 = 512;

fn parse(artifact: &Artifact) -> Result<Strip, ExtractError> {
    let length = artifact.primary().len();
    if length < STRIP_HEADER_LEN as u64 || !length.is_multiple_of(DATABASE_PAGE_ALIGNMENT) {
        return Err(ExtractError::Unsupported(
            "a STRIP database has whole pages".to_owned(),
        ));
    }
    let mut page = [0; STRIP_HEADER_LEN];
    artifact
        .primary()
        .read_exact_at(0, &mut page)
        .map_err(|error| {
            ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
        })?;
    if sqlite::is_sqlite(&page) {
        return Err(ExtractError::Unsupported(
            "the database is not encrypted".to_owned(),
        ));
    }
    Strip::from_header(&page)
        .ok_or_else(|| ExtractError::Invalid("invalid STRIP database page".to_owned()))
}

pub struct StripExtractor;

impl Extractor for StripExtractor {
    fn slug(&self) -> &'static str {
        Strip::SLUG
    }

    fn exact(&self) -> bool {
        false
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let length = artifact.primary().len();
        if length < STRIP_HEADER_LEN as u64 || !length.is_multiple_of(DATABASE_PAGE_ALIGNMENT) {
            return Probe::No;
        }
        let mut page = [0; STRIP_HEADER_LEN];
        if artifact.primary().read_exact_at(0, &mut page).is_err()
            || sqlite::is_sqlite(&page)
            || !looks_random(&page)
        {
            return Probe::No;
        }
        Probe::maybe("STRIP encrypted database; no reliable signature")
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
