//! STRIP database extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::{STRIP_HEADER_LEN, Strip};
use crate::{HashType, HashValue};

const DATABASE_PAGE_ALIGNMENT: u64 = 512;

fn parse(artifact: &Artifact) -> Result<Strip, ExtractError> {
    if artifact.primary().len() < STRIP_HEADER_LEN as u64 {
        return Err(ExtractError::Unsupported(
            "STRIP database is shorter than the first page".to_owned(),
        ));
    }
    let mut page = [0; STRIP_HEADER_LEN];
    artifact
        .primary()
        .read_exact_at(0, &mut page)
        .map_err(|error| {
            ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
        })?;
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
        Probe::maybe("STRIP encrypted database; no reliable signature")
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        if matches!(self.probe(artifact), Probe::No) {
            return Err(ExtractError::Unsupported(
                "artifact is not a STRIP database".to_owned(),
            ));
        }
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
