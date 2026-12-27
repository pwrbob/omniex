//! Monero wallet key-file extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::{MONERO_MAX_DATA, MONERO_MIN_DATA, Monero};
use crate::{HashType, HashValue};

pub struct MoneroExtractor;

impl Extractor for MoneroExtractor {
    fn slug(&self) -> &'static str {
        Monero::SLUG
    }

    fn exact(&self) -> bool {
        false
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        if artifact.primary().is_empty() {
            return Probe::No;
        }
        if artifact.label().to_ascii_lowercase().ends_with(".keys") {
            Probe::maybe("Monero .keys file extension")
        } else {
            Probe::No
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let data = artifact.primary().read_all().map_err(|error| {
            ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
        })?;
        if !(MONERO_MIN_DATA..=MONERO_MAX_DATA).contains(&data.len()) {
            return Err(ExtractError::Invalid(format!(
                "a Monero wallet key file is {MONERO_MIN_DATA} to {MONERO_MAX_DATA} bytes"
            )));
        }
        Ok(vec![
            Box::new(Monero { kind: 0, data }) as Box<dyn HashValue>
        ])
    }
}
