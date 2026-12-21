//! Enpass database extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, OptionSpec, Probe};
use crate::types::Enpass;
use crate::{HashType, HashValue};

pub struct EnpassExtractor;

const OPTIONS: &[OptionSpec] = &[
    OptionSpec::value(
        "version",
        "Enpass release that wrote the database: `5` (24000 iterations), `6` (100000) or `6.8` (320000); required",
    ),
    OptionSpec::value(
        "iterations",
        "PBKDF2 iteration count, overriding the one `version` implies",
    ),
];

/// The database does not record its KDF parameters, so the release that
/// wrote it must be given: John's format version (0 for Enpass 5, 1 for 6)
/// and the iteration count.
fn parameters(artifact: &Artifact) -> Result<(u8, u32), ExtractError> {
    let version = artifact.option("version").map(str::trim).ok_or_else(|| {
        ExtractError::Unsupported(
            "the Enpass KDF parameters are not stored in the database; pass `--opt version=5`, `6` or `6.8`"
                .to_owned(),
        )
    })?;
    let (format, default) = match version {
        "5" => (0, 24_000),
        "6" => (1, 100_000),
        "6.8" => (1, 320_000),
        other => {
            return Err(ExtractError::Unsupported(format!(
                "unsupported Enpass version `{other}`; expected 5, 6 or 6.8"
            )));
        }
    };
    let iterations = match artifact.option("iterations") {
        Some(text) => text
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|iterations| *iterations > 0)
            .ok_or_else(|| {
                ExtractError::Unsupported(format!("invalid Enpass iteration count `{text}`"))
            })?,
        None => default,
    };
    Ok((format, iterations))
}

impl Extractor for EnpassExtractor {
    fn slug(&self) -> &'static str {
        Enpass::SLUG
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn exact(&self) -> bool {
        false
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        if artifact.primary().is_empty() {
            return Probe::No;
        }
        if artifact.label().to_ascii_lowercase().ends_with(".enpassdb") {
            Probe::maybe("Enpass database file extension")
        } else {
            Probe::No
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let len = artifact.primary().len().min(1024);
        let mut data = vec![0; len as usize];
        artifact
            .primary()
            .read_exact_at(0, &mut data)
            .map_err(|error| {
                ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
            })?;
        if data.is_empty() {
            return Err(ExtractError::Invalid("Enpass database is empty".to_owned()));
        }
        let (version, iterations) = parameters(artifact)?;
        Ok(vec![Box::new(Enpass {
            fields: format!("{version}${iterations}${}", crate::format::hex(&data)),
        }) as Box<dyn HashValue>])
    }
}
