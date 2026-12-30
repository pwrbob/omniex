//! SQLCipher database header extraction.

use super::{
    Artifact, CompanionSpec, ExtractError, Extracted, Extractor, OptionSpec, Probe, companion_text,
    looks_random,
};
use crate::types::Sqlcipher;
use crate::{HashType, HashValue};

pub struct SqlcipherExtractor;

const HEADER_SIZE: usize = 96;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

const OPTIONS: &[OptionSpec] = &[
    OptionSpec::value(
        "preset",
        "`1` (64,000 PBKDF2-SHA1, SQLCipher 3) or `2` (256,000 PBKDF2-SHA512, SQLCipher 4)",
    ),
    OptionSpec::value(
        "type",
        "KDF hash function: `1` (SHA1), `2` (SHA256) or `3` (SHA512); required without `preset`",
    ),
    OptionSpec::value(
        "iterations",
        "KDF iteration count; required without `preset`",
    ),
];

/// A parameter from its option, or from the companion file of the same name.
fn parameter(artifact: &Artifact, name: &str) -> Result<Option<String>, ExtractError> {
    if let Some(value) = artifact.option(name) {
        return Ok(Some(value.trim().to_owned()));
    }
    companion_text(artifact, &format!("sqlcipher-{name}"))
}

/// Whether the first page is encrypted: only its salt is stored as it is, and
/// that is random too.
fn random_page(artifact: &Artifact) -> bool {
    let mut page = [0; 512];
    artifact.primary().read_exact_at(0, &mut page).is_ok() && looks_random(&page)
}

fn parameters(artifact: &Artifact) -> Result<(u8, u32), ExtractError> {
    if let Some(preset) = parameter(artifact, "preset")? {
        return match preset.as_str() {
            "1" => Ok((1, 64_000)),
            "2" => Ok((3, 256_000)),
            _ => Err(ExtractError::Invalid(format!(
                "unknown SQLCipher preset `{preset}`"
            ))),
        };
    }

    let kind = parameter(artifact, "type")?.ok_or_else(|| {
        ExtractError::Unsupported(
            "SQLCipher KDF type is not encoded in the database; pass \
             `--opt preset=1`, `--opt preset=2`, or `--opt type=` and `--opt iterations=`"
                .to_owned(),
        )
    })?;
    let iterations = parameter(artifact, "iterations")?.ok_or_else(|| {
        ExtractError::Unsupported(
            "SQLCipher iteration count is not encoded in the database; pass \
             `--opt iterations=`"
                .to_owned(),
        )
    })?;

    let kind = kind
        .parse::<u8>()
        .ok()
        .filter(|kind| (1..=3).contains(kind))
        .ok_or_else(|| ExtractError::Invalid(format!("invalid SQLCipher KDF type `{kind}`")))?;
    let iterations = iterations
        .parse::<u32>()
        .ok()
        .filter(|iterations| *iterations >= 1)
        .ok_or_else(|| {
            ExtractError::Invalid(format!("invalid SQLCipher iteration count `{iterations}`"))
        })?;
    Ok((kind, iterations))
}

fn parse(artifact: &Artifact) -> Result<Sqlcipher, ExtractError> {
    if artifact.primary().len() < HEADER_SIZE as u64 {
        return Err(ExtractError::Unsupported(
            "SQLCipher database is shorter than a page header".to_owned(),
        ));
    }
    let mut header = [0; HEADER_SIZE];
    artifact
        .primary()
        .read_exact_at(0, &mut header)
        .map_err(|error| {
            ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
        })?;
    if &header[..16] == SQLITE_MAGIC {
        return Err(ExtractError::Unsupported(
            "database is plaintext SQLite, not SQLCipher".to_owned(),
        ));
    }
    if !artifact.primary().len().is_multiple_of(512) {
        return Err(ExtractError::Unsupported(
            "database length is not a multiple of a SQLCipher page size".to_owned(),
        ));
    }

    let (version, iterations) = parameters(artifact)?;
    let salt = crate::format::hex(&header[..16]);
    let iv = header[64..80].try_into().expect("fixed SQLCipher IV range");
    let digest = header[80..96]
        .try_into()
        .expect("fixed SQLCipher digest range");
    Ok(Sqlcipher {
        version,
        iterations,
        salt,
        iv,
        digest,
    })
}

const COMPANIONS: &[CompanionSpec] = &[
    CompanionSpec::optional(
        "sqlcipher-preset",
        "`1` (64,000 PBKDF2-SHA1) or `2` (256,000 PBKDF2-SHA512) shortcut",
    ),
    CompanionSpec::optional(
        "sqlcipher-type",
        "KDF type; required unless `sqlcipher-preset` is supplied",
    ),
    CompanionSpec::optional(
        "sqlcipher-iterations",
        "KDF iteration count; required unless `sqlcipher-preset` is supplied",
    ),
];

impl Extractor for SqlcipherExtractor {
    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn slug(&self) -> &'static str {
        Sqlcipher::SLUG
    }

    fn exact(&self) -> bool {
        false
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let len = artifact.primary().len();
        if len < HEADER_SIZE as u64 || !len.is_multiple_of(512) {
            return Probe::No;
        }
        let mut magic = [0; 16];
        match artifact.primary().read_exact_at(0, &mut magic) {
            Ok(()) if &magic != SQLITE_MAGIC && random_page(artifact) => {
                Probe::maybe("SQLCipher database page layout; KDF parameters are external")
            }
            Ok(()) => Probe::No,
            Err(error) => Probe::maybe(format!("cannot read artifact: {error}")),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
