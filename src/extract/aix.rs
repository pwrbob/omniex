//! AIX `/etc/security/passwd` extraction.

use super::{
    Artifact, ExtractError, Extracted, Extractor, Probe, none_found, probe_text, read_list,
};
use crate::types::{AixSmd5, AixSsha1, AixSsha256, AixSsha512};
use crate::{HashType, HashValue, Parse, ParseOptions};

fn values(artifact: &Artifact) -> Result<Vec<String>, ExtractError> {
    let text = read_list(artifact, "AIX password file")?;
    let mut values = Vec::new();
    let mut des = 0;
    for line in text.lines() {
        let Some((_, value)) = line.split_once("password = ") else {
            continue;
        };
        let value = value.trim();
        if is_des(value) {
            des += 1;
        } else if value != "*" && !value.contains(char::REPLACEMENT_CHARACTER) {
            values.push(value.to_owned());
        }
    }
    if des > 0 {
        artifact.note_skipped(format!(
            "{des} DES passwords; `--type descrypt` reads each on a line of its own"
        ));
    }
    Ok(values)
}

/// Whether an unmarked value is a traditional DES crypt hash.
fn is_des(value: &str) -> bool {
    value.len() == 13
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/'))
}

fn extract<T>(artifact: &Artifact) -> Result<Vec<T>, ExtractError>
where
    T: Parse + HashValue + 'static,
{
    let opts = ParseOptions::default();
    let mut hashes = Vec::new();
    for value in values(artifact)? {
        if let Ok(hash) = T::parse(&value, &opts) {
            hashes.push(hash);
        }
    }
    if hashes.is_empty() {
        return Err(none_found(
            artifact,
            "no matching AIX password hashes found",
        ));
    }
    Ok(hashes)
}

fn probe<T>(artifact: &Artifact) -> Probe
where
    T: Parse + HashValue + 'static,
{
    probe_text(artifact, "AIX password hash", extract::<T>)
}

macro_rules! aix_extractor {
    ($name:ident, $ty:ty) => {
        pub struct $name;
        impl Extractor for $name {
            fn slug(&self) -> &'static str {
                <$ty>::SLUG
            }
            fn probe(&self, artifact: &Artifact) -> Probe {
                probe::<$ty>(artifact)
            }
            fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
                Ok(extract::<$ty>(artifact)?
                    .into_iter()
                    .map(|hash| Box::new(hash) as Box<dyn HashValue>)
                    .collect())
            }
        }
    };
}

aix_extractor!(AixSmd5Extractor, AixSmd5);
aix_extractor!(AixSsha1Extractor, AixSsha1);
aix_extractor!(AixSsha256Extractor, AixSsha256);
aix_extractor!(AixSsha512Extractor, AixSsha512);
