//! Unix password hashes from shadow, passwd, and htpasswd style files.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, read_list, text_start};
use crate::types::{
    Apr1, Bcrypt, BsdiCrypt, DesCrypt, Md5Crypt, Sha1crypt, Sha256Crypt, Sha512Crypt, SunMd5,
    Yescrypt,
};
use crate::{HashType, HashValue, Parse, ParseOptions};

/// The text where a line of a password file has its hash.
struct Candidate {
    text: String,
    /// Whether the line has the fields of a passwd or shadow entry.
    entry: bool,
}

/// Removes what locks an account while keeping its hash: `!` of `passwd -l`
/// and `usermod -L`, and the text that BSD's `pw lock` writes.
fn unlock(field: &str) -> &str {
    field
        .strip_prefix("*LOCKED*")
        .unwrap_or(field)
        .trim_start_matches('!')
}

/// Whether the fields are those of passwd (7), shadow (9) or master.passwd
/// (10), which have numbers or nothing after the hash.
fn is_entry(fields: &[&str]) -> bool {
    let number = |field: &str| field.bytes().all(|byte| byte.is_ascii_digit());
    matches!(fields.len(), 7 | 9 | 10)
        && !fields[0].is_empty()
        && number(fields[2])
        && number(fields[3])
}

/// Reads the hash field of every line. The other fields can have any encoding.
fn candidates(artifact: &Artifact) -> Result<Vec<Candidate>, ExtractError> {
    let text = read_list(artifact, "password file")?;
    let mut values = Vec::new();
    for line in text.lines() {
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        let text = unlock(fields.get(1).copied().unwrap_or(line).trim_ascii());
        if !matches!(text, "" | "*" | "x") && !text.contains(char::REPLACEMENT_CHARACTER) {
            values.push(Candidate {
                text: text.to_owned(),
                entry: is_entry(&fields),
            });
        }
    }
    Ok(values)
}

fn extract<T>(artifact: &Artifact) -> Result<Vec<(T, bool)>, ExtractError>
where
    T: Parse + HashValue + 'static,
{
    let opts = ParseOptions::default();
    let hashes: Vec<_> = candidates(artifact)?
        .into_iter()
        .filter_map(|candidate| Some((T::parse(&candidate.text, &opts).ok()?, candidate.entry)))
        .collect();
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no matching password hashes found".to_owned(),
        ));
    }
    Ok(hashes)
}

/// A scheme without a `$` prefix looks like any word of its length, so only a
/// line with the fields of a password file shows that it is a hash.
fn probe<T>(artifact: &Artifact, prefixed: bool) -> Probe
where
    T: Parse + HashValue + 'static,
{
    let Some(start) = text_start(artifact) else {
        return Probe::No;
    };
    match extract::<T>(&start) {
        Ok(hashes) if prefixed || hashes.iter().any(|(_, entry)| *entry) => {
            Probe::yes("password hash line")
        }
        Ok(_) => Probe::maybe("text that can be a password hash without a prefix"),
        Err(_) => Probe::No,
    }
}

macro_rules! shadow_extractor {
    ($name:ident, $ty:ty, $prefixed:expr) => {
        pub struct $name;

        impl Extractor for $name {
            fn slug(&self) -> &'static str {
                <$ty>::SLUG
            }

            fn probe(&self, artifact: &Artifact) -> Probe {
                probe::<$ty>(artifact, $prefixed)
            }

            fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
                Ok(extract::<$ty>(artifact)?
                    .into_iter()
                    .map(|(hash, _)| Box::new(hash) as Box<dyn HashValue>)
                    .collect())
            }
        }
    };
}

shadow_extractor!(DesCryptExtractor, DesCrypt, false);
shadow_extractor!(Md5CryptExtractor, Md5Crypt, true);
shadow_extractor!(Apr1Extractor, Apr1, true);
shadow_extractor!(Sha256CryptExtractor, Sha256Crypt, true);
shadow_extractor!(Sha512CryptExtractor, Sha512Crypt, true);
shadow_extractor!(YescryptExtractor, Yescrypt, true);
shadow_extractor!(BcryptExtractor, Bcrypt, true);
shadow_extractor!(BsdiCryptExtractor, BsdiCrypt, false);
shadow_extractor!(SunMd5Extractor, SunMd5, true);
shadow_extractor!(Sha1cryptExtractor, Sha1crypt, true);
