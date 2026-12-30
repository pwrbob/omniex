//! macOS local account SHA1 password extraction, from property lists and from
//! the text files of macOS 10.4 to 10.6.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::MacosSha1;
use crate::{HashType, HashValue};

/// What the account files of all macOS versions share: the dictionaries that
/// hold one entry for each kind of hash.
pub(crate) mod shadow {
    use super::super::plist::{self, Value};
    use super::{Artifact, ExtractError, Probe};
    use crate::extract::budget_exceeded;

    const ENTRY_PREFIX: &str = "SALTED-";
    const NT_ENTRY: &str = "SMB-NT";

    fn holds_hashes(value: &Value) -> bool {
        value.keys().any(|key| key.starts_with(ENTRY_PREFIX))
    }

    /// Reads the whole artifact when `recognized` accepts its start.
    pub(crate) fn read(
        artifact: &Artifact,
        recognized: impl Fn(&[u8]) -> bool,
    ) -> Result<Vec<u8>, ExtractError> {
        let source = artifact.primary();
        let failed =
            |error| ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()));
        let start = source.read_vec(0, source.len().min(1024)).map_err(failed)?;
        if !recognized(&start) {
            return Err(ExtractError::Unsupported("not a property list".to_owned()));
        }
        source.read_all().map_err(failed)
    }

    /// The dictionaries of an account's property list, or the list itself when
    /// it is a decoded `ShadowHashData` value.
    fn dictionaries(data: &[u8]) -> Result<Vec<Value>, ExtractError> {
        let root = plist::parse(data)?;
        let Some(blobs) = root.get("ShadowHashData") else {
            if holds_hashes(&root) {
                return Ok(vec![root]);
            }
            return Err(ExtractError::Unsupported(
                "plist has no ShadowHashData".to_owned(),
            ));
        };
        let blobs = match blobs {
            Value::Array(blobs) => blobs.as_slice(),
            blob => std::slice::from_ref(blob),
        };
        blobs
            .iter()
            .map(|blob| {
                blob.as_data()
                    .ok_or_else(|| {
                        ExtractError::Invalid("ShadowHashData is not a data value".to_owned())
                    })
                    .and_then(plist::parse)
            })
            .collect()
    }

    /// Converts every `entry` of the account with `convert`. Values that
    /// cannot be read are noted when another one can.
    pub(crate) fn hashes<T>(
        artifact: &Artifact,
        data: &[u8],
        entry: &str,
        convert: impl Fn(&Value) -> Result<T, ExtractError>,
    ) -> Result<Vec<T>, ExtractError> {
        let mut hashes = Vec::new();
        let mut errors = Vec::new();
        let mut nt = false;
        for dictionary in dictionaries(data)? {
            nt |= dictionary.get(NT_ENTRY).is_some();
            match dictionary.get(entry).map(&convert) {
                Some(Ok(hash)) => hashes.push(hash),
                Some(Err(error)) => errors.push(error),
                None => {}
            }
        }
        if hashes.is_empty() {
            return Err(errors
                .into_iter()
                .next()
                .unwrap_or_else(|| ExtractError::Unsupported(format!("no {entry} shadow hash"))));
        }
        for error in errors {
            artifact.note_skipped(format!("a {entry} entry: {error}"));
        }
        if nt {
            artifact.note_skipped(
                "the account's NT hash (SMB-NT), which is much faster to attack; it is not a salted hash",
            );
        }
        Ok(hashes)
    }

    /// A file of this kind with a broken value is recognized, and the reason
    /// is worth more than the names of unrelated types.
    pub(crate) fn probe<T>(result: Result<Vec<T>, ExtractError>, evidence: &str) -> Probe {
        match result {
            Ok(_) => Probe::yes(evidence),
            Err(error) if budget_exceeded(&error) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
            Err(ExtractError::Unsupported(_)) => Probe::No,
        }
    }
}

const SHADOW_HASH_LENGTH: usize = 24;

/// Layout of `/var/db/shadow/hash/<UUID>`, in hexadecimal digits, by
/// `CDSAuthDefs.h` of Apple's DirectoryService: the NT, LM, SHA-1 and CRAM-MD5
/// values, the salted SHA-1 and a recoverable password. `AuthHelperUtils.cpp`
/// also reads files whose CRAM-MD5 value is 16 bytes shorter.
const TEXT_LENGTH: usize = 1240;
const SHORT_TEXT_LENGTH: usize = 1208;
const TEXT_NT_LM: std::ops::Range<usize> = 0..64;
const TEXT_SHA1: std::ops::Range<usize> = 168..216;
const SHORT_TEXT_SHA1: std::ops::Range<usize> = 136..184;

fn hash(blob: &[u8]) -> Result<MacosSha1, ExtractError> {
    if blob.len() != SHADOW_HASH_LENGTH {
        return Err(ExtractError::Invalid(
            "macOS SHA1 shadow hash has the wrong length".to_owned(),
        ));
    }
    Ok(MacosSha1 {
        salt: blob[..4].try_into().expect("four-byte salt"),
        digest: blob[4..].try_into().expect("twenty-byte digest"),
    })
}

fn is_text(start: &[u8]) -> bool {
    start.len() == 1024 && start.iter().all(u8::is_ascii_hexdigit)
}

fn parse_text(artifact: &Artifact, data: &[u8]) -> Result<Vec<MacosSha1>, ExtractError> {
    let digits = data.trim_ascii_end();
    let unsupported = |reason: &str| ExtractError::Unsupported(reason.to_owned());
    let range = match digits.len() {
        TEXT_LENGTH => TEXT_SHA1,
        SHORT_TEXT_LENGTH => SHORT_TEXT_SHA1,
        _ => return Err(unsupported("not a macOS shadow hash file")),
    };
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(unsupported("not a macOS shadow hash file"));
    }
    let sha1 = &digits[range];
    let empty = |digits: &[u8]| digits.iter().all(|digit| *digit == b'0');
    if empty(sha1) {
        return Err(unsupported(
            "the macOS shadow hash file holds no salted SHA-1",
        ));
    }
    let blob = hex::decode(sha1)
        .map_err(|_| ExtractError::Invalid("invalid macOS shadow hash".to_owned()))?;
    let value = hash(&blob)?;
    if !empty(&digits[TEXT_NT_LM]) {
        artifact.note_skipped(
            "the account's NT and LM hashes, the first 64 digits of the file, which are much faster to attack",
        );
    }
    Ok(vec![value])
}

fn parse(artifact: &Artifact) -> Result<Vec<MacosSha1>, ExtractError> {
    let data = shadow::read(artifact, |start| {
        super::plist::is_plist(start) || is_text(start)
    })?;
    if is_text(&data[..data.len().min(1024)]) {
        return parse_text(artifact, &data);
    }
    shadow::hashes(artifact, &data, "SALTED-SHA1", |value| {
        hash(value.as_data().unwrap_or_default())
    })
}

pub struct MacosSha1Extractor;

impl Extractor for MacosSha1Extractor {
    fn slug(&self) -> &'static str {
        MacosSha1::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        shadow::probe(parse(artifact), "macOS SHA1 shadow hash")
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
