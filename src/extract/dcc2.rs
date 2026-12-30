//! `$DCC2$` lines of Domain Cached Credentials 2 in text dumps, such as those
//! of secretsdump. A SECURITY hive itself is not read.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Dcc2;
use crate::{HashType, HashValue, Parse, ParseOptions};

const PREFIX: &[u8] = b"$DCC2$";

/// Longest record looked at: a round count, a name and the hash.
const MAX_RECORD: usize = 512;
const DIGEST: usize = 32;

/// Cuts a record after the first `#` that 32 hex digits follow. The user name
/// before it can hold spaces, quotes and any letters.
fn record(text: &str) -> Option<&str> {
    let line = text.split(['\n', '\r', '\0']).next()?;
    line.match_indices('#').find_map(|(at, _)| {
        let end = at + 1 + DIGEST;
        let digest = line.get(at + 1..end)?;
        let more = line.as_bytes().get(end).is_some_and(u8::is_ascii_hexdigit);
        (digest.bytes().all(|byte| byte.is_ascii_hexdigit()) && !more).then(|| &line[..end])
    })
}

fn take_ascii(data: &[u8], start: usize) -> Option<String> {
    let end = data.len().min(start + MAX_RECORD);
    record(&String::from_utf8_lossy(&data[start..end])).map(str::to_owned)
}

fn take_utf16(data: &[u8], start: usize) -> Option<String> {
    let end = data.len().min(start + 2 * MAX_RECORD);
    let units: Vec<u16> = data[start..end]
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    record(&String::from_utf16_lossy(&units)).map(str::to_owned)
}

fn wide(prefix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() * 2);
    for byte in prefix {
        out.push(*byte);
        out.push(0);
    }
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn records(artifact: &Artifact) -> Result<Vec<String>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let mut found = Vec::new();

    let mut index = 0;
    while let Some(position) = find(&data[index..], PREFIX) {
        let start = index + position;
        if let Some(record) = take_ascii(&data, start) {
            found.push(record);
        }
        index = start + PREFIX.len();
    }

    let needle = wide(PREFIX);
    let mut index = 0;
    while let Some(position) = find(&data[index..], &needle) {
        let start = index + position;
        if let Some(record) = take_utf16(&data, start) {
            found.push(record);
        }
        index = start + needle.len();
    }

    Ok(found)
}

fn extract(artifact: &Artifact) -> Result<Vec<Dcc2>, ExtractError> {
    let opts = ParseOptions::default();
    let mut hashes = Vec::new();
    for record in records(artifact)? {
        if let Ok(hash) = Dcc2::parse(&record, &opts) {
            hashes.push(hash);
        }
    }
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no DCC2 cached credential records found".to_owned(),
        ));
    }
    Ok(hashes)
}

/// Extractor for DCC2 cached domain credentials.
pub struct Dcc2Extractor;

impl Extractor for Dcc2Extractor {
    fn slug(&self) -> &'static str {
        Dcc2::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match extract(artifact) {
            Ok(_) => Probe::yes("DCC2 cached credential record"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(extract(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
