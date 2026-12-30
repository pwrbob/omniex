//! Windows Hello PIN and container records.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::WindowsHello;
use crate::{HashType, HashValue, Parse, ParseOptions};

const PREFIX: &[u8] = b"$WINHELLO$";
/// Length of a record; every field has a fixed size.
const RECORD: usize = 10 + 7 + 6 + 9 + 129 + 129 + 65 + 1385 + 35;

/// The record at the start of `data`, whose characters are `width` bytes wide.
fn record(data: &[u8], width: usize) -> Option<WindowsHello> {
    let mut text = String::with_capacity(RECORD);
    for unit in data.chunks_exact(width).take(RECORD) {
        if !unit[0].is_ascii_graphic() || unit[1..].iter().any(|byte| *byte != 0) {
            return None;
        }
        text.push(char::from(unit[0]));
    }
    let end = data.chunks_exact(width).nth(RECORD);
    if end.is_some_and(|unit| {
        (unit[0].is_ascii_hexdigit() || unit[0] == b'*') && unit[1..].iter().all(|byte| *byte == 0)
    }) {
        return None;
    }
    WindowsHello::parse(&text, &ParseOptions::default()).ok()
}

/// Collects the ASCII (`width` 1) or UTF-16 (`width` 2) records.
fn records(data: &[u8], width: usize, found: &mut Vec<WindowsHello>) {
    let needle: Vec<u8> = PREFIX
        .iter()
        .flat_map(|byte| {
            let mut unit = vec![0; width];
            unit[0] = *byte;
            unit
        })
        .collect();
    let mut index = 0;
    while let Some(position) = data[index..]
        .windows(needle.len())
        .position(|window| window == needle)
    {
        index += position;
        match record(&data[index..], width) {
            Some(hash) => {
                found.push(hash);
                index += RECORD * width;
            }
            None => index += needle.len(),
        }
    }
}

fn extract(artifact: &Artifact) -> Result<Vec<WindowsHello>, ExtractError> {
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    let mut hashes = Vec::new();
    records(&data, 1, &mut hashes);
    records(&data, 2, &mut hashes);
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(
            "no Windows Hello records found".to_owned(),
        ));
    }
    Ok(hashes)
}

/// Extractor for Windows Hello PIN and container records.
pub struct WindowsHelloExtractor;

impl Extractor for WindowsHelloExtractor {
    fn slug(&self) -> &'static str {
        WindowsHello::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match extract(artifact) {
            Ok(_) => Probe::yes("Windows Hello record"),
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
