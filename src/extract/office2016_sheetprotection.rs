//! Excel protection passwords: sheets, editable ranges, the workbook structure
//! and the password to modify, which all use one algorithm (ISO/IEC 29500-1).

use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Office2016Sheetprotection;
use crate::{HashType, HashValue};

pub struct Office2016SheetprotectionExtractor;

/// Decompressed XML scanned per workbook.
///
/// `sheetProtection` follows `sheetData` in the schema, so the whole sheet
/// must be scanned. The scan streams with constant memory, so this bounds only
/// the time a decompression bomb can cost while leaving room for workbooks
/// near Excel's row and column limits.
const WORKSHEET_SCAN_LIMIT: u64 = 1024 * 1024 * 1024;

/// Longest protection start tag accepted.
const ELEMENT_LIMIT: usize = 64 * 1024;

/// An element that holds a protection password, with the names of its
/// algorithm, hash, salt and spin count attributes.
#[derive(Debug)]
struct Element {
    name: &'static str,
    attributes: [&'static str; 4],
}

const PLAIN: [&str; 4] = ["algorithmName", "hashValue", "saltValue", "spinCount"];
const ELEMENTS: [Element; 5] = [
    Element {
        name: "sheetProtection",
        attributes: PLAIN,
    },
    Element {
        name: "protectedRange",
        attributes: PLAIN,
    },
    Element {
        name: "fileSharing",
        attributes: PLAIN,
    },
    Element {
        name: "workbookProtection",
        attributes: [
            "workbookAlgorithmName",
            "workbookHashValue",
            "workbookSaltValue",
            "workbookSpinCount",
        ],
    },
    // The same element with the password of the revision history.
    Element {
        name: "workbookProtection",
        attributes: [
            "revisionsAlgorithmName",
            "revisionsHashValue",
            "revisionsSaltValue",
            "revisionsSpinCount",
        ],
    },
];
const LONGEST_NAME: usize = 18;

/// Folders of the sheet kinds, and the workbook itself.
const SHEET_FOLDERS: [&str; 4] = [
    "xl/worksheets/",
    "xl/chartsheets/",
    "xl/macrosheets/",
    "xl/dialogsheets/",
];
const WORKBOOK: &str = "xl/workbook.xml";

fn is_part(name: &str) -> bool {
    name == WORKBOOK
        || (name.ends_with(".xml") && SHEET_FOLDERS.iter().any(|folder| name.starts_with(folder)))
}

fn is_binary_sheet(name: &str) -> bool {
    name.ends_with(".bin") && SHEET_FOLDERS.iter().any(|folder| name.starts_with(folder))
}

fn decode(value: &str, name: &str) -> Result<Vec<u8>, ExtractError> {
    STANDARD
        .decode(value)
        .map_err(|error| ExtractError::Invalid(format!("invalid Office {name}: {error}")))
}

fn invalid_element() -> ExtractError {
    ExtractError::Invalid("malformed protection element".to_owned())
}

fn unescape(value: &[u8]) -> Result<String, ExtractError> {
    let value = std::str::from_utf8(value).map_err(|_| invalid_element())?;
    let mut output = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find(['&', '\t', '\n', '\r']) {
        output.push_str(&rest[..index]);
        if rest.as_bytes()[index] != b'&' {
            output.push(' ');
            rest = &rest[index + 1..];
            continue;
        }
        let end = rest[index..].find(';').ok_or_else(invalid_element)? + index;
        let character = match &rest[index + 1..end] {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            reference => {
                let code = if let Some(hex) = reference.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16)
                } else if let Some(decimal) = reference.strip_prefix('#') {
                    decimal.parse()
                } else {
                    return Err(invalid_element());
                };
                code.ok()
                    .and_then(char::from_u32)
                    .ok_or_else(invalid_element)?
            }
        };
        output.push(character);
        rest = &rest[end + 1..];
    }
    output.push_str(rest);
    Ok(output)
}

fn attributes(tag: &[u8]) -> Result<Vec<(&[u8], String)>, ExtractError> {
    let mut attributes = Vec::new();
    let mut position = 0;
    loop {
        while tag.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        match tag.get(position) {
            None => return Ok(attributes),
            Some(b'/') if position + 1 == tag.len() => return Ok(attributes),
            Some(_) => {}
        }
        let name_start = position;
        while tag
            .get(position)
            .is_some_and(|byte| *byte != b'=' && !byte.is_ascii_whitespace())
        {
            position += 1;
        }
        let name = &tag[name_start..position];
        while tag.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        if name.is_empty() || tag.get(position) != Some(&b'=') {
            return Err(invalid_element());
        }
        position += 1;
        while tag.get(position).is_some_and(u8::is_ascii_whitespace) {
            position += 1;
        }
        let quote = *tag
            .get(position)
            .filter(|quote| matches!(quote, b'"' | b'\''))
            .ok_or_else(invalid_element)?;
        let value_start = position + 1;
        let value_end = tag[value_start..]
            .iter()
            .position(|byte| *byte == quote)
            .ok_or_else(invalid_element)?
            + value_start;
        let local = name.rsplit(|byte| *byte == b':').next().unwrap_or(name);
        attributes.push((local, unescape(&tag[value_start..value_end])?));
        position = value_end + 1;
    }
}

fn protection(
    element: &Element,
    attributes: &[(&[u8], String)],
) -> Result<Option<Office2016Sheetprotection>, ExtractError> {
    let [algorithm, hash, salt, spins] = element.attributes.map(|name| {
        attributes
            .iter()
            .find(|(attribute, _)| *attribute == name.as_bytes())
            .map(|(_, value)| value.as_str())
    });
    let Some(hash_value) = hash else {
        return Ok(None);
    };
    if algorithm != Some("SHA-512") {
        return Err(ExtractError::Unsupported(format!(
            "uses {} instead of SHA-512",
            algorithm.unwrap_or("no named algorithm")
        )));
    }
    let salt_value =
        salt.ok_or_else(|| ExtractError::Invalid("Office protection has no salt".to_owned()))?;
    let spin_count = spins
        .ok_or_else(|| ExtractError::Invalid("Office protection has no spin count".to_owned()))?
        .parse::<u32>()
        .map_err(|_| ExtractError::Invalid("invalid Office protection spin count".to_owned()))?;
    let salt = decode(salt_value, "salt")?;
    let salt: [u8; 16] = salt
        .as_slice()
        .try_into()
        .map_err(|_| ExtractError::Invalid("Office protection salt must be 16 bytes".to_owned()))?;
    let digest = decode(hash_value, "hash")?;
    let digest: [u8; 64] = digest
        .as_slice()
        .try_into()
        .map_err(|_| ExtractError::Invalid("Office protection hash must be 64 bytes".to_owned()))?;
    Ok(Some(Office2016Sheetprotection {
        spin_count,
        salt,
        digest,
    }))
}

enum State {
    Text,
    Open,
    Bang(Vec<u8>),
    Skip(&'static [u8], usize),
    Name(Vec<u8>),
    Tag(Option<u8>),
    Capture(&'static str, Vec<u8>, Option<u8>),
}

/// Streams a part's XML and collects its protection start tags.
///
/// Comments, CDATA sections, and processing instructions are skipped, and
/// `>` inside quoted attribute values does not end a tag.
struct Scanner {
    state: State,
    hashes: Vec<Office2016Sheetprotection>,
    /// Why other elements give no hash.
    skipped: Vec<ExtractError>,
}

impl Scanner {
    fn new() -> Self {
        Self {
            state: State::Text,
            hashes: Vec::new(),
            skipped: Vec::new(),
        }
    }

    fn collect(&mut self, name: &[u8], tag: &[u8]) {
        let attributes = match attributes(tag) {
            Ok(attributes) => attributes,
            Err(error) => return self.skipped.push(error),
        };
        for element in ELEMENTS
            .iter()
            .filter(|element| element.name.as_bytes() == name)
        {
            match protection(element, &attributes) {
                Ok(hash) => self.hashes.extend(hash),
                Err(error) => self.skipped.push(error),
            }
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<(), ExtractError> {
        let mut index = 0;
        while index < chunk.len() {
            let byte = chunk[index];
            let mut consumed = true;
            self.state = match std::mem::replace(&mut self.state, State::Text) {
                State::Text => match memchr::memchr(b'<', &chunk[index..]) {
                    Some(offset) => {
                        index += offset;
                        State::Open
                    }
                    None => {
                        index = chunk.len();
                        consumed = false;
                        State::Text
                    }
                },
                State::Open => match byte {
                    b'?' => State::Skip(b"?>", 0),
                    b'!' => State::Bang(Vec::new()),
                    b'/' => State::Tag(None),
                    _ => {
                        consumed = false;
                        State::Name(Vec::new())
                    }
                },
                State::Bang(mut head) => {
                    head.push(byte);
                    if head == b"--" {
                        State::Skip(b"-->", 0)
                    } else if head == b"[CDATA[" {
                        State::Skip(b"]]>", 0)
                    } else if b"--".starts_with(&head) || b"[CDATA[".starts_with(&head) {
                        State::Bang(head)
                    } else {
                        consumed = false;
                        State::Tag(None)
                    }
                }
                State::Skip(end, matched) => {
                    let matched = if byte == end[matched] {
                        matched + 1
                    } else if end[..matched].iter().all(|prefix| *prefix == byte) {
                        matched
                    } else {
                        0
                    };
                    if matched == end.len() {
                        State::Text
                    } else {
                        State::Skip(end, matched)
                    }
                }
                State::Name(mut name) => {
                    if byte.is_ascii_whitespace() || byte == b'/' || byte == b'>' {
                        consumed = false;
                        let local = name.rsplit(|byte| *byte == b':').next().unwrap_or(&name);
                        match ELEMENTS
                            .iter()
                            .find(|element| element.name.as_bytes() == local)
                        {
                            Some(element) => State::Capture(element.name, Vec::new(), None),
                            None => State::Tag(None),
                        }
                    } else if name.len() > LONGEST_NAME + 64 {
                        State::Tag(None)
                    } else {
                        name.push(byte);
                        State::Name(name)
                    }
                }
                State::Tag(quote) => match (quote, byte) {
                    (None, b'>') => State::Text,
                    (None, b'"' | b'\'') => State::Tag(Some(byte)),
                    (Some(open), _) if open == byte => State::Tag(None),
                    _ => State::Tag(quote),
                },
                State::Capture(name, mut tag, quote) => match (quote, byte) {
                    (None, b'>') => {
                        self.collect(name.as_bytes(), &tag);
                        State::Text
                    }
                    _ => {
                        if tag.len() == ELEMENT_LIMIT {
                            return Err(bounded::exceeds(
                                "protection element",
                                ELEMENT_LIMIT as u64,
                            ));
                        }
                        tag.push(byte);
                        let quote = match (quote, byte) {
                            (None, b'"' | b'\'') => Some(byte),
                            (Some(open), _) if open == byte => None,
                            _ => quote,
                        };
                        State::Capture(name, tag, quote)
                    }
                },
            };
            if consumed {
                index += 1;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Found {
    hashes: Vec<Office2016Sheetprotection>,
    /// Parts and elements that give no hash, with the reason.
    skipped: Vec<(String, ExtractError)>,
    binary: bool,
}

fn scan_part(
    entry: impl Read,
    remaining: &mut u64,
    limit: u64,
    buffer: &mut [u8],
) -> Result<Scanner, ExtractError> {
    let mut scanner = Scanner::new();
    let mut reader = entry.take(remaining.saturating_add(1));
    loop {
        let count = reader
            .read(buffer)
            .map_err(|error| ExtractError::Invalid(format!("cannot read worksheet: {error}")))?;
        if count == 0 {
            break;
        }
        if count as u64 > *remaining {
            return Err(bounded::exceeds("worksheet XML", limit));
        }
        *remaining -= count as u64;
        scanner.feed(&buffer[..count])?;
    }
    if !matches!(scanner.state, State::Text) {
        scanner
            .skipped
            .push(ExtractError::Invalid("unterminated markup".to_owned()));
    }
    Ok(scanner)
}

fn hashes(source: &dyn ReadAt, limit: u64) -> Result<Found, ExtractError> {
    let mut archive = zip::ZipArchive::new(bounded::SourceReader::new(source))
        .map_err(|error| ExtractError::Invalid(format!("invalid Office ZIP: {error}")))?;
    let mut remaining = limit;
    let mut found = Found::default();
    let mut buffer = vec![0u8; 64 * 1024];
    for index in 0..archive.len() {
        let Some(name) = archive
            .name_for_index(index)
            .and_then(Result::ok)
            .map(|name| name.to_string())
        else {
            continue;
        };
        found.binary |= is_binary_sheet(&name);
        if !is_part(&name) {
            continue;
        }
        let result = archive
            .by_index(index)
            .map_err(|error| ExtractError::Invalid(format!("invalid Office ZIP entry: {error}")))
            .and_then(|entry| scan_part(entry, &mut remaining, limit, &mut buffer));
        match result {
            Ok(scanner) => {
                found.hashes.extend(scanner.hashes);
                for error in scanner.skipped {
                    found.skipped.push((name.clone(), error));
                }
            }
            Err(error) => found.skipped.push((name, error)),
        }
    }
    Ok(found)
}

const BINARY_WORKBOOK: &str = "binary workbooks (.xlsb) are not read; save the file as .xlsx, which keeps the protection password";

impl Extractor for Office2016SheetprotectionExtractor {
    fn slug(&self) -> &'static str {
        Office2016Sheetprotection::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let source = artifact.primary();
        let Ok(archive) = zip::ZipArchive::new(bounded::SourceReader::new(source)) else {
            return Probe::No;
        };
        if !archive
            .file_names()
            .filter_map(Result::ok)
            .any(|name| is_part(&name))
        {
            return Probe::No;
        }
        let Ok(found) = hashes(source, WORKSHEET_SCAN_LIMIT) else {
            return Probe::No;
        };
        if !found.hashes.is_empty() {
            Probe::yes("Office worksheet SHA-512 protection")
        } else if found
            .skipped
            .iter()
            .any(|(_, error)| super::budget_exceeded(error))
        {
            Probe::maybe("workbook too large to scan its worksheets while probing")
        } else if let Some((name, ExtractError::Unsupported(reason))) = found.skipped.first() {
            Probe::unsupported(format!("the protection password in {name} {reason}"))
        } else {
            Probe::No
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let found = hashes(artifact.primary(), WORKSHEET_SCAN_LIMIT)?;
        if found.hashes.is_empty() {
            return Err(match found.skipped.into_iter().next() {
                Some((name, ExtractError::Invalid(reason))) => {
                    ExtractError::Invalid(format!("{name}: {reason}"))
                }
                Some((name, ExtractError::Unsupported(reason))) => {
                    ExtractError::Unsupported(format!("the protection password in {name} {reason}"))
                }
                None if found.binary => ExtractError::Unsupported(BINARY_WORKBOOK.to_owned()),
                None => ExtractError::Unsupported(
                    "no SHA-512 sheet protection records found".to_owned(),
                ),
            });
        }
        for (name, error) in found.skipped {
            artifact.note_skipped(match error {
                ExtractError::Unsupported(reason) => {
                    format!("a protection password in {name}, which {reason}")
                }
                ExtractError::Invalid(reason) => {
                    format!("a protection password in {name}: {reason}")
                }
            });
        }
        Ok(found
            .hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use std::io::Cursor;

    use zip::write::SimpleFileOptions;

    use super::super::MemorySource;
    use super::*;

    const PROTECTION: &str = r#"sheetProtection algorithmName="SHA-512" hashValue="QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+fw==" saltValue="AQIDBAUGBwgJCgsMDQ4PEA==" spinCount="100000""#;

    fn workbook(worksheet: &[u8]) -> Vec<u8> {
        let mut data = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(&mut data);
        zip.start_file("xl/worksheets/sheet1.xml", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(worksheet).unwrap();
        zip.finish().unwrap();
        data.into_inner()
    }

    fn scan(xml: &str) -> Result<Vec<Office2016Sheetprotection>, ExtractError> {
        let mut scanner = Scanner::new();
        for byte in xml.as_bytes() {
            scanner.feed(std::slice::from_ref(byte))?;
        }
        Ok(scanner.hashes)
    }

    #[test]
    fn scanner_finds_prefixed_elements_across_chunk_boundaries() {
        let xml = format!(
            r#"<?xml version="1.0"?><x:worksheet a=">"><x:sheetData/><x:{PROTECTION} x:sheet="1"/></x:worksheet>"#
        );
        let hashes = scan(&xml).unwrap();
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].spin_count, 100_000);
        assert_eq!(hashes[0].salt[0], 1);
    }

    #[test]
    fn scanner_ignores_comments_cdata_and_other_elements() {
        let xml = format!(
            "<worksheet><!-- <{PROTECTION}/> ---><![CDATA[ <{PROTECTION}/> ]]]>\
             <sheetProtectionX/><?pi <{PROTECTION}/> ??></worksheet>"
        );
        assert!(scan(&xml).unwrap().is_empty());
    }

    #[test]
    fn scanner_rejects_malformed_and_oversized_elements() {
        let mut scanner = Scanner::new();
        scanner.feed(b"<sheetProtection hashValue=x>").unwrap();
        assert!(scanner.hashes.is_empty());
        assert_eq!(scanner.skipped, [invalid_element()]);
        let long = format!("<sheetProtection a=\"{}\"/>", "a".repeat(ELEMENT_LIMIT));
        assert_eq!(
            scan(&long).unwrap_err(),
            ExtractError::Invalid(format!("protection element exceeds {ELEMENT_LIMIT} bytes"))
        );
    }

    #[test]
    fn worksheet_scan_stops_at_the_limit() {
        let mut xml = b"<worksheet>".to_vec();
        xml.resize(4096, b' ');
        xml.extend_from_slice(format!("<{PROTECTION}/></worksheet>").as_bytes());
        let data = workbook(&xml);

        let data = MemorySource::from(data);
        assert_eq!(hashes(&data, xml.len() as u64).unwrap().hashes.len(), 1);
        let cut = hashes(&data, 1024).unwrap();
        assert!(cut.hashes.is_empty());
        assert_eq!(
            cut.skipped[0].1,
            ExtractError::Invalid("worksheet XML exceeds 1024 bytes".to_owned())
        );
    }

    #[test]
    fn worksheet_scan_notes_unterminated_markup() {
        let data = MemorySource::from(workbook(b"<worksheet><!-- open"));
        assert_eq!(hashes(&data, 1024).unwrap().skipped.len(), 1);
    }
}
