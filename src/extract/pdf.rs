//! PDF Standard security handler extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt};
use crate::types::Pdf;
use crate::{HashType, HashValue};

pub struct PdfExtractor;

const NOT_PDF: &str = "not a PDF document";
const MISSING_STANDARD: &str = "PDF has no Standard encryption dictionary";

#[derive(Debug)]
enum Value {
    Name(Vec<u8>),
    Bytes(Vec<u8>),
    Integer(i64),
    Boolean(bool),
    Array(Vec<Value>),
    Dictionary(Vec<(Vec<u8>, Value)>),
    Reference(i64, i64),
    Null,
}

impl Value {
    fn name(&self) -> Option<&[u8]> {
        match self {
            Self::Name(name) => Some(name),
            _ => None,
        }
    }

    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    fn integer(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }

    fn boolean(&self) -> Option<bool> {
        match self {
            Self::Boolean(value) => Some(*value),
            _ => None,
        }
    }
}

type Dictionary = Vec<(Vec<u8>, Value)>;

/// Longest string or comment read while little work has been wasted on
/// dictionaries that do not parse, and the limit after that. Without one, a
/// file full of unclosed strings is read to its end once for each of them.
const MAX_STRING: usize = 64 * 1024;
const SHORT_STRING: usize = 1024;
const WASTED_WORK: usize = 4 * 1024 * 1024;

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
    max_string: usize,
    /// Bytes searched for the end of strings that have none.
    searched: usize,
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self {
            data,
            pos,
            max_string: MAX_STRING,
            searched: 0,
        }
    }

    /// Fails unless `end` occurs within the string limit from here, so that an
    /// unclosed string costs one fast search.
    fn expect_end(&mut self, end: u8) -> Result<(), ExtractError> {
        let rest = &self.data[self.pos..];
        let window = &rest[..rest.len().min(self.max_string)];
        if memchr::memchr(end, window).is_none() {
            self.searched += window.len();
            return Err(ExtractError::Invalid(
                "PDF string is unterminated or too long".to_owned(),
            ));
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        let start = self.pos;
        loop {
            while self.peek().is_some_and(is_whitespace) {
                self.pos += 1;
            }
            if self.peek() != Some(b'%') || self.pos - start > self.max_string {
                break;
            }
            let rest = &self.data[self.pos..];
            let window = &rest[..rest.len().min(self.max_string)];
            self.pos += memchr::memchr2(b'\n', b'\r', window).unwrap_or(window.len());
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, ExtractError> {
        if depth > 32 {
            return Err(ExtractError::Invalid(
                "PDF object nesting is too deep".to_owned(),
            ));
        }
        self.skip_whitespace();
        match self.peek() {
            Some(b'<') if self.data.get(self.pos + 1) == Some(&b'<') => {
                self.parse_dictionary(depth)
            }
            Some(b'<') => self.parse_hex_string(),
            Some(b'[') => self.parse_array(depth),
            Some(b'(') => self.parse_literal_string(),
            Some(b'/') => self.parse_name(),
            Some(b't') if self.data[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Value::Boolean(true))
            }
            Some(b'f') if self.data[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Value::Boolean(false))
            }
            Some(b'n') if self.data[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(Value::Null)
            }
            Some(b'+' | b'-' | b'.' | b'0'..=b'9') => self.parse_number_or_reference(),
            Some(_) => Err(ExtractError::Invalid("unsupported PDF token".to_owned())),
            None => Err(ExtractError::Invalid("unexpected end of PDF".to_owned())),
        }
    }

    fn parse_number_or_reference(&mut self) -> Result<Value, ExtractError> {
        let value = self.parse_number()?;
        let after_value = self.pos;

        self.skip_whitespace();
        if self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            let generation = self.parse_number()?;
            self.skip_whitespace();
            if self.peek() == Some(b'R') {
                self.pos += 1;
                return Ok(Value::Reference(value, generation));
            }
        }
        self.pos = after_value;
        Ok(Value::Integer(value))
    }

    /// Reads a number as an integer: a real number loses its fraction, and an
    /// integer over 64 bits keeps its low bits. Some writers store the 32-bit
    /// permissions in either form.
    fn parse_number(&mut self) -> Result<i64, ExtractError> {
        self.skip_whitespace();
        let negative = self.peek() == Some(b'-');
        if matches!(self.peek(), Some(b'+' | b'-')) {
            self.pos += 1;
        }
        let digits = self.pos;
        let mut value = 0_i64;
        while let Some(byte @ b'0'..=b'9') = self.peek() {
            value = value.wrapping_mul(10).wrapping_add(i64::from(byte - b'0'));
            self.pos += 1;
        }
        let mut count = self.pos - digits;
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let fraction = self.pos;
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.pos += 1;
            }
            count += self.pos - fraction;
        }
        if count == 0 {
            return Err(ExtractError::Invalid("expected a PDF number".to_owned()));
        }
        Ok(if negative {
            value.wrapping_neg()
        } else {
            value
        })
    }

    fn parse_name(&mut self) -> Result<Value, ExtractError> {
        if self.peek() != Some(b'/') {
            return Err(ExtractError::Invalid("expected a PDF name".to_owned()));
        }
        self.pos += 1;
        let start = self.pos;
        while self.peek().is_some_and(|byte| !is_delimiter(byte)) {
            self.pos += 1;
        }
        Ok(Value::Name(decode_name(&self.data[start..self.pos])))
    }

    fn parse_literal_string(&mut self) -> Result<Value, ExtractError> {
        if self.peek() != Some(b'(') {
            return Err(ExtractError::Invalid(
                "expected a PDF literal string".to_owned(),
            ));
        }
        self.pos += 1;
        let start = self.pos;
        self.expect_end(b')')?;
        let mut depth = 1;
        let mut out = Vec::new();
        while let Some(byte) = self.peek() {
            if self.pos - start > self.max_string {
                break;
            }
            self.pos += 1;
            match byte {
                b'(' => {
                    depth += 1;
                    out.push(byte);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(Value::Bytes(out));
                    }
                    out.push(byte);
                }
                b'\\' => self.parse_escape(&mut out)?,
                _ => out.push(byte),
            }
        }
        Err(ExtractError::Invalid(
            "unterminated PDF literal string".to_owned(),
        ))
    }

    fn parse_escape(&mut self, out: &mut Vec<u8>) -> Result<(), ExtractError> {
        let Some(byte) = self.peek() else {
            return Err(ExtractError::Invalid(
                "unterminated PDF string escape".to_owned(),
            ));
        };
        self.pos += 1;
        match byte {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'(' | b')' | b'\\' => out.push(byte),
            b'\r' => {
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                }
            }
            b'\n' => {}
            b'0'..=b'7' => {
                let mut value = u16::from(byte - b'0');
                for _ in 0..2 {
                    match self.peek() {
                        Some(digit @ b'0'..=b'7') => {
                            value = value * 8 + u16::from(digit - b'0');
                            self.pos += 1;
                        }
                        _ => break,
                    }
                }
                out.push((value & 0xff) as u8);
            }
            other => out.push(other),
        }
        Ok(())
    }

    fn parse_hex_string(&mut self) -> Result<Value, ExtractError> {
        if self.peek() != Some(b'<') {
            return Err(ExtractError::Invalid(
                "expected a PDF hexadecimal string".to_owned(),
            ));
        }
        self.pos += 1;
        self.expect_end(b'>')?;
        let mut nibbles = Vec::new();
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'>' => {
                    if nibbles.len() % 2 != 0 {
                        nibbles.push(0);
                    }
                    let bytes = nibbles
                        .chunks_exact(2)
                        .map(|pair| (pair[0] << 4) | pair[1])
                        .collect();
                    return Ok(Value::Bytes(bytes));
                }
                byte if byte.is_ascii_whitespace() => {}
                byte => {
                    let nibble = hex_nibble(byte).ok_or_else(|| {
                        ExtractError::Invalid("invalid PDF hexadecimal string".to_owned())
                    })?;
                    nibbles.push(nibble);
                }
            }
        }
        Err(ExtractError::Invalid(
            "unterminated PDF hexadecimal string".to_owned(),
        ))
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, ExtractError> {
        self.pos += 1;
        let mut values = Vec::new();
        loop {
            self.skip_whitespace();
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(values));
                }
                Some(_) => values.push(self.parse_value(depth + 1)?),
                None => {
                    return Err(ExtractError::Invalid("unterminated PDF array".to_owned()));
                }
            }
        }
    }

    fn parse_dictionary(&mut self, depth: usize) -> Result<Value, ExtractError> {
        self.pos += 2;
        let mut entries = Vec::new();
        loop {
            self.skip_whitespace();
            match self.peek() {
                Some(b'>') if self.data.get(self.pos + 1) == Some(&b'>') => {
                    self.pos += 2;
                    return Ok(Value::Dictionary(entries));
                }
                Some(b'/') => {
                    let Value::Name(name) = self.parse_name()? else {
                        unreachable!();
                    };
                    let value = self.parse_value(depth + 1)?;
                    entries.push((name, value));
                }
                Some(_) => {
                    return Err(ExtractError::Invalid(
                        "invalid PDF dictionary entry".to_owned(),
                    ));
                }
                None => {
                    return Err(ExtractError::Invalid(
                        "unterminated PDF dictionary".to_owned(),
                    ));
                }
            }
        }
    }
}

fn is_whitespace(byte: u8) -> bool {
    matches!(byte, b'\0' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

fn is_delimiter(byte: u8) -> bool {
    is_whitespace(byte)
        || matches!(
            byte,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes the `#xx` escapes of a name.
fn decode_name(raw: &[u8]) -> Vec<u8> {
    let mut name = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'#'
            && let [high, low, ..] = tail
            && let (Some(high), Some(low)) = (hex_nibble(*high), hex_nibble(*low))
        {
            name.push((high << 4) | low);
            rest = &tail[2..];
        } else {
            name.push(byte);
            rest = tail;
        }
    }
    name
}

fn dictionary_value<'a>(entries: &'a [(Vec<u8>, Value)], key: &[u8]) -> Option<&'a Value> {
    entries
        .iter()
        .find_map(|(name, value)| (name == key).then_some(value))
}

/// First element of a trailer's document ID array.
fn first_id(value: &Value) -> Option<&[u8]> {
    match value {
        Value::Array(values) => values.first().and_then(Value::bytes),
        _ => None,
    }
}

/// How far a scan step advances, and how far a dictionary may reach beyond it.
const SCAN_STEP: u64 = 4 * 1024 * 1024;
const SCAN_OVERLAP: u64 = 256 * 1024;
/// Bytes before a dictionary that can hold its `12 0 obj`.
const SCAN_LEAD: u64 = 64;

struct EncryptionDictionary {
    offset: u64,
    /// Object and generation number, unless it lies directly in a trailer.
    object: Option<(i64, i64)>,
    filter: Option<Vec<u8>>,
    entries: Dictionary,
}

struct Trailer {
    offset: u64,
    end: u64,
    /// Object it names as encryption dictionary, or `None` when it holds the
    /// dictionary itself.
    encrypt: Option<(i64, i64)>,
    id: Result<Vec<u8>, ExtractError>,
}

/// What a PDF file, or several joined or nested ones, holds for extraction.
#[derive(Default)]
struct Scan {
    dictionaries: Vec<EncryptionDictionary>,
    trailers: Vec<Trailer>,
    /// Every document ID array, for files whose trailer cannot be read.
    ids: Vec<(u64, Vec<u8>)>,
    headers: Vec<u64>,
    names_encryption: bool,
    wasted: usize,
}

impl Scan {
    /// Collects the records that start in `start..end` of the source.
    fn read(&mut self, source: &dyn ReadAt, start: u64, end: u64) -> Result<(), ExtractError> {
        let mut offset = start;
        while offset < end {
            let next = end.min(offset + SCAN_STEP);
            let from = start.max(offset.saturating_sub(SCAN_LEAD));
            let to = end.min(next + SCAN_OVERLAP);
            let data = source
                .read_vec(from, to - from)
                .map_err(|error| ExtractError::Invalid(format!("cannot read PDF: {error}")))?;
            self.scan(
                &data,
                from,
                (offset - from) as usize,
                (next - from) as usize,
            );
            offset = next;
        }
        Ok(())
    }

    fn parse(&mut self, data: &[u8], pos: usize) -> Option<(Value, usize)> {
        let mut parser = Parser::new(data, pos);
        if self.wasted > WASTED_WORK {
            parser.max_string = SHORT_STRING;
        }
        match parser.parse_value(0) {
            Ok(value) => Some((value, parser.pos)),
            Err(_) => {
                self.wasted += parser.pos - pos + parser.searched;
                None
            }
        }
    }

    fn scan(&mut self, data: &[u8], base: u64, start: usize, end: usize) {
        for pos in start..end {
            let rest = &data[pos..];
            let offset = base + pos as u64;
            match rest[0] {
                b'<' if rest.get(1) == Some(&b'<') => {
                    if let Some((Value::Dictionary(entries), end)) = self.parse(data, pos) {
                        self.dictionary(entries, offset, base + end as u64, object(data, pos));
                    }
                }
                b'/' if rest.starts_with(b"/ID")
                    && rest.get(3).is_none_or(|b| is_delimiter(*b)) =>
                {
                    if let Some((value, _)) = self.parse(data, pos + 3)
                        && let Some(id) = first_id(&value)
                    {
                        self.ids.push((offset, id.to_vec()));
                    }
                }
                b'/' if rest.starts_with(b"/Encrypt") => self.names_encryption = true,
                b'%' if rest.starts_with(b"%PDF-") => self.headers.push(offset),
                _ => {}
            }
        }
    }

    fn dictionary(
        &mut self,
        entries: Dictionary,
        offset: u64,
        end: u64,
        object: Option<(i64, i64)>,
    ) {
        let integer = |key: &[u8]| {
            dictionary_value(&entries, key)
                .and_then(Value::integer)
                .is_some()
        };
        let holds = |keys: &[&[u8]]| {
            keys.iter()
                .any(|key| dictionary_value(&entries, key).is_some())
        };
        let encrypt = match dictionary_value(&entries, b"Encrypt") {
            Some(Value::Reference(number, generation)) => Some(Some((*number, *generation))),
            Some(Value::Dictionary(_)) => Some(None),
            _ => None,
        };
        if let Some(encrypt) = encrypt {
            let id = match dictionary_value(&entries, b"ID") {
                None | Some(Value::Null) => Ok(Vec::new()),
                Some(value) => first_id(value).map(<[u8]>::to_vec).ok_or_else(|| {
                    ExtractError::Unsupported("PDF document ID is not a direct array".to_owned())
                }),
            };
            self.trailers.push(Trailer {
                offset,
                end,
                encrypt,
                id,
            });
        }
        let filter = dictionary_value(&entries, b"Filter")
            .and_then(Value::name)
            .map(<[u8]>::to_vec);
        // Only the Standard handler has a revision. Without one, the crypt
        // filters or recipients tell a handler from a signature.
        let handler = if integer(b"R") {
            holds(&[b"O", b"U", b"Recipients", b"SubFilter", b"CF"])
        } else {
            filter.is_some() && holds(&[b"Recipients", b"CF"])
        };
        if integer(b"V") && handler {
            self.dictionaries.push(EncryptionDictionary {
                offset,
                object,
                filter,
                entries,
            });
        }
    }

    /// The document ID that belongs to an encryption dictionary, from the
    /// trailer that names it. In joined files it is the nearest one after the
    /// dictionary in the same document, or else before it: the first-page
    /// trailer of a linearized file.
    fn document_id(&self, dictionary: &EncryptionDictionary) -> Result<Vec<u8>, ExtractError> {
        let start = dictionary.offset;
        let next_header = self
            .headers
            .iter()
            .copied()
            .find(|header| *header > start)
            .unwrap_or(u64::MAX);
        let owners = || {
            self.trailers
                .iter()
                .filter(|trailer| match trailer.encrypt {
                    Some(reference) => dictionary.object == Some(reference),
                    None => trailer.offset < start && start < trailer.end,
                })
        };
        let owner = owners()
            .find(|trailer| trailer.offset > start && trailer.offset < next_header)
            .or_else(|| owners().rfind(|trailer| trailer.offset < start))
            .or_else(|| owners().next_back());
        if let Some(trailer) = owner
            && (trailer.id.is_err() || trailer.id.as_ref().is_ok_and(|id| !id.is_empty()))
        {
            return trailer.id.clone();
        }

        let mut ids: Vec<&[u8]> = self.ids.iter().map(|(_, id)| id.as_slice()).collect();
        ids.sort_unstable();
        ids.dedup();
        match ids.as_slice() {
            _ if owner.is_some() && ids.len() != 1 => Ok(Vec::new()),
            [] => Err(ExtractError::Invalid(
                "PDF trailer has no document ID".to_owned(),
            )),
            [id] => Ok(id.to_vec()),
            _ => self
                .ids
                .iter()
                .find(|(offset, _)| *offset > start && *offset < next_header)
                .map(|(_, id)| id.clone())
                .ok_or_else(|| {
                    ExtractError::Invalid(
                        "no PDF trailer names the encryption dictionary".to_owned(),
                    )
                }),
        }
    }

    fn hashes(&self, artifact: &Artifact) -> Result<Vec<Pdf>, ExtractError> {
        let mut hashes = Vec::new();
        let mut errors: Vec<ExtractError> = Vec::new();
        for dictionary in &self.dictionaries {
            let result = if dictionary.filter.as_deref() == Some(b"Standard") {
                let revision = dictionary_value(&dictionary.entries, b"R").and_then(Value::integer);
                match self.document_id(dictionary) {
                    // Revisions 5 and 6 do not use the document ID.
                    Err(_) if revision.is_some_and(|revision| revision >= 5) => Ok(Vec::new()),
                    id => id,
                }
                .and_then(|id| convert_dictionary(&dictionary.entries, &id))
            } else {
                Err(ExtractError::Unsupported(unsupported_handler(
                    dictionary.filter.as_deref(),
                )))
            };
            match result {
                Ok(hash) if hashes.contains(&hash) => {}
                Ok(hash) => hashes.push(hash),
                Err(error) if errors.contains(&error) => {}
                Err(error) => errors.push(error),
            }
        }
        if hashes.is_empty() {
            return Err(errors
                .into_iter()
                .next()
                .unwrap_or_else(|| ExtractError::Unsupported(MISSING_STANDARD.to_owned())));
        }
        for error in errors {
            artifact.note_skipped(format!("an encryption dictionary: {error}"));
        }
        Ok(hashes)
    }
}

/// Object and generation number of the object whose value starts at `pos`.
fn object(data: &[u8], pos: usize) -> Option<(i64, i64)> {
    let before = data[pos.saturating_sub(SCAN_LEAD as usize)..pos]
        .trim_ascii_end()
        .strip_suffix(b"obj")?;
    let mut words = before
        .rsplit(|byte| is_whitespace(*byte))
        .filter(|word| !word.is_empty());
    let generation = number(words.next()?)?;
    Some((number(words.next()?)?, generation))
}

fn number(word: &[u8]) -> Option<i64> {
    let digits = word.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(&word[word.len() - digits..])
        .ok()?
        .parse()
        .ok()
}

fn unsupported_handler(filter: Option<&[u8]>) -> String {
    match filter {
        Some(name) if name == b"Adobe.PubSec" => "PDF uses certificate encryption (Adobe.PubSec); the file key is wrapped to recipient certificates, not derived from a password".to_owned(),
        Some(name) if name == b"Adobe.APS" => "PDF uses Adobe policy-server protection (Adobe.APS); the file key is released by the Adobe service, not derived from a password".to_owned(),
        Some(name) => format!(
            "PDF uses the `{}` security handler, which is not password-based; only the Standard handler can be extracted",
            String::from_utf8_lossy(name)
        ),
        None => MISSING_STANDARD.to_owned(),
    }
}

fn required_integer(entries: &[(Vec<u8>, Value)], key: &[u8]) -> Result<i64, ExtractError> {
    dictionary_value(entries, key)
        .and_then(Value::integer)
        .ok_or_else(|| {
            ExtractError::Invalid(format!(
                "PDF encryption dictionary is missing /{}",
                String::from_utf8_lossy(key)
            ))
        })
}

fn required_bytes(entries: &[(Vec<u8>, Value)], key: &[u8]) -> Result<Vec<u8>, ExtractError> {
    dictionary_value(entries, key)
        .and_then(Value::bytes)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            ExtractError::Invalid(format!(
                "PDF encryption dictionary is missing /{}",
                String::from_utf8_lossy(key)
            ))
        })
}

/// The key length in bits. Versions 1 and 5 and revision 2 fix it. Version 4
/// always uses 128 bits unless the crypt filter of the document's streams,
/// strings or attachments is RC4 with a length of its own, which is in bytes,
/// though some writers give bits.
fn key_length(entries: &[(Vec<u8>, Value)], version: i64, revision: i64) -> i64 {
    match version {
        _ if revision == 2 => 40,
        1 => 40,
        5 => 256,
        4 => crypt_filter_length(entries).unwrap_or(128),
        _ => dictionary_value(entries, b"Length")
            .and_then(Value::integer)
            .unwrap_or(40),
    }
}

fn crypt_filter_length(entries: &[(Vec<u8>, Value)]) -> Option<i64> {
    let Some(Value::Dictionary(filters)) = dictionary_value(entries, b"CF") else {
        return None;
    };
    let filter = [b"StmF".as_slice(), b"StrF", b"EFF"]
        .iter()
        .filter_map(|key| dictionary_value(entries, key).and_then(Value::name))
        .find_map(|name| match dictionary_value(filters, name) {
            Some(Value::Dictionary(filter)) => Some(filter),
            _ => None,
        })?;
    if dictionary_value(filter, b"CFM").and_then(Value::name) != Some(b"V2".as_slice()) {
        return None;
    }
    match dictionary_value(filter, b"Length").and_then(Value::integer)? {
        length @ 5..=16 => Some(length * 8),
        length @ 40..=128 => Some(length),
        _ => None,
    }
}

/// Fits a check value of revisions 2 to 4 to its 32 bytes. Readers ignore
/// what follows them and take missing bytes as zero.
fn check_value(mut value: Vec<u8>, revision: i64) -> Vec<u8> {
    if revision <= 4 {
        value.resize(32, 0);
    }
    value
}

/// Longest document ID or key value the tools read.
const MAX_VALUE: usize = 128;

fn convert_dictionary(entries: &[(Vec<u8>, Value)], id: &[u8]) -> Result<Pdf, ExtractError> {
    let version = required_integer(entries, b"V")?;
    let revision = required_integer(entries, b"R")?;
    if !matches!((version, revision), (1 | 2 | 4, 2..=4) | (5, 5 | 6)) {
        return Err(ExtractError::Unsupported(format!(
            "unsupported PDF encryption version V={version} R={revision}"
        )));
    }
    let key_length = key_length(entries, version, revision);
    if !(40..=256).contains(&key_length) || key_length % 8 != 0 {
        return Err(ExtractError::Invalid(format!(
            "invalid PDF key length {key_length}"
        )));
    }
    let permissions = required_integer(entries, b"P")?;
    let encrypt_metadata = dictionary_value(entries, b"EncryptMetadata")
        .and_then(Value::boolean)
        .unwrap_or(true);
    let owner = required_bytes(entries, b"O")?;
    let user = required_bytes(entries, b"U")?;
    if owner.is_empty() || user.len() < 16 {
        return Err(ExtractError::Invalid(
            "PDF encryption dictionary has a truncated check value".to_owned(),
        ));
    }

    let (mut user_encryption, mut owner_encryption) = (None, None);
    if revision >= 5 {
        let user_key = required_bytes(entries, b"UE")?;
        let owner_key = required_bytes(entries, b"OE")?;
        if user_key.is_empty() || owner_key.is_empty() {
            return Err(ExtractError::Invalid(
                "PDF encryption dictionary has an empty key value".to_owned(),
            ));
        }
        user_encryption = Some(user_key);
        owner_encryption = Some(owner_key);
    }

    let pdf = Pdf {
        version: u8::try_from(version)
            .map_err(|_| ExtractError::Invalid("invalid PDF version".to_owned()))?,
        revision: u8::try_from(revision)
            .map_err(|_| ExtractError::Invalid("invalid PDF revision".to_owned()))?,
        key_length: u32::try_from(key_length)
            .map_err(|_| ExtractError::Invalid("invalid PDF key length".to_owned()))?,
        permissions: permissions as i32,
        encrypt_metadata: u8::from(encrypt_metadata),
        document_id: id.to_vec(),
        user_key: check_value(user, revision),
        owner_key: check_value(owner, revision),
        user_encryption,
        owner_encryption,
        rc4_key: None,
        user_password: None,
    };
    let too_long = [
        Some(&pdf.document_id),
        Some(&pdf.user_key),
        Some(&pdf.owner_key),
        pdf.user_encryption.as_ref(),
        pdf.owner_encryption.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| value.len() > MAX_VALUE);
    if too_long {
        return Err(ExtractError::Unsupported(format!(
            "a PDF encryption value is over {MAX_VALUE} bytes"
        )));
    }
    Ok(pdf)
}

/// Bytes read to find the `%PDF-` header.
const HEADER_WINDOW: u64 = 1024;
/// How much a probe reads: a file up to this size whole, and of a larger one
/// both ends. The trailer and cross-reference stream, which name the
/// encryption dictionary, are at the end; a linearized file repeats them in
/// its first-page trailer.
const PROBE_LIMIT: u64 = super::PROBE_BUDGET - HEADER_WINDOW;

fn check_header(source: &dyn ReadAt) -> Result<(), ExtractError> {
    let head = source
        .read_vec(0, source.len().min(HEADER_WINDOW))
        .map_err(|error| ExtractError::Invalid(format!("cannot read PDF: {error}")))?;
    if !head.windows(5).any(|window| window == b"%PDF-") {
        return Err(ExtractError::Unsupported(NOT_PDF.to_owned()));
    }
    Ok(())
}

fn parse_for_probe(artifact: &Artifact) -> Result<Vec<Pdf>, ExtractError> {
    let source = artifact.primary();
    check_header(source)?;
    let len = source.len();
    let mut scan = Scan::default();
    if len <= PROBE_LIMIT {
        scan.read(source, 0, len)?;
        return scan.hashes(artifact);
    }
    scan.read(source, 0, PROBE_LIMIT / 2)?;
    scan.read(source, len - PROBE_LIMIT / 2, len)?;
    match scan.hashes(artifact) {
        Err(ExtractError::Unsupported(reason))
            if reason == MISSING_STANDARD && scan.names_encryption =>
        {
            Err(ExtractError::Invalid(
                "encrypted PDF whose encryption dictionary lies beyond the part the probe reads"
                    .to_owned(),
            ))
        }
        result => result,
    }
}

impl Extractor for PdfExtractor {
    fn slug(&self) -> &'static str {
        Pdf::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse_for_probe(artifact) {
            Ok(hashes) if !hashes.is_empty() => Probe::yes("PDF Standard encryption dictionary"),
            Ok(_) => Probe::No,
            Err(ExtractError::Unsupported(reason))
                if reason == NOT_PDF || reason == MISSING_STANDARD =>
            {
                Probe::No
            }
            Err(ExtractError::Unsupported(reason)) if reason.starts_with("PDF uses ") => {
                Probe::unsupported(reason)
            }
            Err(error) => Probe::maybe(error.to_string()),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let source = artifact.primary();
        check_header(source)?;
        let mut scan = Scan::default();
        scan.read(source, 0, source.len())?;
        Ok(scan
            .hashes(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
