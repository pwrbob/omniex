//! SIP digest authentication extraction.
//!
//! Digest parameters are taken from `Authorization` and
//! `Proxy-Authorization` request headers, split into the hashcat `$sip$`
//! field layout.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use super::net::{self, Protocol};
use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe};
use crate::types::SipDigest;
use crate::{HashType, HashValue};

const MAX_STREAM: usize = 1024 * 1024;

/// Extracts SIP digest authentication headers from a packet capture.
pub struct SipDigestExtractor;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Record {
    username: String,
    realm: String,
    method: String,
    uri_prefix: String,
    uri_resource: String,
    uri_suffix: String,
    nonce: String,
    nonce_client: String,
    nonce_count: String,
    qop: String,
    digest: [u8; 16],
}

#[derive(Default)]
struct Parsed {
    sip: bool,
    records: Vec<Record>,
    left_out: LeftOut,
    end: net::End,
}

/// One direction of a TCP connection.
#[derive(Default)]
struct Direction {
    buffer: Vec<u8>,
    /// Where the search for the end of the headers goes on.
    searched: usize,
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_digest(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[index] = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
    }
    Some(out)
}

fn parameters(input: &str) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let mut rest = input;
    loop {
        rest = rest
            .trim_start_matches(|character: char| character == ',' || character.is_whitespace());
        if rest.is_empty() {
            break;
        }
        let Some(equals) = rest.find('=') else {
            break;
        };
        let name = &rest[..equals];
        if let Some(comma) = name.find(',') {
            // A parameter without a value.
            rest = &rest[comma + 1..];
            continue;
        }
        let key = name.trim().to_ascii_lowercase();
        let after = &rest[equals + 1..];
        let value;
        if let Some(quoted) = after.trim_start().strip_prefix('"') {
            let mut text = String::new();
            let mut escaped = false;
            let mut end = None;
            for (index, character) in quoted.char_indices() {
                if escaped {
                    text.push(character);
                    escaped = false;
                } else if character == '\\' {
                    escaped = true;
                } else if character == '"' {
                    end = Some(index + 1);
                    break;
                } else {
                    text.push(character);
                }
            }
            let Some(end) = end else {
                break;
            };
            value = text;
            rest = &quoted[end..];
        } else {
            let end = after.find(',').unwrap_or(after.len());
            value = after[..end].trim().to_owned();
            rest = &after[end..];
        }
        result.push((key, value));
    }
    result
}

fn split_uri(uri: &str) -> (String, String, String) {
    match uri.split_once(':') {
        Some((prefix, rest)) => match rest.rsplit_once(':') {
            Some((resource, suffix)) => (prefix.to_owned(), resource.to_owned(), suffix.to_owned()),
            None => (prefix.to_owned(), rest.to_owned(), String::new()),
        },
        None => (String::new(), uri.to_owned(), String::new()),
    }
}

/// Reads the value of an authorization header. `None` when it is not a
/// complete digest login, and an error when no line can hold it.
fn digest_record(method: &str, value: &str) -> Option<Result<Record, &'static str>> {
    let value = value.trim();
    let rest = value
        .get(..6)
        .filter(|prefix| prefix.eq_ignore_ascii_case("digest"))?;
    let fields = parameters(value.get(rest.len()..)?.trim_start_matches(','));
    let get = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };

    if let Some(algorithm) = get("algorithm")
        && !algorithm.eq_ignore_ascii_case("MD5")
    {
        return Some(Err("SIP logins with an algorithm other than MD5"));
    }
    let qop = get("qop").unwrap_or("");
    if !qop.is_empty() && !qop.eq_ignore_ascii_case("auth") {
        // With `auth-int` the response covers the message body too.
        return Some(Err(
            "SIP logins with a quality of protection other than `auth`",
        ));
    }
    let response = get("response")?;
    let username = get("username")?;
    let realm = get("realm")?;
    let nonce = get("nonce")?;
    let uri = get("uri")?;
    let digest = decode_digest(response)?;
    if username.is_empty() || realm.is_empty() || nonce.is_empty() || uri.is_empty() {
        return None;
    }
    let (uri_prefix, uri_resource, uri_suffix) = split_uri(uri);
    if uri_resource.is_empty() {
        return None;
    }
    let nonce_count = get("nc").unwrap_or("");
    let nonce_client = get("cnonce").unwrap_or("");
    if !qop.is_empty() && (nonce_count.is_empty() || nonce_client.is_empty()) {
        return None;
    }
    let record = Record {
        username: username.to_owned(),
        realm: realm.to_owned(),
        method: method.to_owned(),
        uri_prefix,
        uri_resource,
        uri_suffix,
        nonce: nonce.to_owned(),
        nonce_client: nonce_client.to_owned(),
        nonce_count: nonce_count.to_owned(),
        qop: qop.to_owned(),
        digest,
    };
    let fields = [
        &record.username,
        &record.realm,
        &record.uri_prefix,
        &record.uri_resource,
        &record.uri_suffix,
        &record.nonce,
        &record.nonce_client,
        &record.nonce_count,
    ];
    if fields.iter().any(|field| field.contains('*')) {
        return Some(Err(
            "SIP logins with a `*`, which separates the fields of the hash line",
        ));
    }
    Some(Ok(record))
}

/// Header lines with folded ones joined.
fn header_lines(head: &[u8]) -> Vec<Vec<u8>> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut rest = head;
    while !rest.is_empty() {
        let end = memchr::memmem::find(rest, b"\r\n").unwrap_or(rest.len());
        let line = &rest[..end];
        rest = rest.get(end + 2..).unwrap_or_default();
        match lines.last_mut() {
            Some(last) if line.starts_with(b" ") || line.starts_with(b"\t") => {
                last.push(b' ');
                last.extend_from_slice(line.trim_ascii());
            }
            _ => lines.push(line.to_vec()),
        }
    }
    lines
}

/// A header's value when it has one of the names, which ignore case.
fn header<'a>(line: &'a [u8], names: &[&str]) -> Option<&'a [u8]> {
    let colon = memchr::memchr(b':', line)?;
    let name = line[..colon].trim_ascii();
    names
        .iter()
        .any(|wanted| name.eq_ignore_ascii_case(wanted.as_bytes()))
        .then(|| &line[colon + 1..])
}

const HEADER_END: &[u8] = b"\r\n\r\n";

/// Drops the empty lines that may come before a message (RFC 3261, section
/// 7.5) and keep a connection open.
fn skip_empty_lines(data: &[u8]) -> &[u8] {
    let start = data
        .iter()
        .position(|byte| !matches!(byte, b'\r' | b'\n'))
        .unwrap_or(data.len());
    &data[start..]
}

/// Whether data can be the start of a request line or a status line.
fn starts_like_sip(data: &[u8]) -> bool {
    let data = &data[..data.len().min(32)];
    let word = data.split(|byte| *byte == b' ').next().unwrap_or_default();
    let method = |word: &[u8]| {
        word.iter()
            .all(|byte| byte.is_ascii_uppercase() || *byte == b'_')
    };
    method(word) && word.len() < 32 || b"SIP/2.0".starts_with(word)
}

/// Reads the headers of one message. The body can be anything, as can header
/// lines other than the ones read here.
fn parse_head(head: &[u8], parsed: &mut Parsed) {
    let mut lines = header_lines(head).into_iter();
    let request = lines.next().unwrap_or_default();
    let words: Vec<&[u8]> = request.split(|byte| *byte == b' ').collect();
    let [method, _uri, b"SIP/2.0"] = words[..] else {
        return;
    };
    let Some(method) = std::str::from_utf8(method)
        .ok()
        .filter(|method| !method.is_empty() && starts_like_sip(method.as_bytes()))
    else {
        return;
    };
    parsed.sip = true;
    for line in lines {
        let Some(value) = header(&line, &["Authorization", "Proxy-Authorization"]) else {
            continue;
        };
        let Ok(value) = std::str::from_utf8(value) else {
            parsed
                .left_out
                .add("SIP logins with text that is not UTF-8");
            continue;
        };
        match digest_record(method, value) {
            Some(Ok(record)) => parsed.records.push(record),
            Some(Err(reason)) => parsed.left_out.add(reason),
            None => {}
        }
    }
}

fn parse_datagram(data: &[u8], parsed: &mut Parsed) {
    let data = skip_empty_lines(data);
    if starts_like_sip(data)
        && let Some(end) = memchr::memmem::find(data, HEADER_END)
    {
        parse_head(&data[..end], parsed);
    }
}

fn content_length(head: &[u8]) -> usize {
    header_lines(head)
        .iter()
        .find_map(|line| {
            let value = header(line, &["Content-Length", "l"])?;
            std::str::from_utf8(value).ok()?.trim().parse().ok()
        })
        .unwrap_or(0)
}

impl Direction {
    fn clear(&mut self) {
        self.buffer.clear();
        self.searched = 0;
    }

    /// Adds bytes and reads the messages that are complete. A stream that is
    /// not SIP, such as a TLS download, is dropped instead of buffered.
    fn push(&mut self, payload: &[u8], parsed: &mut Parsed) {
        self.buffer.extend_from_slice(payload);
        loop {
            if self.searched == 0 {
                let empty = self.buffer.len() - skip_empty_lines(&self.buffer).len();
                self.buffer.drain(..empty);
                if !starts_like_sip(&self.buffer) {
                    self.clear();
                    return;
                }
            }
            let Some(found) = memchr::memmem::find(&self.buffer[self.searched..], HEADER_END)
            else {
                self.searched = self.buffer.len().saturating_sub(HEADER_END.len() - 1);
                break;
            };
            let end = self.searched + found;
            // The body may still be missing; the headers are found again.
            self.searched = end;
            // A length no stream can hold is not a message.
            let Some(total) = (end + HEADER_END.len())
                .checked_add(content_length(&self.buffer[..end]))
                .filter(|total| *total <= MAX_STREAM)
            else {
                self.clear();
                return;
            };
            if self.buffer.len() < total {
                break;
            }
            parse_head(&self.buffer[..end], parsed);
            self.buffer.drain(..total);
            self.searched = 0;
        }
        if self.buffer.len() > MAX_STREAM {
            self.clear();
        }
    }
}

fn scan(artifact: &Artifact) -> Result<Parsed, ExtractError> {
    let source = artifact.primary();
    if !net::is_capture(source) {
        return Err(ExtractError::Unsupported(
            "not a SIP packet capture".to_owned(),
        ));
    }
    let mut parsed = Parsed::default();
    let mut streams: BTreeMap<(SocketAddr, SocketAddr), Direction> = BTreeMap::new();
    let end = net::scan_datagrams(source, |datagram| match datagram.protocol {
        Protocol::Udp => parse_datagram(datagram.payload, &mut parsed),
        Protocol::Tcp => {
            let direction = streams
                .entry((datagram.source, datagram.destination))
                .or_default();
            if datagram.restart {
                direction.clear();
            }
            direction.push(datagram.payload, &mut parsed);
        }
    })?;
    parsed.end = end;
    Ok(parsed)
}

impl Extractor for SipDigestExtractor {
    fn slug(&self) -> &'static str {
        SipDigest::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match scan(artifact) {
            Ok(parsed) if !parsed.records.is_empty() => {
                Probe::yes("SIP digest MD5 Authorization header")
            }
            Ok(parsed) if !parsed.left_out.is_empty() => {
                Probe::maybe("SIP digest authentication that no hash line can hold")
            }
            Ok(parsed) if parsed.sip => {
                Probe::Maybe("SIP message without digest authentication".to_owned())
            }
            Ok(parsed) => parsed.end.probe(),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let parsed = scan(artifact)?;
        parsed
            .left_out
            .report(artifact, !parsed.records.is_empty())?;
        if parsed.records.is_empty() {
            return Err(parsed.end.error("no SIP digest authentication headers"));
        }
        let unique: BTreeSet<Record> = parsed.records.into_iter().collect();
        Ok(unique
            .into_iter()
            .map(|record| {
                Box::new(SipDigest {
                    address1: String::new(),
                    address2: String::new(),
                    username: record.username,
                    realm: record.realm,
                    method: record.method,
                    uri_prefix: record.uri_prefix,
                    uri_resource: record.uri_resource,
                    uri_suffix: record.uri_suffix,
                    nonce: record.nonce,
                    nonce_client: record.nonce_client,
                    nonce_count: record.nonce_count,
                    qop: record.qop,
                    digest: record.digest,
                }) as Box<dyn HashValue>
            })
            .collect())
    }
}
