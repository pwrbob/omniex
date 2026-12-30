//! PKZIP hashes, rendered as a `$pkzip$` or `$pkzip2$` payload.

use std::sync::Arc;

use crate::extract::ReadAt;
use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Payload attached to a PKZIP hash.
///
/// Parsed hashes carry the complete payload. Extraction streams the final
/// record from the artifact when the embedded entry is too large to keep in
/// memory.
#[derive(Clone)]
pub enum PkzipPayload {
    /// Complete serialized payload.
    Owned(String),
    /// Payload whose trailing data record is read from the artifact.
    Streamed(StreamedPayload),
}

impl PkzipPayload {
    /// Serialized payload text, with the streamed data record omitted.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Owned(payload) => payload,
            Self::Streamed(streamed) => &streamed.head,
        }
    }

    /// Builds a payload that reads its data record from `source`.
    #[must_use]
    pub fn streamed(head: String, offset: u64, length: u64, source: Arc<dyn ReadAt>) -> Self {
        Self::Streamed(StreamedPayload {
            head,
            offset,
            length,
            source,
        })
    }
}

impl From<String> for PkzipPayload {
    fn from(payload: String) -> Self {
        Self::Owned(payload)
    }
}

impl AsRef<[u8]> for PkzipPayload {
    fn as_ref(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

impl std::fmt::Debug for PkzipPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Owned(payload) => formatter.debug_tuple("Owned").field(payload).finish(),
            Self::Streamed(streamed) => formatter
                .debug_struct("Streamed")
                .field("head", &streamed.head)
                .field("length", &streamed.length)
                .finish_non_exhaustive(),
        }
    }
}

impl PartialEq for PkzipPayload {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Owned(left), Self::Owned(right)) => left == right,
            (Self::Streamed(left), Self::Streamed(right)) => {
                left.head == right.head && left.length == right.length
            }
            _ => false,
        }
    }
}

impl Eq for PkzipPayload {}

impl std::hash::Hash for PkzipPayload {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self {
            Self::Owned(payload) => {
                0u8.hash(state);
                payload.hash(state);
            }
            Self::Streamed(streamed) => {
                1u8.hash(state);
                streamed.head.hash(state);
                streamed.length.hash(state);
            }
        }
    }
}

/// A `$pkzip$` payload whose trailing data record is read on demand.
#[derive(Clone)]
pub struct StreamedPayload {
    head: String,
    offset: u64,
    length: u64,
    source: Arc<dyn ReadAt>,
}

impl StreamedPayload {
    /// Number of bytes that will be hex-encoded after `head`.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }

    fn write_hex(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        const CHUNK: usize = 16 * 1024;

        let mut input = [0u8; CHUNK];
        let mut output = [0u8; CHUNK * 2];
        let mut offset = self.offset;
        let mut remaining = self.length;
        while remaining > 0 {
            let wanted = usize::try_from(remaining.min(CHUNK as u64)).expect("chunk fits in usize");
            let read = self.source.read_at(offset, &mut input[..wanted])?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "artifact ended before the PKZIP data record",
                ));
            }
            for (index, byte) in input[..read].iter().enumerate() {
                output[index * 2] = HEX[usize::from(byte >> 4)];
                output[index * 2 + 1] = HEX[usize::from(byte & 0x0f)];
            }
            out.write_all(&output[..read * 2])?;
            offset += read as u64;
            remaining -= read as u64;
        }
        Ok(())
    }
}

/// PKZIP hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "PKZIP",
    slug = "pkzip",
    hashcat = [17200, 17210, 17220, 17225, 17230], john = ["PKZIP"],
    modes_fn = pkzip_modes,
)]
pub struct Pkzip {
    /// Signature variant (`pkzip`/`pkzip2`)
    #[field(role = other, encoding = ascii)]
    pub version: String,

    /// Archive payload
    #[field(role = ciphertext, encoding = ascii, ty = "String")]
    pub payload: PkzipPayload,
}

/// Longest entry hashcat reads.
const HASHCAT_MAX_DATA: u64 = 320 * 1024;
/// Most entries in one line.
const MAX_ENTRIES: usize = 8;

/// One entry of a payload, as far as the modes depend on it.
struct Entry {
    checksum_only: bool,
    compression: u8,
    length: u64,
}

/// Reads the entries of a payload and checks what both tools check: the field
/// count, the enumerations, and that each data field has its stated length.
fn entries(version: &str, payload: &PkzipPayload) -> Result<Vec<Entry>, &'static str> {
    fn digits<'a>(field: Option<&'a str>, what: &'static str) -> Result<&'a str, &'static str> {
        field
            .filter(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(what)
    }
    fn number(field: Option<&str>, what: &'static str) -> Result<u64, &'static str> {
        u64::from_str_radix(digits(field, what)?, 16).map_err(|_| what)
    }
    let streamed = match payload {
        PkzipPayload::Owned(_) => None,
        PkzipPayload::Streamed(streamed) => Some(streamed.length),
    };
    let text = payload.as_str();
    let mut fields = text.split('*');
    let count = number(fields.next(), "invalid PKZIP entry count")?;
    let count = usize::try_from(count)
        .ok()
        .filter(|count| (1..=MAX_ENTRIES).contains(count))
        .ok_or("a PKZIP line holds 1 to 8 entries")?;
    if !matches!(fields.next(), Some("0" | "1" | "2")) {
        return Err("the PKZIP checksum size must be 0 to 2");
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let data_type = match fields.next() {
            Some("1") => 1,
            Some("2") => 2,
            Some("3") => 3,
            _ => return Err("the PKZIP data type must be 1 to 3"),
        };
        digits(fields.next(), "invalid PKZIP magic type")?;
        let mut compressed = None;
        if data_type > 1 {
            compressed = Some(number(fields.next(), "invalid PKZIP compressed length")?);
            for what in [
                "invalid PKZIP uncompressed length",
                "invalid PKZIP CRC",
                "invalid PKZIP offset",
                "invalid PKZIP additional offset",
            ] {
                digits(fields.next(), what)?;
            }
        }
        let compression = match fields.next() {
            Some("0") => 0,
            Some("8") => 8,
            _ => return Err("the PKZIP compression type must be 0 or 8"),
        };
        let length = number(fields.next(), "invalid PKZIP data length")?;
        let checksums = if version == "pkzip2" { 2 } else { 1 };
        for _ in 0..checksums {
            if digits(fields.next(), "invalid PKZIP checksum")?.len() != 4 {
                return Err("a PKZIP checksum must be four digits");
            }
        }
        let data = fields.next().ok_or("missing PKZIP data")?;
        if data_type == 3 {
            if data.is_empty() {
                return Err("missing PKZIP file name");
            }
        } else {
            if compressed.is_some_and(|compressed| compressed != length) {
                return Err("the PKZIP data length does not match the compressed length");
            }
            let given = match streamed {
                Some(streamed) if index + 1 == count => streamed,
                _ => {
                    digits(Some(data), "invalid PKZIP data")
                        .ok()
                        .filter(|data| data.len().is_multiple_of(2))
                        .ok_or("invalid PKZIP data")?
                        .len() as u64
                        / 2
                }
            };
            if given != length {
                return Err("the PKZIP data does not have its stated length");
            }
        }
        entries.push(Entry {
            checksum_only: data_type == 1,
            compression,
            length,
        });
    }
    let end = if streamed.is_some() { None } else { Some("") };
    if fields.next() != end || fields.next().is_some() {
        return Err("unexpected fields after the PKZIP entries");
    }
    Ok(entries)
}

pub fn pkzip_modes(value: &Pkzip) -> Vec<crate::Mode> {
    let Ok(entries) = entries(&value.version, &value.payload) else {
        return Vec::new();
    };
    if entries.iter().any(|entry| entry.length > HASHCAT_MAX_DATA) {
        return Pkzip::DESCRIPTOR.john_modes().collect();
    }
    let count = entries.len();
    let checksum_only = entries.iter().all(|entry| entry.checksum_only);

    let compressed = entries.iter().all(|entry| entry.compression == 8);
    let uncompressed = entries.iter().all(|entry| entry.compression == 0);
    let mut modes = Vec::new();
    if count == 1 && !checksum_only {
        if compressed {
            modes.push(crate::Mode::Hashcat(17200));
            modes.push(crate::Mode::Hashcat(17220));
        } else if uncompressed {
            modes.push(crate::Mode::Hashcat(17210));
        }
        modes.push(crate::Mode::Hashcat(17225));
    } else if count == 1 {
        modes.push(crate::Mode::Hashcat(17225));
    } else {
        if compressed {
            modes.push(crate::Mode::Hashcat(17220));
        }
        modes.push(crate::Mode::Hashcat(17225));
        if count >= 3 {
            modes.push(crate::Mode::Hashcat(17230));
        }
    }
    if !modes.is_empty() {
        modes.push(crate::Mode::John("PKZIP"));
    }
    modes
}

impl Parse for Pkzip {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (version, suffix) = if input.starts_with("$pkzip2$") {
            ("pkzip2", "$/pkzip2$")
        } else if input.starts_with("$pkzip$") {
            ("pkzip", "$/pkzip$")
        } else {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                0,
                "expected a PKZIP signature",
            ));
        };
        let payload = input
            .strip_prefix(if version == "pkzip2" {
                "$pkzip2$"
            } else {
                "$pkzip$"
            })
            .and_then(|rest| rest.strip_suffix(suffix))
            .ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidCharacter,
                    input.len(),
                    "missing PKZIP terminator",
                )
            })?;
        if payload.is_empty() {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                8,
                "PKZIP payload is empty",
            ));
        }
        let payload = PkzipPayload::Owned(payload.to_owned());
        entries(version, &payload)
            .map_err(|reason| parse::error(ParseErrorKind::Other, version.len() + 2, reason))?;
        Ok(Self {
            version: version.to_owned(),
            payload,
        })
    }
}

impl Render for Pkzip {
    fn render_value(&self, opts: &RenderOptions) -> String {
        if matches!(self.payload, PkzipPayload::Streamed(_)) {
            let mut out = Vec::new();
            self.render_to(opts, &mut out)
                .expect("in-memory rendering cannot fail");
            return String::from_utf8(out).expect("PKZIP serialization is ASCII");
        }
        format!(
            "${}${}$/{}$",
            self.version,
            self.payload.as_str(),
            self.version
        )
    }

    fn render_to(
        &self,
        _opts: &RenderOptions,
        out: &mut dyn std::io::Write,
    ) -> std::io::Result<()> {
        match &self.payload {
            PkzipPayload::Owned(payload) => out
                .write_all(format!("${}${}$/{}$", self.version, payload, self.version).as_bytes()),
            PkzipPayload::Streamed(streamed) => {
                out.write_all(format!("${}${}", self.version, streamed.head).as_bytes())?;
                streamed.write_hex(out)?;
                out.write_all(format!("*$/{}$", self.version).as_bytes())
            }
        }
    }

    fn streams(&self) -> bool {
        matches!(self.payload, PkzipPayload::Streamed(_))
    }
}
