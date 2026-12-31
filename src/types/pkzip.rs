//! PKZIP hashes, rendered as `$pkzip$` or `$pkzip2$` lines with 1 to 8 entries.

use std::io::Write;

use super::ByteData;
use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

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

    /// Bytes of a checksum that test a password (0 to 2)
    #[field(role = other, encoding = decimal)]
    pub checksum_size: u8,

    /// Encrypted entries (1 to 8)
    #[field(role = ciphertext, encoding = raw)]
    pub entries: Vec<PkzipEntry>,
}

/// One encrypted entry of an archive.
#[derive(Clone, PartialEq, Eq)]
pub struct PkzipEntry {
    /// What the line holds of the entry.
    pub content: PkzipContent,
    /// John's number for known plaintext at the start of the entry (0 if none).
    pub magic: u64,
    /// Whether the entry is compressed with Deflate rather than stored.
    pub deflated: bool,
    /// First two bytes of the CRC, or of the time for an entry with a data
    /// descriptor.
    pub checksum: [u8; 2],
    /// First two bytes of the time (`$pkzip2$` only).
    pub time_checksum: Option<[u8; 2]>,
}

/// The part of an entry that a line holds.
#[derive(Clone, PartialEq, Eq)]
pub enum PkzipContent {
    /// The first bytes, which test only the checksum.
    Start(ByteData),
    /// All of the data.
    Full {
        /// Where the archive has the entry.
        location: PkzipLocation,
        /// The encrypted data.
        data: ByteData,
    },
    /// The name of an archive that John reads the data from.
    Archive {
        /// Where the archive has the entry.
        location: PkzipLocation,
        /// Length of the encrypted data.
        length: u64,
        /// File name of the archive.
        name: String,
    },
}

/// Sizes and position of an entry in its archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PkzipLocation {
    /// Size of the decompressed data.
    pub uncompressed: u64,
    /// CRC-32 of the decompressed data.
    pub crc: u32,
    /// Offset of the local header.
    pub offset: u64,
    /// Length of the local header.
    pub header: u64,
}

impl PkzipContent {
    fn length(&self) -> u64 {
        match self {
            Self::Start(data) | Self::Full { data, .. } => data.len(),
            Self::Archive { length, .. } => *length,
        }
    }

    fn is_streamed(&self) -> bool {
        matches!(self, Self::Start(data) | Self::Full { data, .. } if data.is_streamed())
    }
}

/// Written as one short text, since a hash describes its entries in one field.
impl std::fmt::Debug for PkzipEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let method = if self.deflated { "deflated" } else { "stored" };
        write!(formatter, "{method}, checksum ")?;
        formatter.write_str(&crate::format::hex(self.checksum))?;
        if let Some(time) = self.time_checksum {
            write!(formatter, ", time checksum {}", crate::format::hex(time))?;
        }
        if self.magic != 0 {
            write!(formatter, ", magic {}", self.magic)?;
        }
        match &self.content {
            PkzipContent::Start(_) => {}
            PkzipContent::Full { location, .. } | PkzipContent::Archive { location, .. } => write!(
                formatter,
                ", crc {:08x}, uncompressed size {}, offset {}+{}",
                location.crc, location.uncompressed, location.offset, location.header
            )?,
        }
        match &self.content {
            PkzipContent::Start(data) => write!(formatter, ", first bytes {data:?}"),
            PkzipContent::Full { data, .. } => write!(formatter, ", data {data:?}"),
            PkzipContent::Archive { length, name, .. } => {
                write!(formatter, ", {length} bytes in archive {name}")
            }
        }
    }
}

/// Longest entry hashcat reads.
const HASHCAT_MAX_DATA: u64 = 320 * 1024;
/// Most entries in one line.
const MAX_ENTRIES: usize = 8;
const VERSION_2: &str = "pkzip2";

pub fn pkzip_modes(value: &Pkzip) -> Vec<crate::Mode> {
    let entries = &value.entries;
    // hashcat takes the name of an archive for data.
    let only_john = |entry: &PkzipEntry| {
        matches!(entry.content, PkzipContent::Archive { .. })
            || entry.content.length() > HASHCAT_MAX_DATA
    };
    if value.checksum_size == 0 || entries.iter().any(only_john) {
        return Pkzip::DESCRIPTOR.john_modes().collect();
    }
    let count = entries.len();
    let checksum_only = entries
        .iter()
        .all(|entry| matches!(entry.content, PkzipContent::Start(_)));

    let compressed = entries.iter().all(|entry| entry.deflated);
    let uncompressed = entries.iter().all(|entry| !entry.deflated);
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
    modes.push(crate::Mode::John("PKZIP"));
    modes
}

/// Reads a hexadecimal number without a prefix.
fn number<T: TryFrom<u64>>(fields: &mut FieldReader<'_>, name: &str) -> Result<T, ParseError> {
    let text = fields.text(name)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(fields.error(
            ParseErrorKind::InvalidHex,
            format!("{name} must be a hexadecimal number"),
        ));
    }
    u64::from_str_radix(text, 16)
        .ok()
        .and_then(|value| T::try_from(value).ok())
        .ok_or_else(|| {
            fields.error(
                ParseErrorKind::InvalidLength,
                format!("{name} is out of range"),
            )
        })
}

/// Reads one entry, with the checks of John's loader.
fn entry(fields: &mut FieldReader<'_>, two_checksums: bool) -> Result<PkzipEntry, ParseError> {
    let kind = fields.text("PKZIP data type")?;
    if !matches!(kind, "1" | "2" | "3") {
        return Err(fields.error(
            ParseErrorKind::InvalidCharacter,
            "the PKZIP data type must be 1 to 3",
        ));
    }
    let magic = number(fields, "PKZIP magic type")?;
    let place = if kind == "1" {
        None
    } else {
        let compressed: u64 = number(fields, "PKZIP compressed length")?;
        let location = PkzipLocation {
            uncompressed: number(fields, "PKZIP uncompressed length")?,
            crc: number(fields, "PKZIP CRC")?,
            offset: number(fields, "PKZIP offset")?,
            header: number(fields, "PKZIP additional offset")?,
        };
        Some((compressed, location))
    };
    let deflated = match fields.text("PKZIP compression type")? {
        "0" => false,
        "8" => true,
        _ => {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "the PKZIP compression type must be 0 or 8",
            ));
        }
    };
    let length: u64 = number(fields, "PKZIP data length")?;
    if let Some((compressed, _)) = place
        && kind == "2"
        && compressed != length
    {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            "the PKZIP data length does not match the compressed length",
        ));
    }
    let checksum = fields.hex_array("PKZIP checksum")?;
    let time_checksum = two_checksums
        .then(|| fields.hex_array("PKZIP time checksum"))
        .transpose()?;
    let content = match place {
        Some((compressed, location)) if kind == "3" => {
            let name = fields.text("PKZIP archive name")?;
            if name.is_empty() || name.len() as u64 != length {
                return Err(fields.error(
                    ParseErrorKind::InvalidLength,
                    "the PKZIP archive name does not have its stated length",
                ));
            }
            PkzipContent::Archive {
                location,
                length: compressed,
                name: name.to_owned(),
            }
        }
        place => {
            let data = fields.hex("PKZIP data", usize::MAX)?;
            if data.len() as u64 != length {
                return Err(fields.error(
                    ParseErrorKind::InvalidLength,
                    "the PKZIP data does not have its stated length",
                ));
            }
            let data = ByteData::Owned(data);
            match place {
                Some((_, location)) => PkzipContent::Full { location, data },
                None => PkzipContent::Start(data),
            }
        }
    };
    Ok(PkzipEntry {
        content,
        magic,
        deflated,
        checksum,
        time_checksum,
    })
}

impl Parse for Pkzip {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let (version, tag, end) = if input.starts_with("$pkzip2$") {
            (VERSION_2, "$pkzip2$", "$/pkzip2$")
        } else {
            ("pkzip", "$pkzip$", "$/pkzip$")
        };
        let mut fields = FieldReader::new(input, tag, '*')?;
        let count: usize = number(&mut fields, "PKZIP entry count")?;
        if !(1..=MAX_ENTRIES).contains(&count) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "a PKZIP line holds 1 to 8 entries",
            ));
        }
        let size = fields.text("PKZIP checksum size")?;
        if !matches!(size, "0" | "1" | "2") {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "the PKZIP checksum size must be 0 to 2",
            ));
        }
        let checksum_size = parse::decimal(size, fields.offset(), "PKZIP checksum size")?;
        let entries = (0..count)
            .map(|_| entry(&mut fields, version == VERSION_2))
            .collect::<Result<_, _>>()?;
        fields.expect(end, "PKZIP terminator")?;
        fields.finish()?;
        Ok(Self {
            version: version.to_owned(),
            checksum_size,
            entries,
        })
    }
}

impl PkzipEntry {
    fn write(&self, out: &mut dyn Write) -> std::io::Result<()> {
        let kind = match self.content {
            PkzipContent::Start(_) => 1,
            PkzipContent::Full { .. } => 2,
            PkzipContent::Archive { .. } => 3,
        };
        write!(out, "{kind}*{:x}*", self.magic)?;
        if let PkzipContent::Full { location, .. } | PkzipContent::Archive { location, .. } =
            &self.content
        {
            write!(
                out,
                "{:x}*{:x}*{:x}*{:x}*{:x}*",
                self.content.length(),
                location.uncompressed,
                location.crc,
                location.offset,
                location.header
            )?;
        }
        let length = match &self.content {
            PkzipContent::Archive { name, .. } => name.len() as u64,
            content => content.length(),
        };
        write!(
            out,
            "{}*{length:x}*{}*",
            if self.deflated { 8 } else { 0 },
            crate::format::hex(self.checksum)
        )?;
        if let Some(time) = self.time_checksum {
            write!(out, "{}*", crate::format::hex(time))?;
        }
        match &self.content {
            PkzipContent::Start(data) | PkzipContent::Full { data, .. } => data.write_hex(out)?,
            PkzipContent::Archive { name, .. } => out.write_all(name.as_bytes())?,
        }
        out.write_all(b"*")
    }
}

impl Render for Pkzip {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let mut out = Vec::new();
        self.render_to(opts, &mut out)
            .expect("the artifact is readable");
        String::from_utf8(out).expect("PKZIP lines are text")
    }

    fn render_to(&self, _opts: &RenderOptions, out: &mut dyn Write) -> std::io::Result<()> {
        write!(
            out,
            "${}${:x}*{}*",
            self.version,
            self.entries.len(),
            self.checksum_size
        )?;
        self.entries.iter().try_for_each(|entry| entry.write(out))?;
        write!(out, "$/{}$", self.version)
    }

    fn streams(&self) -> bool {
        self.entries.iter().any(|entry| entry.content.is_streamed())
    }
}
