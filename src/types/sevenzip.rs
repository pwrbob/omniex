//! 7-Zip archives, rendered as a `$7z$` field sequence.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Encrypted 7-Zip stream.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "7-Zip",
    slug = "sevenzip",
    hashcat = [11600],
    john = ["7z"],
    modes_fn = sevenzip_modes,
)]
pub struct SevenZip {
    /// Compression and filter of the data (0 for none, 128 if truncated)
    #[field(role = other, encoding = decimal)]
    pub data_type: u8,

    /// Cycle count exponent (base 2)
    #[field(role = iterations, encoding = decimal)]
    pub cycles_power: u8,

    /// Salt (at most 16 bytes, usually empty)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Size of the IV before padding
    #[field(role = other, encoding = decimal)]
    pub iv_size: u8,

    /// IV, padded with zeros
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// CRC32 of the plaintext
    #[field(role = digest, encoding = decimal)]
    pub crc: u32,

    /// Encrypted data, or its last block
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,

    /// Size of the decrypted data
    #[field(role = other, encoding = decimal)]
    pub unpacked_size: u32,

    /// Size of the data the CRC32 covers (compressed data only)
    #[field(role = other, encoding = decimal)]
    pub crc_length: Option<u32>,

    /// Attributes of the compression method
    #[field(role = other, encoding = hex)]
    pub coder_attributes: Option<Vec<u8>>,

    /// Attributes of the preprocessing filter
    #[field(role = other, encoding = hex)]
    pub filter_attributes: Option<Vec<u8>>,
}

const TAG: &str = "$7z$";
/// Data type of a last block, which is checked by its padding.
pub(crate) const TRUNCATED: u8 = 128;
const LZMA1: u8 = 1;
const LZMA2: u8 = 2;
/// Separators of a line with a CRC length and one attribute field.
const FIELDS_WITH_ONE_ATTRIBUTE: usize = 13;
const MAX_CYCLES_POWER: u32 = 24;
/// hashcat reads lines shorter than 16 MiB, which leaves this much for the
/// data next to the other fields.
const HASHCAT_MAX_DATA: usize = 0x7f_ff00;
const HASHCAT_MAX_ATTRIBUTES: usize = 5;
const HASHCAT_MAX_CRC_LENGTH: u32 = 9_999_999;

/// hashcat 11600 takes uncompressed, LZMA1, LZMA2, Deflate or Zstandard data
/// without a preprocessing filter, no salt, just under 8 MiB of data, and coder
/// attributes of at most five bytes.
fn sevenzip_modes(value: &SevenZip) -> Vec<Mode> {
    let attributes = value.coder_attributes.as_deref().unwrap_or_default();
    let compression = matches!(value.data_type, 0 | LZMA1 | LZMA2 | 7 | 8);
    let mut modes = Vec::new();
    if compression
        && value.salt.is_empty()
        && value.data.len() <= HASHCAT_MAX_DATA
        && value.unpacked_size as usize <= value.data.len()
        && value.filter_attributes.is_none()
        && attributes.len() <= HASHCAT_MAX_ATTRIBUTES
        && (value.data_type == 0 || value.coder_attributes.is_some())
        && value.crc_length.unwrap_or_default() <= HASHCAT_MAX_CRC_LENGTH
    {
        modes.push(Mode::Hashcat(11600));
    }
    if john_loads(value) {
        modes.extend(SevenZip::DESCRIPTOR.john_modes());
    }
    modes
}

/// John decompresses LZMA1, LZMA2, bzip2 and Deflate and undoes the filters up
/// to Delta, whose attribute is one byte.
fn john_loads(value: &SevenZip) -> bool {
    let (filter, compression) = (value.data_type >> 4, value.data_type & 0x0f);
    let has_attributes = value
        .coder_attributes
        .as_ref()
        .is_some_and(|attributes| !attributes.is_empty());
    match (filter, compression) {
        (0, 0) | (8, 0) => true,
        (0..=7, 0..=2) => has_attributes,
        (0..=7, 6 | 7) => true,
        (8, 1 | 2 | 6 | 7) => value
            .filter_attributes
            .as_ref()
            .is_some_and(|attributes| attributes.len() == 1),
        _ => false,
    }
}

/// Whether John reads the filter attributes where other lines have those of
/// the coder, as it does for Delta over bzip2 or Deflate.
fn omits_coder_attributes(data_type: u8) -> bool {
    data_type >> 4 == 8 && matches!(data_type & 0x0f, 6 | 7)
}

/// Reads the CRC, which some converters write as a signed number.
fn crc(fields: &mut FieldReader) -> Result<u32, ParseError> {
    let text = fields.text("CRC")?;
    let signed = text
        .strip_prefix('-')
        .map(|_| crate::parse::signed_decimal::<i32>(text, fields.offset(), "CRC"))
        .transpose()?
        .map(|crc| crc as u32);
    match signed {
        Some(crc) => Ok(crc),
        None => crate::parse::decimal(text, fields.offset(), "CRC"),
    }
}

impl Parse for SevenZip {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let data_type = fields.decimal("data type")?;
        let cycles_power = fields.decimal_max("cycle power", MAX_CYCLES_POWER)?;
        if cycles_power == 0 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "cycle power must be at least 1",
            ));
        }
        let salt_len = fields.decimal_max("salt length", 16)? as usize;
        let mut salt = fields.hex("salt", 16)?;
        // Old versions of 7z2john write text for an empty salt.
        if salt_len == 0 {
            salt.clear();
        } else if salt.len() != salt_len {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("salt is {} bytes, not {salt_len}", salt.len()),
            ));
        }
        let iv_size = fields.decimal_max("IV length", 16)? as u8;
        let iv: [u8; 16] = fields.hex_array("IV")?;
        if iv[usize::from(iv_size)..].iter().any(|byte| *byte != 0) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "IV is longer than its length",
            ));
        }
        let crc = crc(&mut fields)?;
        let data_len: usize = fields.decimal("data length")?;
        let unpacked_size = fields.decimal("unpacked size")?;
        let mut value = Self {
            data_type,
            cycles_power: cycles_power as u8,
            salt,
            iv_size,
            iv,
            crc,
            data: fields.hex_of_length("data", data_len, usize::MAX)?,
            unpacked_size,
            crc_length: None,
            coder_attributes: None,
            filter_attributes: None,
        };
        if !matches!(data_type, 0 | TRUNCATED) {
            value.crc_length = Some(fields.decimal("CRC length")?);
            let single = input.matches('$').count() == FIELDS_WITH_ONE_ATTRIBUTE;
            if omits_coder_attributes(data_type) && single {
                value.coder_attributes = Some(Vec::new());
            } else if !fields.is_done() {
                value.coder_attributes = Some(fields.hex("coder attributes", 16)?);
            }
            if !fields.is_done() {
                value.filter_attributes = Some(fields.hex("filter attributes", 16)?);
            }
            let expected = match data_type & 0x0f {
                LZMA1 => Some(5),
                LZMA2 => Some(1),
                _ => None,
            };
            let length = value.coder_attributes.as_ref().map_or(0, Vec::len);
            if expected.is_some_and(|expected| expected != length) {
                return Err(fields.error(
                    ParseErrorKind::InvalidLength,
                    "coder attributes do not suit the compression",
                ));
            }
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for SevenZip {
    fn render_value(&self, opts: &RenderOptions) -> String {
        // John checks the padding of 8-byte IVs only.
        let iv_size = match (opts.tool, self.iv_size) {
            (Tool::John, size) if size != 8 => 16,
            (_, size) => size,
        };
        let mut line = format!(
            "{TAG}{}${}${}${}${}${}${}${}${}${}",
            self.data_type,
            self.cycles_power,
            self.salt.len(),
            crate::format::hex(&self.salt),
            iv_size,
            crate::format::hex(self.iv),
            self.crc,
            self.data.len(),
            self.unpacked_size,
            crate::format::hex(&self.data)
        );
        if let Some(length) = self.crc_length {
            line.push_str(&format!("${length}"));
        }
        let coder_attributes = match opts.tool {
            Tool::John if omits_coder_attributes(self.data_type) => &None,
            _ => &self.coder_attributes,
        };
        for attributes in [coder_attributes, &self.filter_attributes]
            .into_iter()
            .flatten()
        {
            line.push('$');
            line.push_str(&crate::format::hex(attributes));
        }
        line
    }
}
