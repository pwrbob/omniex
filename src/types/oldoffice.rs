//! Microsoft Office documents from 2003 and earlier, rendered as
//! `$oldoffice$<version>*<salt>*<verifier>*<key>[:<rc4 key>]`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Microsoft Office <= 2003 hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "MS Office <= 2003",
    slug = "oldoffice",
    hashcat = [9700, 9710, 9720, 9800, 9810, 9820], john = ["oldoffice"],
    modes_fn = oldoffice_modes,
)]
pub struct OldOffice {
    /// Encryption version
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// 16-byte verifier
    #[field(role = other, encoding = hex)]
    pub verifier: [u8; 16],

    /// 16- or 20-byte key
    #[field(role = digest, encoding = hex)]
    pub key: Vec<u8>,

    /// Collider RC4 key (may be empty)
    #[field(role = key, encoding = hex)]
    pub rc4_key: Vec<u8>,

    /// Optional 32-byte Excel block
    #[field(role = other, encoding = hex)]
    pub second_block: Vec<u8>,
}

pub fn oldoffice_modes(value: &OldOffice) -> Vec<crate::Mode> {
    let mut modes = if value.rc4_key.is_empty() {
        match value.version {
            0 | 1 => vec![crate::Mode::Hashcat(9700), crate::Mode::Hashcat(9710)],
            3 | 4 => vec![crate::Mode::Hashcat(9800), crate::Mode::Hashcat(9810)],
            _ => Vec::new(),
        }
    } else {
        match value.version {
            0 | 1 => vec![crate::Mode::Hashcat(9720)],
            3 | 4 => vec![crate::Mode::Hashcat(9820)],
            _ => Vec::new(),
        }
    };
    modes.extend(OldOffice::DESCRIPTOR.john_modes());
    modes
}

impl Parse for OldOffice {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        // The RC4 key ends the line, behind the second block if there is one.
        let (line, rc4_key) = match input.split_once(':') {
            Some((line, key)) => (line, Some(key)),
            None => (input, None),
        };
        let rest = parse::strip_prefix(line, "$oldoffice$", 0)?;
        let mut fields = rest.splitn(5, '*');
        let version = fields.next().unwrap_or_default();
        let salt = fields.next().ok_or_else(|| {
            parse::error(ParseErrorKind::InvalidLength, 11, "missing Office salt")
        })?;
        let verifier = fields.next().ok_or_else(|| {
            parse::error(ParseErrorKind::InvalidLength, 11, "missing Office verifier")
        })?;
        let key = fields
            .next()
            .ok_or_else(|| parse::error(ParseErrorKind::InvalidLength, 11, "missing Office key"))?;
        let second_block = fields.next();

        let salt_offset = 11 + version.len() + 1;
        let verifier_offset = salt_offset + salt.len() + 1;
        let key_offset = verifier_offset + verifier.len() + 1;
        let second_block_offset = key_offset + key.len() + 1;
        let version = parse::decimal::<u8>(version, 11, "Office version")?;
        let key_length = match version {
            0 | 1 => 16,
            3 | 4 => 20,
            _ => {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    11,
                    "Office versions are 0, 1, 3, or 4",
                ));
            }
        };

        let key_bytes = parse::decode_hex(key, key_offset)?;
        if key_bytes.len() != key_length {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                key_offset,
                "Office key length does not match its version",
            ));
        }
        let rc4_key = match rc4_key {
            Some(value) => parse::decode_hex(value, line.len() + 1)?,
            None => Vec::new(),
        };
        let second_block = match second_block {
            Some(value) => parse::decode_hex(value, second_block_offset)?,
            None => Vec::new(),
        };
        if !second_block.is_empty() && second_block.len() != 32 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                second_block_offset,
                "Office second block is not 32 bytes",
            ));
        }

        Ok(Self {
            version,
            salt: parse::decode_hex_field::<16>(salt, salt_offset, "salt")?,
            verifier: parse::decode_hex_field::<16>(verifier, verifier_offset, "verifier")?,
            key: key_bytes,
            rc4_key,
            second_block,
        })
    }
}

impl Render for OldOffice {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut value = format!(
            "$oldoffice${}*{}*{}*{}",
            self.version,
            crate::format::hex(self.salt),
            crate::format::hex(self.verifier),
            crate::format::hex(&self.key)
        );
        if !self.second_block.is_empty() {
            value.push('*');
            value.push_str(&crate::format::hex(&self.second_block));
        }
        if !self.rc4_key.is_empty() {
            value.push(':');
            value.push_str(&crate::format::hex(&self.rc4_key));
        }
        value
    }
}
