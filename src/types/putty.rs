//! PuTTY private keys, rendered as
//! `$putty$1*16*<is MAC>*<old format>*<mac>*<length>*<public>*<length>*<private>`
//! and, unless in the old format, `*<algorithm>*<encryption>*<comment>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// PuTTY private key (.ppk version 1 or 2) encrypted with AES-256-CBC.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "PuTTY",
    slug = "putty",
    hashcat = [],
    john = ["PuTTY"],
    modes_fn = putty_modes,
)]
pub struct Putty {
    /// Integrity check: 1 (HMAC-SHA1) or 0 (SHA1)
    #[field(role = other, encoding = decimal)]
    pub is_mac: u8,

    /// MAC or hash of the private key
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 20],

    /// Public key (at most 4096 bytes)
    #[field(role = other, encoding = hex)]
    pub public_key: Vec<u8>,

    /// Encrypted private key (at most 4096 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub private_key: Vec<u8>,

    /// Key algorithm (unknown in the version 1 format)
    #[field(role = other, encoding = ascii)]
    pub algorithm: Option<String>,

    /// Encryption name (unknown in the version 1 format)
    #[field(role = other, encoding = ascii)]
    pub encryption: Option<String>,

    /// Key comment (unknown in the version 1 format)
    #[field(role = other, encoding = ascii)]
    pub comment: Option<String>,
}

const TAG: &str = "$putty$";
/// AES-256-CBC, and its block size.
const CIPHER: &str = "1";
const BLOCK: &str = "16";
pub(crate) const MAX_KEY: usize = 4096;
const MAX_ALGORITHM: usize = 31;
const MAX_ENCRYPTION: usize = 32;
const MAX_COMMENT: usize = 512;

/// John splits every line at `:`.
fn putty_modes(value: &Putty) -> Vec<crate::Mode> {
    let split = [&value.algorithm, &value.encryption, &value.comment]
        .into_iter()
        .flatten()
        .any(|text| text.contains(':'));
    if split {
        return Vec::new();
    }
    Putty::DESCRIPTOR.john_modes().collect()
}

fn text(fields: &mut FieldReader, name: &str, max: usize) -> Result<Option<String>, ParseError> {
    let value = fields.text(name)?;
    crate::parse::check_text_length(value, fields.offset(), max, name)?;
    Ok(Some(value.to_owned()))
}

impl Putty {
    /// Whether John's buffers hold the texts of the key.
    pub fn fits(&self) -> bool {
        let short = |value: &Option<String>, max: usize| {
            value
                .as_ref()
                .is_none_or(|value| value.len() <= max && !value.contains('*'))
        };
        self.public_key.len() <= MAX_KEY
            && self.private_key.len() <= MAX_KEY
            && short(&self.algorithm, MAX_ALGORITHM)
            && short(&self.encryption, MAX_ENCRYPTION)
            && short(&self.comment, MAX_COMMENT)
    }
}

impl Parse for Putty {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        fields.expect(CIPHER, "cipher")?;
        fields.expect(BLOCK, "cipher block size")?;
        let is_mac = fields.decimal_max("MAC flag", 1)? as u8;
        let old_format = fields.decimal_max("old format flag", 1)? == 1;
        let mut value = Self {
            is_mac,
            mac: fields.hex_array("MAC")?,
            public_key: fields.sized_hex("public key", MAX_KEY)?,
            private_key: fields.sized_hex("private key", MAX_KEY)?,
            algorithm: None,
            encryption: None,
            comment: None,
        };
        if !value.private_key.len().is_multiple_of(16) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "private key must be whole 16-byte blocks",
            ));
        }
        if !old_format {
            value.algorithm = text(&mut fields, "algorithm", MAX_ALGORITHM)?;
            value.encryption = text(&mut fields, "encryption", MAX_ENCRYPTION)?;
            if !fields.is_done() {
                value.comment = text(&mut fields, "comment", MAX_COMMENT)?;
            }
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Putty {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut line = format!(
            "{TAG}{CIPHER}*{BLOCK}*{}*{}*{}*{}*{}*{}*{}",
            self.is_mac,
            u8::from(self.algorithm.is_none()),
            crate::format::hex(self.mac),
            self.public_key.len(),
            crate::format::hex(&self.public_key),
            self.private_key.len(),
            crate::format::hex(&self.private_key)
        );
        for text in [&self.algorithm, &self.encryption, &self.comment]
            .into_iter()
            .flatten()
        {
            line.push('*');
            line.push_str(text);
        }
        line
    }
}
