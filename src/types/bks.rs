//! BouncyCastle keystores, rendered as
//! `$bks$<format>$<version>$<key size>$<iterations>$<salt length>$<salt>$<data>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// BouncyCastle keystore (BKS or UBER).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "BKS",
    slug = "bks",
    hashcat = [],
    john = ["BKS"],
)]
pub struct Bks {
    /// Format: 0 (BKS) or 1 (UBER)
    #[field(role = other, encoding = decimal)]
    pub format: u8,

    /// Keystore version (1 or 2)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// HMAC key size (bits in version 2, bytes in version 1)
    #[field(role = other, encoding = decimal)]
    pub key_size: u32,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 20 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Keystore contents (at most 8192 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,

    /// HMAC-SHA1 (BKS), or last 20 bytes (UBER)
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],
}

const TAG: &str = "$bks$";
const MAX_SALT: usize = 20;
const MAX_DATA: usize = 8192;

impl Bks {
    /// Whether the salt and contents fit John's buffers.
    pub(crate) fn fits(&self) -> bool {
        self.salt.len() <= MAX_SALT && self.data.len() <= MAX_DATA && self.iterations > 0
    }
}

impl Parse for Bks {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let format = fields.decimal_max("format", 1)? as u8;
        let version = fields.decimal_max("version", 2)? as u8;
        if version == 0 {
            return Err(fields.error(ParseErrorKind::InvalidCharacter, "version must be 1 or 2"));
        }
        let value = Self {
            format,
            version,
            key_size: fields.decimal("HMAC key size")?,
            iterations: fields.iterations()?,
            salt: fields.sized_hex("salt", MAX_SALT)?,
            data: fields.hex("keystore", MAX_DATA)?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Bks {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}${}${}${}",
            self.format,
            self.version,
            self.key_size,
            self.iterations,
            self.salt.len(),
            crate::format::hex(&self.salt),
            crate::format::hex(&self.data),
            crate::format::hex(self.digest)
        )
    }
}
