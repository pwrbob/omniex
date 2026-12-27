//! Padlock password manager stores, rendered as
//! `$padlock$<version>$<iterations>$<tag bits>$<salt length>$<salt>$<iv>$<length>$<associated data>$<length>$<data>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Padlock password manager store.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Padlock",
    slug = "padlock",
    hashcat = [],
    john = ["Padlock"],
)]
pub struct Padlock {
    /// Store version
    #[field(role = other, encoding = decimal)]
    pub version: u32,

    /// PBKDF2-HMAC-SHA256 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// AES-CCM tag size in bits (64, 96 or 128)
    #[field(role = other, encoding = decimal)]
    pub tag_bits: u8,

    /// Salt (at most 64 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// 16-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// Associated data (at most 128 bytes)
    #[field(role = other, encoding = hex)]
    pub associated_data: Vec<u8>,

    /// Ciphertext and tag (at most 4096 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$padlock$";
const MAX_SALT: usize = 64;
const MAX_ASSOCIATED_DATA: usize = 128;
const MAX_DATA: usize = 4096;

impl Parse for Padlock {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let version = fields.decimal("version")?;
        let iterations = fields.iterations()?;
        let tag_bits = fields.decimal("tag size")?;
        if !matches!(tag_bits, 64 | 96 | 128) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "tag size must be 64, 96 or 128 bits",
            ));
        }
        let value = Self {
            version,
            iterations,
            tag_bits,
            salt: fields.sized_hex("salt", MAX_SALT)?,
            iv: fields.hex_array("IV")?,
            associated_data: fields.sized_hex("associated data", MAX_ASSOCIATED_DATA)?,
            data: fields.sized_hex("data", MAX_DATA)?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Padlock {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}${}${}${}${}${}",
            self.version,
            self.iterations,
            self.tag_bits,
            self.salt.len(),
            crate::format::hex(&self.salt),
            crate::format::hex(self.iv),
            self.associated_data.len(),
            crate::format::hex(&self.associated_data),
            self.data.len(),
            crate::format::hex(&self.data)
        )
    }
}
