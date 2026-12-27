//! EncFS volume keys, rendered as
//! `$encfs$<key size>*<iterations>*<cipher>*<salt length>*<salt>*<data length>*<data>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Password-encrypted EncFS volume key.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "EncFS",
    slug = "encfs",
    hashcat = [],
    john = ["EncFS"],
)]
pub struct Encfs {
    /// Key size in bits (128 to 256)
    #[field(role = other, encoding = decimal)]
    pub key_size: u32,

    /// PBKDF2-HMAC-SHA1 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Cipher number (0 for AES, the only one that is attacked)
    #[field(role = other, encoding = decimal)]
    pub cipher: u32,

    /// Salt (at most 40 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Checksum and encrypted volume key (at most 128 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$encfs$";
pub(crate) const MAX_SALT: usize = 40;
pub(crate) const MAX_DATA: usize = 128;

impl Parse for Encfs {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let key_size = fields.decimal_max("key size", 256)?;
        if key_size < 128 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "key size must be at least 128 bits",
            ));
        }
        let value = Self {
            key_size,
            iterations: fields.iterations()?,
            cipher: fields.decimal("cipher")?,
            salt: fields.sized_hex("salt", MAX_SALT)?,
            data: fields.sized_hex("data", MAX_DATA)?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Encfs {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}*{}*{}*{}",
            self.key_size,
            self.iterations,
            self.cipher,
            self.salt.len(),
            crate::format::hex(&self.salt),
            self.data.len(),
            crate::format::hex(&self.data)
        )
    }
}
