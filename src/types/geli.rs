//! FreeBSD GELI metadata, rendered as
//! `$geli$0$<version>$<cipher>$<key length>$<authentication>$<keys>$<iterations>$<salt>$<master keys>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// FreeBSD GELI provider metadata.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "FreeBSD GELI",
    slug = "geli",
    hashcat = [38700],
    john = ["geli"],
    modes_fn = geli_modes,
)]
pub struct Geli {
    /// Metadata version (0 to 7)
    #[field(role = other, encoding = decimal)]
    pub version: u32,

    /// Cipher: 11 (AES-CBC), 16 (none), 21 (Camellia-CBC) or 22 (AES-XTS)
    #[field(role = other, encoding = decimal)]
    pub cipher: u16,

    /// Key length in bits
    #[field(role = other, encoding = decimal)]
    pub key_length: u16,

    /// Authentication algorithm (0 if none)
    #[field(role = other, encoding = decimal)]
    pub authentication: u16,

    /// Mask of the master keys in use
    #[field(role = other, encoding = decimal)]
    pub keys: u8,

    /// PBKDF2-HMAC-SHA512 iteration count (0 for a plain HMAC)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 64-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 64],

    /// Encrypted copies of the master key (2 of 192 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub master_keys: [u8; 384],
}

const TAG: &str = "$geli$0$";
const MAX_VERSION: u32 = 7;
const CIPHER_AES_CBC: u16 = 11;
const CIPHER_NULL: u16 = 16;
const CIPHER_CAMELLIA_CBC: u16 = 21;
const CIPHER_AES_XTS: u16 = 22;

fn geli_modes(value: &Geli) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.keys & 0b11 != 0 && value.authentication < 100 {
        modes.push(Mode::Hashcat(38700));
    }
    if matches!(value.cipher, CIPHER_AES_CBC | CIPHER_AES_XTS)
        && matches!(value.key_length, 128 | 256)
    {
        modes.extend(Geli::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Geli {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let version = fields.decimal_max("metadata version", MAX_VERSION)?;
        let cipher = fields.decimal("cipher")?;
        let key_length = fields.decimal("key length")?;
        let valid = match cipher {
            CIPHER_AES_CBC | CIPHER_CAMELLIA_CBC => matches!(key_length, 128 | 192 | 256),
            CIPHER_AES_XTS => matches!(key_length, 128 | 256),
            CIPHER_NULL => key_length <= 512,
            _ => false,
        };
        if !valid {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "unknown cipher, or a key length that does not suit it",
            ));
        }
        let value = Self {
            version,
            cipher,
            key_length,
            authentication: fields.decimal("authentication algorithm")?,
            keys: fields.decimal("master key mask")?,
            iterations: fields.decimal_max("iteration count", i32::MAX as u32)?,
            salt: fields.hex_array("salt")?,
            master_keys: fields.hex_array("master keys")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Geli {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}${}${}${}",
            self.version,
            self.cipher,
            self.key_length,
            self.authentication,
            self.keys,
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(self.master_keys)
        )
    }
}
