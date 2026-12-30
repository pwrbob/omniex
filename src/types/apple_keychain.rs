//! Apple Keychain, rendered as `$keychain$*<salt>*<iv>*<data>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Apple Keychain hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Apple Keychain",
    slug = "apple-keychain",
    hashcat = [23100], john = ["keychain"],
)]
pub struct AppleKeychain {
    /// 20-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 20],

    /// 8-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 8],

    /// 48-byte encrypted file key
    #[field(role = ciphertext, encoding = hex)]
    pub data: [u8; 48],
}

impl Parse for AppleKeychain {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, "$keychain$*", '*')?;
        let value = Self {
            salt: fields.hex_array("salt")?,
            iv: fields.hex_array("IV")?,
            data: fields.hex_array("encrypted data")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for AppleKeychain {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$keychain$*{}*{}*{}",
            crate::format::hex(self.salt),
            crate::format::hex(self.iv),
            crate::format::hex(self.data)
        )
    }
}
