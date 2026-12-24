//! Apple DMG `cdsaencr` (header version 1) images, rendered for John as
//! `$dmg$1*<salt length>*<salt>*<key length>*<wrapped AES key>*<key length>*<wrapped HMAC key>[*<iterations>]`.

use super::apple_dmg_v2_3des::{JohnFields, optional_iterations};
use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Apple DMG version 1 headers: an AES key and an HMAC-SHA1 key, each
/// wrapped with 3DES-EDE under a PBKDF2-SHA1 key from the password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "Apple DMG (header v1)", slug = "apple-dmg-v1", hashcat = [], john = ["dmg"])]
pub struct AppleDmgV1 {
    /// PBKDF2 salt (at most 20 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Wrapped AES key (at most 296 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub wrapped_aes_key: Vec<u8>,

    /// Wrapped HMAC-SHA1 key (at most 300 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub wrapped_hmac_key: Vec<u8>,

    /// PBKDF2 iteration count (John assumes 1000 when absent)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: Option<u32>,
}

const TAG: &str = "$dmg$1*";

impl Parse for AppleDmgV1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let mut fields = JohnFields::new(input, rest, TAG.len());
        let value = Self {
            salt: fields.sized("salt", 20)?,
            wrapped_aes_key: fields.sized("wrapped AES key", 296)?,
            wrapped_hmac_key: fields.sized("wrapped HMAC key", 300)?,
            iterations: optional_iterations(&mut fields)?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for AppleDmgV1 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut line = format!(
            "{TAG}{}*{}*{}*{}*{}*{}",
            self.salt.len(),
            crate::format::hex(&self.salt),
            self.wrapped_aes_key.len(),
            crate::format::hex(&self.wrapped_aes_key),
            self.wrapped_hmac_key.len(),
            crate::format::hex(&self.wrapped_hmac_key)
        );
        if let Some(iterations) = self.iterations {
            line.push_str(&format!("*{iterations}"));
        }
        line
    }
}
