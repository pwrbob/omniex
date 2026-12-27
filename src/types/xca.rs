//! XCA database passwords, rendered as `T<salt><digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// XCA database password (PBKDF2-HMAC-SHA512).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "XCA database",
    slug = "xca",
    hashcat = [40000],
)]
pub struct Xca {
    /// 8-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 8],

    /// 64-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],
}

const SALT_DIGITS: usize = 16;
const DIGITS: usize = 144;

impl Parse for Xca {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, "T", 0)?;
        parse::check_hex_length(text, 1, DIGITS, "salt and digest")?;
        let (salt, digest) = text.split_at(SALT_DIGITS);
        Ok(Self {
            salt: parse::decode_hex_field(salt, 1, "salt")?,
            digest: parse::decode_hex_field(digest, 1 + SALT_DIGITS, "digest")?,
        })
    }
}

impl Render for Xca {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "T{}{}",
            crate::format::hex(self.salt),
            crate::format::hex(self.digest).to_uppercase()
        )
    }
}
