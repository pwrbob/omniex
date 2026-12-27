//! CryptoSafe vaults, rendered as `$cryptosafe$1$<vault>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// CryptoSafe vault (AES-256-CBC).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "cryptoSafe",
    slug = "cryptosafe",
    hashcat = [],
    john = ["cryptoSafe"],
)]
pub struct Cryptosafe {
    /// Encrypted vault (whole blocks, at least 32 bytes)
    #[field(role = ciphertext, encoding = base64)]
    pub data: Vec<u8>,
}

const TAG: &str = "$cryptosafe$1$";

impl Parse for Cryptosafe {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (text, base) = match input.strip_prefix(TAG) {
            Some(text) => (text, TAG.len()),
            None => (input, 0),
        };
        let data = parse::decode_base64(text, base)?;
        if data.len() < 32 || !data.len().is_multiple_of(16) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                "vault must be whole 16-byte blocks, at least two",
            ));
        }
        Ok(Self { data })
    }
}

impl Render for Cryptosafe {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}", crate::format::base64(&self.data))
    }
}
