//! Juniper IVE passwords, rendered as base64 of an IV and ciphertext.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Juniper IVE password, an md5crypt hash encrypted with a fixed AES key.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Juniper IVE",
    slug = "juniper-ive",
    hashcat = [501],
)]
pub struct JuniperIve {
    /// IV and format header
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 12],

    /// Encrypted md5crypt hash
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: [u8; 64],
}

impl Parse for JuniperIve {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let data: [u8; 76] = parse::decode_base64_field(input, 0, "encrypted hash")?;
        let mut value = Self {
            iv: [0; 12],
            ciphertext: [0; 64],
        };
        value.iv.copy_from_slice(&data[..12]);
        value.ciphertext.copy_from_slice(&data[12..]);
        Ok(value)
    }
}

impl Render for JuniperIve {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::base64([&self.iv[..], &self.ciphertext].concat())
    }
}
