//! Terra Station wallets, rendered as `<salt><IV><ciphertext>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Terra Station wallet key.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Terra Station Wallet",
    slug = "terra",
    hashcat = [29600],
)]
pub struct Terra {
    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// 16-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// Encrypted wallet key
    #[field(role = ciphertext, encoding = base64)]
    pub ciphertext: [u8; 80],
}

const HEX_LEN: usize = 32;

/// Takes the digits of one 16-byte value.
fn split(text: &str, base: usize) -> Result<(&str, &str), ParseError> {
    text.split_at_checked(HEX_LEN).ok_or_else(|| {
        parse::error(
            ParseErrorKind::InvalidLength,
            base + text.len(),
            "truncated Terra wallet key",
        )
    })
}

impl Parse for Terra {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (salt, rest) = split(input, 0)?;
        let (iv, ciphertext) = split(rest, HEX_LEN)?;
        Ok(Self {
            salt: parse::decode_hex_field(salt, 0, "salt")?,
            iv: parse::decode_hex_field(iv, HEX_LEN, "IV")?,
            ciphertext: parse::decode_base64_field(ciphertext, 2 * HEX_LEN, "ciphertext")?,
        })
    }
}

impl Render for Terra {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}{}{}",
            crate::format::hex(self.salt),
            crate::format::hex(self.iv),
            crate::format::base64(self.ciphertext)
        )
    }
}
