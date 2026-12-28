//! macOS 10.7 SHA-512, rendered as `<salt><digest>` in hex.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// macOS 10.7 SHA-512 password hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "macOS SHA512",
    slug = "macos-sha512",
    hashcat = [1722], john = ["xsha512"],
)]
pub struct MacosSha512 {
    /// 4-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 4],

    /// 64-byte SHA-512 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],
}

impl Parse for MacosSha512 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (hash, base) = parse::strip_tag(input, &["$LION$"]);
        if hash.len() != 136 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                "macOS SHA512 hash must be 136 hexadecimal digits",
            ));
        }
        parse::check_ascii(hash, base, "hash")?;

        Ok(Self {
            salt: parse::decode_hex_field::<4>(&hash[..8], base, "salt")?,
            digest: parse::decode_hex_field::<64>(&hash[8..], base + 8, "digest")?,
        })
    }
}

impl Render for MacosSha512 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}{}",
            crate::format::hex(self.salt),
            crate::format::hex(self.digest)
        )
    }
}
