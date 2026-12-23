//! EPiServer SID hashes, rendered as `0x<salt> 0x<digest>` in upper-case hex.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// EPiServer SID hashes: SHA-1 of the salt's first 29 bytes and the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(name = "EPiServer SID", slug = "epi", hashcat = [], john = ["EPI"])]
pub struct Epi {
    /// 30-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 30],

    /// 20-byte SHA-1 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],
}

const LENGTH: usize = 105;
const DIGEST: usize = 65;

impl Parse for Epi {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "0x", 0)?;
        if input.len() != LENGTH {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                input.len().min(LENGTH),
                "EPiServer SID hashes are `0x`, 60 hexadecimal digits, ` 0x` and 40 more",
            ));
        }
        let Some((salt, digest)) = rest.split_at_checked(60) else {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                62,
                "invalid hexadecimal character",
            ));
        };
        let digest = parse::strip_prefix(digest, " 0x", 62)?;
        Ok(Self {
            salt: parse::decode_hex_field::<30>(salt, 2, "salt")?,
            digest: parse::decode_hex_field::<20>(digest, DIGEST, "digest")?,
        })
    }
}

impl Render for Epi {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "0x{} 0x{}",
            crate::format::hex(self.salt).to_uppercase(),
            crate::format::hex(self.digest).to_uppercase()
        )
    }
}
