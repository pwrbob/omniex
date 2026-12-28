//! Whirlpool, rendered as a bare hexadecimal digest.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// A single Whirlpool digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "Whirlpool",
    slug = "whirlpool",
    hashcat = [6100, 40174, 40175], john = ["whirlpool", "whirlpool0", "whirlpool1"],
)]
pub struct Whirlpool {
    /// 64-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],
}

impl Parse for Whirlpool {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        Ok(Self {
            digest: parse::tagged_digest(input, &["$whirlpool$"])?,
        })
    }
}

impl Render for Whirlpool {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::hex(self.digest)
    }
}
