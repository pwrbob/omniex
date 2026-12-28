//! SHA2-384, rendered as a bare hexadecimal digest.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// A single SHA2-384 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "SHA2-384",
    slug = "sha384",
    hashcat = [10800, 10870],
    john = ["Raw-SHA384"],
)]
pub struct Sha384 {
    /// 48-byte SHA2-384 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 48],
}

impl Parse for Sha384 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        Ok(Self {
            digest: parse::tagged_digest(input, &["$SHA384$"])?,
        })
    }
}

impl Render for Sha384 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::hex(self.digest)
    }
}
