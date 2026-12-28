//! PANAMA, rendered as a bare hexadecimal digest.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// A single PANAMA digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "PANAMA",
    slug = "panama",
    hashcat = [40100],
    john = ["Panama"],
)]
pub struct Panama {
    /// 32-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],
}

impl Parse for Panama {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        Ok(Self {
            digest: parse::tagged_digest(input, &["$panama$"])?,
        })
    }
}

impl Render for Panama {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::hex(self.digest)
    }
}
