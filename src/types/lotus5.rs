//! Lotus Notes/Domino 5, rendered as a bare hexadecimal digest, in upper case
//! for John.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Lotus Notes/Domino 5 hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "Lotus Notes/Domino 5",
    slug = "lotus5",
    hashcat = [8600],
    john = ["lotus5"],
)]
pub struct Lotus5 {
    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

impl Parse for Lotus5 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        Ok(Self {
            digest: parse::decode_hex_field::<16>(input, 0, "digest")?,
        })
    }
}

impl Render for Lotus5 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        if opts.tool == crate::Tool::John {
            return digest.to_uppercase();
        }
        digest
    }
}
