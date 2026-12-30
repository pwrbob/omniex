//! BitShares v0.x, rendered as a bare SHA2-512 digest for hashcat
//! and with the tag of its dynamic script for John.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions, Tool};

/// BitShares v0.x hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "BitShares v0.x",
    slug = "bitshares",
    hashcat = [21000],
    john = ["dynamic_84"],
)]
pub struct Bitshares {
    /// 64-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],
}

/// John has no format of its own for these; its dynamic script 84 is
/// `sha512(sha512_raw($p))`.
const TAG: &str = "$dynamic_84$";

impl Parse for Bitshares {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        Ok(Self {
            digest: parse::tagged_digest(input, &[TAG])?,
        })
    }
}

impl Render for Bitshares {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let tag = match opts.tool {
            Tool::Hashcat => "",
            Tool::John => TAG,
        };
        format!("{tag}{}", crate::format::hex(self.digest))
    }
}
