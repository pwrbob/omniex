//! MD5, rendered as a bare 32-digit hexadecimal digest.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// A single MD5 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "MD5",
    slug = "md5",
    hashcat = [0, 70, 2600, 3500, 4300, 4400, 20900, 32800],
    john = ["Raw-MD5", "Raw-MD5u"],
)]
pub struct Md5 {
    /// 16-byte MD5 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

impl Parse for Md5 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if let Some(digest) = input.strip_prefix("{MD5}") {
            return Ok(Self {
                digest: parse::decode_base64_field(digest, 5, "digest")?,
            });
        }
        Ok(Self {
            digest: parse::tagged_digest(input, &["$dynamic_0$", "$dynamic_29$"])?,
        })
    }
}

impl Render for Md5 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::hex(self.digest)
    }
}
