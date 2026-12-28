//! NTLM, rendered as a bare 32-digit hexadecimal digest.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// A single NTLM (NT hash) digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "NTLM",
    slug = "ntlm",
    hashcat = [1000, 40080],
    john = ["NT", "NT-long"],
)]
pub struct Ntlm {
    /// 16-byte NTLM digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

impl Parse for Ntlm {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        Ok(Self {
            digest: parse::tagged_digest(input, &["$NT$"])?,
        })
    }
}

impl Render for Ntlm {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::hex(self.digest)
    }
}
