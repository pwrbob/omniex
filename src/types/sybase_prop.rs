//! Sybase ASE proprietary hashes, rendered as `0x<seed><marker><digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Sybase ASE proprietary hash (FEAL-8).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Sybase-PROP",
    slug = "sybase-prop",
    hashcat = [],
    john = ["Sybase-PROP"],
)]
pub struct SybaseProp {
    /// Seed byte
    #[field(role = salt, encoding = decimal)]
    pub seed: u8,

    /// Byte after the seed (5 in known hashes)
    #[field(role = other, encoding = decimal)]
    pub marker: u8,

    /// 28-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 28],
}

const TAG: &str = "0x";

impl Parse for SybaseProp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, TAG, 0)?;
        let bytes: [u8; 30] = parse::decode_hex_field(text, TAG.len(), "hash")?;
        let mut digest = [0; 28];
        digest.copy_from_slice(&bytes[2..]);
        Ok(Self {
            seed: bytes[0],
            marker: bytes[1],
            digest,
        })
    }
}

impl Render for SybaseProp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{:02x}{:02x}{}",
            self.seed,
            self.marker,
            crate::format::hex(self.digest)
        )
    }
}
