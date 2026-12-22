//! RIPEMD, rendered as a bare hexadecimal digest.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// A single RIPEMD digest.
///
/// The variant and output size are selected by the hashcat mode.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "RIPEMD",
    slug = "ripemd",
    hashcat = [40086, 40173, 6000, 40087, 33600],
    john = ["ripemd-128", "ripemd-160"],
    modes_fn = ripemd_modes,
)]
pub struct Ripemd {
    /// Digest (variable length)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

pub fn ripemd_modes(value: &Ripemd) -> Vec<crate::Mode> {
    match value.digest.len() {
        16 => vec![
            crate::Mode::Hashcat(40086),
            crate::Mode::Hashcat(40173),
            crate::Mode::John("ripemd-128"),
        ],
        20 => vec![crate::Mode::Hashcat(6000), crate::Mode::John("ripemd-160")],
        32 => vec![crate::Mode::Hashcat(40087)],
        40 => vec![crate::Mode::Hashcat(33600)],
        _ => Vec::new(),
    }
}

impl Parse for Ripemd {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let digest = parse::decode_hex(input, 0)?;
        if !matches!(digest.len(), 16 | 20 | 32 | 40) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "RIPEMD digests are 16, 20, 32, or 40 bytes",
            ));
        }
        Ok(Self { digest })
    }
}

impl Render for Ripemd {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::hex(&self.digest)
    }
}
