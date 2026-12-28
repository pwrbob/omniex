//! BLAKE2b, rendered as `$BLAKE2$<digest>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

pub(super) const TAG: &str = "$BLAKE2$";

/// A single BLAKE2b digest.
///
/// The digest length tells BLAKE2b-256 and BLAKE2b-512 apart.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "BLAKE2b",
    slug = "blake2b",
    hashcat = [600, 34800],
    john = ["Raw-Blake2"],
    modes_fn = blake2b_modes,
)]
pub struct Blake2b {
    /// Digest, 32 or 64 bytes
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

/// Selects the mode by digest length; John reads only 64 bytes.
pub fn blake2b_modes(value: &Blake2b) -> Vec<Mode> {
    match value.digest.len() {
        32 => vec![Mode::Hashcat(34800)],
        64 => vec![Mode::Hashcat(600), Mode::John("Raw-Blake2")],
        _ => Vec::new(),
    }
}

/// Decodes a digest of either length.
pub(super) fn digest(input: &str, base: usize) -> Result<Vec<u8>, ParseError> {
    if !matches!(input.len(), 64 | 128) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            base,
            "BLAKE2b digests are 32 or 64 bytes",
        ));
    }
    parse::decode_hex(input, base)
}

impl Parse for Blake2b {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, TAG, 0)?;
        Ok(Self {
            digest: digest(text, TAG.len())?,
        })
    }
}

impl Render for Blake2b {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}", crate::format::hex(&self.digest))
    }
}
