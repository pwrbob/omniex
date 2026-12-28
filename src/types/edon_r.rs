//! EDON-R, rendered as a bare hexadecimal digest.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// A single EDON-R digest.
///
/// The output size is selected by the hashcat mode; the serialized hash is
/// the digest alone.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "EDON-R",
    slug = "edon-r",
    hashcat = [40166, 40167],
    modes_fn = edon_r_modes,
)]
pub struct EdonR {
    /// Digest (variable length)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

pub fn edon_r_modes(value: &EdonR) -> Vec<crate::Mode> {
    match value.digest.len() {
        32 => vec![crate::Mode::Hashcat(40166)],
        64 => vec![crate::Mode::Hashcat(40167)],
        _ => Vec::new(),
    }
}

impl Parse for EdonR {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let digest = parse::decode_hex(input, 0)?;
        if !matches!(digest.len(), 32 | 64) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "EDON-R digests have an unsupported length",
            ));
        }
        Ok(Self { digest })
    }
}

impl Render for EdonR {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::hex(&self.digest)
    }
}
