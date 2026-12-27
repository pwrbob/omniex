//! NetIQ SSPR (SHA1), rendered as `$sspr$1$<iterations>$NONE$<digest>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// NetIQ SSPR (SHA1) hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "NetIQ SSPR (SHA1)",
    slug = "sspr-sha1",
    hashcat = [40058],
    john = ["sspr"],
    modes_fn = sspr_sha1_modes,
)]
pub struct SsprSha1 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 20-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],
}

fn sspr_sha1_modes(value: &SsprSha1) -> Vec<Mode> {
    super::sspr::modes(
        SsprSha1::DESCRIPTOR.john_modes(),
        (40058, 100_000, 0),
        value.iterations,
        "",
    )
}

impl Parse for SsprSha1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$sspr$1$", 0)?;
        let (iterations, rest, rest_offset) = parse::split_once(rest, '$', 8)?;
        let rest = parse::strip_prefix(rest, "NONE$", 8 + rest_offset)?;
        let iterations = iterations.parse::<u32>().map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                8,
                "invalid SSPR iteration count",
            )
        })?;
        let digest_offset = 8 + rest_offset + 5;
        Ok(Self {
            iterations,
            digest: parse::decode_hex_field::<20>(rest, digest_offset, "digest")?,
        })
    }
}

impl Render for SsprSha1 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$sspr$1${}$NONE${}",
            self.iterations,
            crate::format::hex(self.digest)
        )
    }
}
