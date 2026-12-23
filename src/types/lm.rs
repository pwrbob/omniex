//! LM, rendered as a bare 16-digit hexadecimal digest, or as `$LM$<digest>` for
//! John.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// A single LM digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "LM",
    slug = "lm",
    hashcat = [3000],
    john = ["LM"],
)]
pub struct Lm {
    /// 8-byte LM digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 8],
}

impl Parse for Lm {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }

        let (digest, offset) = match input.strip_prefix("$LM$") {
            Some(rest) => (rest, 4),
            None => (input, 0),
        };
        Ok(Self {
            digest: parse::decode_hex_field::<8>(digest, offset, "digest")?,
        })
    }
}

impl Render for Lm {
    fn render_value(&self, opts: &RenderOptions) -> String {
        if opts.tool == crate::Tool::John {
            return format!("$LM${}", crate::format::hex(self.digest));
        }
        crate::format::hex(self.digest)
    }
}
