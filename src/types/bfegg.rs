//! Eggdrop hashes, rendered as `+<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Eggdrop hash (Blowfish).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "bfegg",
    slug = "bfegg",
    hashcat = [],
    john = ["bfegg"],
)]
pub struct Bfegg {
    /// 12-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const LEN: usize = 12;

impl Parse for Bfegg {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let digest = parse::strip_prefix(input, "+", 0)?;
        parse::check_crypt64(digest, 1, LEN, "digest")?;
        Ok(Self {
            digest: digest.to_owned(),
        })
    }
}

impl Render for Bfegg {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("+{}", self.digest)
    }
}
