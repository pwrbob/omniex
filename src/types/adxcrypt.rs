//! IBM and Toshiba 4690 hashes, rendered as `$adxcrypt$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// IBM and Toshiba 4690 OS hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "adxcrypt",
    slug = "adxcrypt",
    hashcat = [],
    john = ["adxcrypt"],
)]
pub struct Adxcrypt {
    /// 8-digit hash
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const TAG: &str = "$adxcrypt$";
const DIGITS: usize = 8;

impl Parse for Adxcrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let digest = parse::strip_prefix(input, TAG, 0)?;
        parse::check_hex_length(digest, TAG.len(), DIGITS, "digest")?;
        Ok(Self {
            digest: digest.to_owned(),
        })
    }
}

impl Render for Adxcrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}", self.digest)
    }
}
