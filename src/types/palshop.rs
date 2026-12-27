//! Palshop hashes, rendered as `$palshop$` and 51 hexadecimal digits.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Palshop hash, cut from an MD5 and a SHA1 digest at odd digits.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "Palshop", slug = "palshop", hashcat = [], john = ["Palshop"])]
pub struct Palshop {
    /// Last 21 hex digits of the MD5 digest
    #[field(role = digest, encoding = ascii)]
    pub md5_end: String,

    /// First 29 hex digits of the SHA1 digest
    #[field(role = digest, encoding = ascii)]
    pub sha1_start: String,

    /// First hex digit of the MD5 digest
    #[field(role = digest, encoding = ascii)]
    pub md5_start: String,
}

const TAG: &str = "$palshop$";
const DIGITS: usize = 51;
const MD5_END: usize = 21;
const SHA1_START: usize = 29;

impl Parse for Palshop {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (text, base) = match input.strip_prefix(TAG) {
            Some(text) => (text, TAG.len()),
            None => (input, 0),
        };
        if text.len() != DIGITS {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                format!("expected {DIGITS} hexadecimal digits"),
            ));
        }
        if let Some(index) = text
            .bytes()
            .position(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(parse::error(
                ParseErrorKind::InvalidHex,
                base + index,
                "invalid lowercase hexadecimal digit",
            ));
        }
        let (md5_end, rest) = text.split_at(MD5_END);
        let (sha1_start, md5_start) = rest.split_at(SHA1_START);
        Ok(Self {
            md5_end: md5_end.to_owned(),
            sha1_start: sha1_start.to_owned(),
            md5_start: md5_start.to_owned(),
        })
    }
}

impl Render for Palshop {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}{}{}", self.md5_end, self.sha1_start, self.md5_start)
    }
}
