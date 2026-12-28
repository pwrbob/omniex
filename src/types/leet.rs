//! `leet` hashes, rendered as `<salt>$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// SHA512 of the password XORed with Whirlpool of the salt.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "leet",
    slug = "leet",
    hashcat = [],
    john = ["leet"],
)]
pub struct Leet {
    /// Salt (at most 32 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 64-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],
}

const MAX_SALT: usize = 32;

impl Parse for Leet {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (salt, digest) = input.rsplit_once('$').ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                input.len(),
                "expected `$`",
            )
        })?;
        if salt.is_empty() || salt.len() > MAX_SALT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                format!("salt must be 1 to {MAX_SALT} bytes"),
            ));
        }
        if salt.starts_with('$') {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                0,
                "a salt that starts with `$` is the tag of another hash",
            ));
        }
        Ok(Self {
            salt: salt.to_owned(),
            digest: parse::decode_hex_field(digest, salt.len() + 1, "digest")?,
        })
    }
}

impl Render for Leet {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{}${}", self.salt, crate::format::hex(self.digest))
    }
}
