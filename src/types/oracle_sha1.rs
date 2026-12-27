//! Oracle 11g hashes (the `S:` type), rendered as `<digest>:<salt>` for
//! hashcat and as the 60 uppercase digits Oracle stores for John.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions, Tool};

/// Oracle 11g SHA-1 with a binary salt appended to the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "Oracle 11g SHA1",
    slug = "oracle-sha1",
    hashcat = [112],
    john = ["oracle11"],
)]
pub struct OracleSha1 {
    /// 20-byte SHA-1 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],

    /// 10-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 10],
}

const JOHN_TAG: &str = "$oracle11$";
const DIGITS: usize = 60;
const DIGEST_DIGITS: usize = 40;

impl Parse for OracleSha1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }

        if let Some((digest, salt)) = input.split_once(':') {
            return Ok(Self {
                digest: parse::decode_hex_field(digest, 0, "digest")?,
                salt: parse::decode_hex_field(salt, digest.len() + 1, "salt")?,
            });
        }
        let (text, base) = match input.strip_prefix(JOHN_TAG) {
            Some(text) => (text, JOHN_TAG.len()),
            None => (input, 0),
        };
        parse::check_hex_length(text, base, DIGITS, "digest and salt")?;
        let (digest, salt) = text.split_at(DIGEST_DIGITS);
        Ok(Self {
            digest: parse::decode_hex_field(digest, base, "digest")?,
            salt: parse::decode_hex_field(salt, base + DIGEST_DIGITS, "salt")?,
        })
    }
}

impl Render for OracleSha1 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        let salt = crate::format::hex(self.salt);
        match opts.tool {
            Tool::John => format!("{digest}{salt}").to_uppercase(),
            _ => format!("{digest}:{salt}"),
        }
    }
}
