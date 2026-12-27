//! Oracle 12c hashes (the `T:` type), rendered as 160 uppercase digits for
//! hashcat and `$oracle12c$<digest><salt>` for John.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions, Tool};

/// Oracle 12c hash (PBKDF2-HMAC-SHA512 and SHA512).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Oracle T: Type",
    slug = "oracle-t",
    hashcat = [40036],
    john = ["Oracle12C"],
)]
pub struct OracleT {
    /// 64-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],
}

const JOHN_TAG: &str = "$oracle12c$";
const DIGITS: usize = 160;
const DIGEST_DIGITS: usize = 128;

impl Parse for OracleT {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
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

impl Render for OracleT {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let text = format!(
            "{}{}",
            crate::format::hex(self.digest),
            crate::format::hex(self.salt)
        );
        match opts.tool {
            Tool::John => format!("{JOHN_TAG}{text}"),
            _ => text.to_uppercase(),
        }
    }
}
