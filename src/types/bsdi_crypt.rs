//! BSDi extended DES hashes, rendered as `_<iterations><salt><digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// BSDi extended DES crypt(3) hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "BSDi Crypt, Extended DES",
    slug = "bsdi-crypt",
    hashcat = [12400],
    john = ["bsdicrypt"],
)]
pub struct BsdiCrypt {
    /// Iteration count (at most 16777215)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 4-character salt
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 11-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

/// The crypt(3) base64 alphabet.
const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const LEN: usize = 19;
const COUNT_LEN: usize = 4;
const SALT_END: usize = 8;

impl Parse for BsdiCrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, "_", 0)?;
        parse::check_crypt64(text, 1, LEN, "BSDi crypt hash")?;
        // The count is stored six bits per character, least significant first.
        let iterations = text[..COUNT_LEN]
            .bytes()
            .rev()
            .filter_map(|byte| ALPHABET.iter().position(|other| *other == byte))
            .fold(0, |count, value| count << 6 | value as u32);
        if iterations == 0 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                1,
                "iteration count must be at least 1",
            ));
        }
        Ok(Self {
            iterations,
            salt: text[COUNT_LEN..SALT_END].to_owned(),
            digest: text[SALT_END..].to_owned(),
        })
    }
}

impl Render for BsdiCrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let count: String = (0..COUNT_LEN)
            .map(|index| char::from(ALPHABET[(self.iterations >> (6 * index) & 63) as usize]))
            .collect();
        format!("_{count}{}{}", self.salt, self.digest)
    }
}
