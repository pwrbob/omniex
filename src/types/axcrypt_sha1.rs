//! AxCrypt 1 in-memory SHA1, rendered as `$axcrypt_sha1$<digest>`, or for John as
//! the 20-byte SHA-1 whose last four bytes AxCrypt zeroes.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// AxCrypt 1 in-memory SHA1 hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "AxCrypt 1 in-memory SHA1",
    slug = "axcrypt-sha1",
    hashcat = [13300],
    john = ["Raw-SHA1-AxCrypt"],
)]
pub struct AxcryptSha1 {
    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const JOHN_ZEROED: &str = "00000000";

impl Parse for AxcryptSha1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if !input.starts_with('$') && input.len() == 40 {
            let Some((digest, zeroed)) = input.split_at_checked(32) else {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    32,
                    "invalid hexadecimal character",
                ));
            };
            if zeroed != JOHN_ZEROED {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    32,
                    "AxCrypt keeps the last four bytes of the SHA-1 zeroed",
                ));
            }
            return Ok(Self {
                digest: parse::decode_hex_field::<16>(digest, 0, "digest")?,
            });
        }
        let rest = parse::strip_prefix(input, "$axcrypt_sha1$", 0)?;
        Ok(Self {
            digest: parse::decode_hex_field::<16>(rest, 14, "digest")?,
        })
    }
}

impl Render for AxcryptSha1 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        if opts.tool == crate::Tool::John {
            return format!("{}{JOHN_ZEROED}", crate::format::hex(self.digest));
        }
        format!("$axcrypt_sha1${}", crate::format::hex(self.digest))
    }
}
