//! MSSQL 2025 password hashes, rendered as `0x0300<salt><digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// MSSQL 2025 password hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "MSSQL (2025)", slug = "mssql-2025", hashcat = [36601])]
pub struct Mssql2025 {
    /// 4-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 4],

    /// 64-byte PBKDF2-SHA512 digest (100,000 iterations)
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],
}

const TAG: &str = "0x0300";

impl Parse for Mssql2025 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let bytes = parse::decode_hex_field::<68>(rest, TAG.len(), "salt and digest")?;
        let (salt, digest) = bytes.split_first_chunk::<4>().expect("68 bytes");
        Ok(Self {
            salt: *salt,
            digest: digest.try_into().map_err(|_| {
                parse::error(
                    ParseErrorKind::InvalidLength,
                    TAG.len(),
                    "the digest must be 64 bytes",
                )
            })?,
        })
    }
}

impl Render for Mssql2025 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}{}",
            crate::format::hex(self.salt).to_uppercase(),
            crate::format::hex(self.digest).to_uppercase()
        )
    }
}
