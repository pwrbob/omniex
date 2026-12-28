//! Zed hashes, rendered as `$zed$<version>$<cipher>$<iterations>$<salt>$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Zed hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "Zed", slug = "zed", hashcat = [], john = ["zed"])]
pub struct Zed {
    /// Format version
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Cipher identifier
    #[field(role = other, encoding = decimal)]
    pub cipher: u8,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 8-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 8],

    /// 8-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 8],
}

impl Parse for Zed {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$zed$", 0)?;
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '$', 5)?;
        Ok(Self {
            version: parse::decimal(fields[0].0, fields[0].1, "Zed version")?,
            cipher: parse::decimal(fields[1].0, fields[1].1, "Zed cipher")?,
            iterations: parse::decimal(fields[2].0, fields[2].1, "Zed iteration count")?,
            salt: parse::decode_hex_field::<8>(fields[3].0, fields[3].1, "salt")?,
            digest: parse::decode_hex_field::<8>(fields[4].0, fields[4].1, "digest")?,
        })
    }
}

impl Render for Zed {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$zed${}${}${}${}${}",
            self.version,
            self.cipher,
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(self.digest)
        )
    }
}
