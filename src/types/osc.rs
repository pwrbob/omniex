//! osCommerce hashes, rendered as `$OSC$<salt>$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// OSC hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "OSC", slug = "osc", hashcat = [], john = ["osc"])]
pub struct Osc {
    /// 2-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 2],

    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$OSC$";

impl Parse for Osc {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(line) = parse::dynamic_line(input, 4)? {
            return Ok(Self {
                salt: line.salt.as_slice().try_into().map_err(|_| {
                    parse::error(
                        ParseErrorKind::InvalidLength,
                        line.salt_offset,
                        "OSC salt must be 2 bytes",
                    )
                })?,
                digest: parse::decode_hex_field(line.digest, line.digest_offset, "digest")?,
            });
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let (salt, digest, digest_offset) = parse::split_once(rest, '$', TAG.len())?;
        Ok(Self {
            salt: parse::decode_hex_field(salt, TAG.len(), "salt")?,
            digest: parse::decode_hex_field(digest, digest_offset, "digest")?,
        })
    }
}

impl Render for Osc {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(self.salt),
            crate::format::hex(self.digest)
        )
    }
}
