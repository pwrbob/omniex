//! CRC32C, rendered as `<digest>:<initial>` for hashcat and
//! `$crc32c$<initial>.<digest>` for John.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions, Tool};

/// CRC32C hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "CRC32C",
    slug = "crc32c",
    hashcat = [27900],
    john = ["CRC32"],
)]
pub struct Crc32C {
    /// 4-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 4],

    /// 4-byte initial value
    #[field(role = other, encoding = hex)]
    pub initial: [u8; 4],
}

const JOHN_TAG: &str = "$crc32c$";

impl Parse for Crc32C {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(rest) = input.strip_prefix(JOHN_TAG) {
            let (initial, digest, digest_offset) = parse::split_once(rest, '.', JOHN_TAG.len())?;
            return Ok(Self {
                digest: parse::decode_hex_field(digest, digest_offset, "digest")?,
                initial: parse::decode_hex_field(initial, JOHN_TAG.len(), "initial")?,
            });
        }
        let (digest, initial, initial_offset) = parse::split_once(input, ':', 0)?;
        Ok(Self {
            digest: parse::decode_hex_field::<4>(digest, 0, "digest")?,
            initial: parse::decode_hex_field::<4>(initial, initial_offset, "initial")?,
        })
    }
}

impl Render for Crc32C {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        let initial = crate::format::hex(self.initial);
        match opts.tool {
            Tool::Hashcat => format!("{digest}:{initial}"),
            Tool::John => format!("{JOHN_TAG}{initial}.{digest}"),
        }
    }
}
