//! Nuked-Klan hashes, rendered as `$nk$*<key>*#<offset><digest>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Nuked-Klan CMS hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "nk",
    slug = "nk",
    hashcat = [],
    john = ["nk"],
)]
pub struct Nk {
    /// Site key (`HASHKEY`)
    #[field(role = salt, encoding = hex)]
    pub key: [u8; 20],

    /// Position in the key (0 to 15)
    #[field(role = salt, encoding = decimal)]
    pub offset: u8,

    /// 16-byte MD5 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$nk$*";

impl Parse for Nk {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let key = fields.hex_array("site key")?;
        let text = fields.text("digest")?;
        let base = fields.offset();
        fields.finish()?;
        let rest = parse::strip_prefix(text, "#", base)?;
        let offset = rest
            .chars()
            .next()
            .and_then(|digit| digit.to_digit(16))
            .ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidHex,
                    base + 1,
                    "offset must be a hexadecimal digit",
                )
            })?;
        Ok(Self {
            key,
            offset: offset as u8,
            digest: parse::decode_hex_field(&rest[1..], base + 2, "digest")?,
        })
    }
}

impl Render for Nk {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*#{:x}{}",
            crate::format::hex(self.key),
            self.offset,
            crate::format::hex(self.digest)
        )
    }
}
