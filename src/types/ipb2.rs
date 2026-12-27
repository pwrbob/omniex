//! Invision Power Board 2 hashes, rendered as `$IPB2$<salt>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Invision Power Board 2 hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "ipb2",
    slug = "ipb2",
    hashcat = [],
    john = ["ipb2"],
)]
pub struct Ipb2 {
    /// 5-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 5],

    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$IPB2$";

impl Parse for Ipb2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            salt: fields.hex_array("salt")?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Ipb2 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(self.salt),
            crate::format::hex(self.digest)
        )
    }
}
