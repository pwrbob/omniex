//! HSRP MD5 authentication, rendered as `$hsrp$<packet>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// HSRP MD5 authentication.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "HSRP",
    slug = "hsrp",
    hashcat = [],
    john = ["hsrp"],
)]
pub struct Hsrp {
    /// Authenticated packet with the digest zeroed (at most 2048 bytes)
    #[field(role = salt, encoding = hex)]
    pub packet: Vec<u8>,

    /// 16-byte MD5 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$hsrp$";
pub(crate) const MAX_PACKET: usize = 2048;

impl Parse for Hsrp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            packet: fields.hex("packet", MAX_PACKET)?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Hsrp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(&self.packet),
            crate::format::hex(self.digest)
        )
    }
}
