//! IPsec authentication header, rendered as `$net-ah$0$<packet>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// IPsec authentication header.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "IPsec AH HMAC-MD5-96",
    slug = "net-ah",
    hashcat = [],
    john = ["net-ah"],
)]
pub struct NetAh {
    /// Packet with its mutable fields zeroed (at most 1500 bytes)
    #[field(role = salt, encoding = hex)]
    pub packet: Vec<u8>,

    /// First 12 bytes of the HMAC-MD5
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 12],
}

const TAG: &str = "$net-ah$0$";
const MAX_PACKET: usize = 1500;

impl Parse for NetAh {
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

impl Render for NetAh {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(&self.packet),
            crate::format::hex(self.digest)
        )
    }
}
