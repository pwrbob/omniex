//! Keyed SHA1 packet authentication (BFD, OSPF), rendered as `$netsha1$<packet>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Keyed SHA1 packet authentication (BFD, OSPF).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Keyed SHA1 packet authentication",
    slug = "net-sha1",
    hashcat = [],
    john = ["net-sha1"],
)]
pub struct NetSha1 {
    /// Authenticated packet (at most 1500 bytes)
    #[field(role = salt, encoding = hex)]
    pub packet: Vec<u8>,

    /// 20-byte SHA1 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],
}

const TAG: &str = "$netsha1$";
const MAX_PACKET: usize = 1500;

impl Parse for NetSha1 {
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

impl Render for NetSha1 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(&self.packet),
            crate::format::hex(self.digest)
        )
    }
}
