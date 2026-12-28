//! TCP MD5 signature option (RFC 2385), rendered as `$tcpmd5$<packet>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// TCP MD5 signature option (RFC 2385).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "TCP MD5 signature",
    slug = "tcp-md5",
    hashcat = [],
    john = ["tcp-md5"],
)]
pub struct TcpMd5 {
    /// Pseudo-header, header and data of the segment (at most 1500 bytes)
    #[field(role = salt, encoding = hex)]
    pub packet: Vec<u8>,

    /// 16-byte MD5 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$tcpmd5$";
pub(crate) const MAX_PACKET: usize = 1500;

impl Parse for TcpMd5 {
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

impl Render for TcpMd5 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(&self.packet),
            crate::format::hex(self.digest)
        )
    }
}
