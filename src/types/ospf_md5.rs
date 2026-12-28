//! OSPFv2 and RIPv2 MD5 authentication, rendered as `$netmd5$<packet>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// OSPFv2 and RIPv2 MD5 authentication.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "OSPFv2/RIPv2 MD5 authentication",
    slug = "ospf-md5",
    hashcat = [40001],
    john = ["net-md5"],
    modes_fn = ospf_md5_modes,
)]
pub struct OspfMd5 {
    /// Authenticated packet (at most 1500 bytes)
    #[field(role = salt, encoding = hex)]
    pub packet: Vec<u8>,

    /// 16-byte MD5 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$netmd5$";
pub(crate) const MAX_PACKET: usize = 1500;
const HASHCAT_MAX_PACKET: usize = 256;

fn ospf_md5_modes(value: &OspfMd5) -> Vec<Mode> {
    let mut modes = Vec::new();
    if (1..=HASHCAT_MAX_PACKET).contains(&value.packet.len()) {
        modes.push(Mode::Hashcat(40001));
    }
    modes.extend(OspfMd5::DESCRIPTOR.john_modes());
    modes
}

impl Parse for OspfMd5 {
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

impl Render for OspfMd5 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(&self.packet),
            crate::format::hex(self.digest)
        )
    }
}
