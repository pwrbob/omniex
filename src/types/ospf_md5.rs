//! OSPFv2 and RIPv2 MD5 authentication, rendered as `$netmd5$<packet>$<digest>`.
//! John also reads the line without the tag.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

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

/// Whether the header is that of a RIPv2 message with keyed authentication
/// (address family 0xffff, type 3) or an OSPFv2 packet with cryptographic
/// authentication (type 2). Without the tag nothing else tells the line from
/// the `<salt>$<digest>` of a web application.
fn is_md5_authenticated(packet: &[u8]) -> bool {
    let rip = matches!(packet, [1 | 2, 2, _, _, 0xff, 0xff, 0, 3, ..]);
    let ospf =
        packet.len() >= 24 && packet[..2] == [2, packet[1].clamp(1, 5)] && packet[14..16] == [0, 2];
    rip || ospf
}

impl Parse for OspfMd5 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let tag = if input.starts_with('$') { TAG } else { "" };
        let mut fields = FieldReader::new(input, tag, '$')?;
        let packet = fields.hex("packet", MAX_PACKET)?;
        if tag.is_empty() && !is_md5_authenticated(&packet) {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "a line without `$netmd5$` needs a RIPv2 or OSPFv2 packet with MD5 authentication",
            ));
        }
        let value = Self {
            packet,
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
