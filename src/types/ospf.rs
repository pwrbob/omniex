//! OSPF HMAC authentication, rendered as `$ospf$<algorithm>$<packet>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// OSPF packet authenticated with an HMAC (RFC 5709).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "OSPF HMAC-SHA authentication",
    slug = "ospf",
    hashcat = [],
    john = ["ospf"],
)]
pub struct Ospf {
    /// HMAC digest: 1 (SHA1), 2 (SHA256), 3 (SHA384) or 4 (SHA512)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// Authenticated packet (at most 814 bytes)
    #[field(role = salt, encoding = hex)]
    pub packet: Vec<u8>,

    /// Digest (20, 32, 48 or 64 bytes)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

const TAG: &str = "$ospf$";
/// John means to read 1564 bytes, but its `1500 + 64 * 2` allows 1628
/// hexadecimal digits.
const MAX_PACKET: usize = 814;

impl Parse for Ospf {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let algorithm = fields.decimal("algorithm")?;
        let length = match algorithm {
            1 => 20,
            2 => 32,
            3 => 48,
            4 => 64,
            _ => {
                return Err(fields.error(
                    ParseErrorKind::InvalidCharacter,
                    "algorithm must be 1, 2, 3 or 4",
                ));
            }
        };
        let value = Self {
            algorithm,
            packet: fields.hex("packet", MAX_PACKET)?,
            digest: fields.hex_of_length("digest", length, length)?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Ospf {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.algorithm,
            crate::format::hex(&self.packet),
            crate::format::hex(&self.digest)
        )
    }
}
