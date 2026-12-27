//! RSVP integrity objects, rendered as `$rsvp$<algorithm>$<packet>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// RSVP packet authenticated with an HMAC (RFC 2747).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "RSVP",
    slug = "rsvp",
    hashcat = [],
    john = ["rsvp"],
)]
pub struct Rsvp {
    /// HMAC digest: 1 (MD5), 2 (SHA1), 3 (SHA224), 4 (SHA256), 5 (SHA384) or 6 (SHA512)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// Authenticated packet with the digest zeroed (at most 8191 bytes)
    #[field(role = salt, encoding = hex)]
    pub packet: Vec<u8>,

    /// Digest (16 to 64 bytes)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

const TAG: &str = "$rsvp$";
const MAX_PACKET: usize = 8191;

impl Parse for Rsvp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let algorithm = fields.decimal("algorithm")?;
        let length = match algorithm {
            1 => 16,
            2 => 20,
            3 => 28,
            4 => 32,
            5 => 48,
            6 => 64,
            _ => {
                return Err(
                    fields.error(ParseErrorKind::InvalidCharacter, "algorithm must be 1 to 6")
                );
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

impl Render for Rsvp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.algorithm,
            crate::format::hex(&self.packet),
            crate::format::hex(&self.digest)
        )
    }
}
