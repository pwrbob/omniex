//! EIGRP authentication, rendered as
//! `$eigrp$<algorithm>$<packet>$<0 or 1>$<extra data>$1$<address>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// EIGRP authenticated packet.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "EIGRP",
    slug = "eigrp",
    hashcat = [],
    john = ["eigrp"],
)]
pub struct Eigrp {
    /// Algorithm: 2 (MD5) or 3 (HMAC-SHA256)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// Authenticated packet with the digest zeroed (at most 1024 bytes)
    #[field(role = salt, encoding = hex)]
    pub packet: Vec<u8>,

    /// Packet data after the authentication header (MD5 only)
    #[field(role = salt, encoding = hex)]
    pub extra: Option<Vec<u8>>,

    /// Source address (HMAC-SHA256 key suffix)
    #[field(role = other, encoding = ascii)]
    pub address: Option<String>,

    /// Digest (16 bytes, or 32 for HMAC-SHA256)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

const TAG: &str = "$eigrp$";
pub(crate) const MAX_PACKET: usize = 1024;
/// Stands in the place of the extra data when there is none.
const NO_EXTRA: &str = "x";

impl Parse for Eigrp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let algorithm = fields.decimal_max("algorithm", 3)?;
        if algorithm < 2 {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "algorithm must be 2 (MD5) or 3 (HMAC-SHA256)",
            ));
        }
        let packet = fields.hex("packet", MAX_PACKET)?;
        let extra = if fields.decimal_max("extra data flag", 1)? == 1 {
            Some(fields.hex("extra data", MAX_PACKET)?)
        } else {
            fields.text("extra data")?;
            None
        };
        let mut digest = fields.text("digest")?;
        let mut address = None;
        if digest == "1" {
            let text = fields.text("address")?;
            if !(5..=46).contains(&text.len()) {
                return Err(fields.error(
                    ParseErrorKind::InvalidLength,
                    "address must be 5 to 46 characters",
                ));
            }
            address = Some(text.to_owned());
            digest = fields.text("digest")?;
        }
        let digest = crate::parse::decode_hex(digest, fields.offset())?;
        if digest.len() != 16 && digest.len() != 32 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "digest must be 16 or 32 bytes",
            ));
        }
        fields.finish()?;
        Ok(Self {
            algorithm: algorithm as u8,
            packet,
            extra,
            address,
            digest,
        })
    }
}

impl Render for Eigrp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        self.john()
    }
}

impl Eigrp {
    pub(crate) fn john(&self) -> String {
        let extra = match &self.extra {
            Some(extra) => format!("1${}", crate::format::hex(extra)),
            None => format!("0${NO_EXTRA}"),
        };
        let address = match &self.address {
            Some(address) => format!("1${address}$"),
            None => String::new(),
        };
        format!(
            "{TAG}{}${}${extra}${address}{}",
            self.algorithm,
            crate::format::hex(&self.packet),
            crate::format::hex(&self.digest)
        )
    }
}
