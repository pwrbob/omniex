//! VLAN Trunking Protocol digests, rendered as
//! `$vtp$<version>$<length>$<VLANs>$<length>$<summary>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// VLAN Trunking Protocol summary advertisement.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "VTP",
    slug = "vtp",
    hashcat = [],
    john = ["vtp"],
)]
pub struct Vtp {
    /// Protocol version (1 or 2)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// VLAN information (at most 8192 bytes)
    #[field(role = salt, encoding = hex)]
    pub vlans: Vec<u8>,

    /// Summary packet and trailer (at most 136 bytes)
    #[field(role = salt, encoding = hex)]
    pub summary: Vec<u8>,

    /// 16-byte MD5 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$vtp$";
const MAX_VLANS: usize = 8192;
const MAX_SUMMARY: usize = 136;
const MAX_DOMAIN: u8 = 32;

impl Parse for Vtp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let version = fields.decimal_max("version", 2)? as u8;
        if version == 0 {
            return Err(fields.error(ParseErrorKind::InvalidCharacter, "version must be 1 or 2"));
        }
        let vlans = fields.sized_hex("VLAN information", MAX_VLANS)?;
        let summary = fields.sized_hex("summary packet", MAX_SUMMARY)?;
        if summary.get(3).is_none_or(|length| *length > MAX_DOMAIN) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "summary packet has an invalid domain name length",
            ));
        }
        let value = Self {
            version,
            vlans,
            summary,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Vtp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}${}",
            self.version,
            self.vlans.len(),
            crate::format::hex(&self.vlans),
            self.summary.len(),
            crate::format::hex(&self.summary),
            crate::format::hex(self.digest)
        )
    }
}
