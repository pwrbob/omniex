//! Siemens S7 challenge-response, rendered as
//! `$siemens-s7$<outcome>$<challenge>$<response>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Siemens S7 authentication exchange.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Siemens S7",
    slug = "siemens-s7",
    hashcat = [],
    john = ["Siemens-S7"],
)]
pub struct SiemensS7 {
    /// Whether the login succeeded (0 or 1)
    #[field(role = other, encoding = decimal)]
    pub outcome: u8,

    /// 20-byte challenge
    #[field(role = salt, encoding = hex)]
    pub challenge: [u8; 20],

    /// HMAC-SHA1 of the challenge
    #[field(role = digest, encoding = hex)]
    pub response: [u8; 20],
}

const TAG: &str = "$siemens-s7$";

impl Parse for SiemensS7 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            outcome: fields.decimal_max("outcome", 1)? as u8,
            challenge: fields.hex_array("challenge")?,
            response: fields.hex_array("response")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for SiemensS7 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.outcome,
            crate::format::hex(self.challenge),
            crate::format::hex(self.response)
        )
    }
}
