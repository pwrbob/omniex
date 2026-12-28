//! CHAP hashes, rendered as `$chap$<id>*<challenge>*<response>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// CHAP hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "CHAP", slug = "chap", hashcat = [], john = ["chap"])]
pub struct Chap {
    /// CHAP identifier
    #[field(role = other, encoding = decimal)]
    pub id: u8,

    /// Challenge (at most 128 bytes)
    #[field(role = salt, encoding = hex)]
    pub challenge: Vec<u8>,

    /// 16-byte response
    #[field(role = digest, encoding = hex)]
    pub response: [u8; 16],
}

const TAG: &str = "$chap$";

impl Chap {
    /// Longest challenge John reads.
    pub(crate) const MAX_CHALLENGE: usize = 128;
}

impl Parse for Chap {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let value = Self {
            id: fields.decimal("CHAP identifier")?,
            challenge: fields.hex("challenge", Self::MAX_CHALLENGE)?,
            response: fields.hex_array("response")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Chap {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}",
            self.id,
            crate::format::hex(&self.challenge),
            crate::format::hex(self.response)
        )
    }
}
