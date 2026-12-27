//! Dashlane vaults, rendered as `$dashlane$1*<salt>*<length>*<data>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Dashlane vault.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Dashlane",
    slug = "dashlane",
    hashcat = [],
    john = ["dashlane"],
)]
pub struct Dashlane {
    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// Encrypted vault (at most 512 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$dashlane$1*";
const MAX_DATA: usize = 512;

impl Parse for Dashlane {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let value = Self {
            salt: fields.hex_array("salt")?,
            data: fields.sized_hex("data", MAX_DATA)?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Dashlane {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}",
            crate::format::hex(self.salt),
            self.data.len(),
            crate::format::hex(&self.data)
        )
    }
}
