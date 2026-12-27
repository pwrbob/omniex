//! Monero wallet key files, rendered as `$monero$<type>*<file>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Monero wallet key file.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Monero",
    slug = "monero",
    hashcat = [],
    john = ["Monero"],
)]
pub struct Monero {
    /// Wallet type (0 or 1)
    #[field(role = other, encoding = decimal)]
    pub kind: u8,

    /// IV and encrypted wallet keys (32 to 4096 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$monero$";
pub(crate) const MIN_DATA: usize = 32;
pub(crate) const MAX_DATA: usize = 4096;

impl Parse for Monero {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let value = Self {
            kind: fields.decimal_max("wallet type", 1)? as u8,
            data: fields.hex("wallet data", MAX_DATA)?,
        };
        if value.data.len() < MIN_DATA {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("wallet data must be at least {MIN_DATA} bytes"),
            ));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Monero {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}*{}", self.kind, crate::format::hex(&self.data))
    }
}
