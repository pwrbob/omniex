//! Keplr wallet keys, rendered as `$keplr$<salt>*<ciphertext>*<mac>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Keplr wallet key, derived with scrypt (N=131072, r=8, p=1).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Keplr",
    slug = "keplr",
    hashcat = [],
    john = ["keplr"],
)]
pub struct Keplr {
    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// Encrypted mnemonic or key (at most 256 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,

    /// SHA256 of the key half and ciphertext
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 32],
}

const TAG: &str = "$keplr$";
const MAX_CIPHERTEXT: usize = 256;

impl Parse for Keplr {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let value = Self {
            salt: fields.hex_array("salt")?,
            ciphertext: fields.hex("ciphertext", MAX_CIPHERTEXT)?,
            mac: fields.hex_array("MAC")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Keplr {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}",
            crate::format::hex(self.salt),
            crate::format::hex(&self.ciphertext),
            crate::format::hex(self.mac)
        )
    }
}
