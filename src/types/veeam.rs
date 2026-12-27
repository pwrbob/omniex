//! Veeam backups, rendered as `$vbk$*<salt>*<iterations>*<ciphertext>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Veeam backup (VBK) password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Veeam VBK",
    slug = "veeam",
    hashcat = [31200],
)]
pub struct Veeam {
    /// 64-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 64],

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Encrypted check block
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: [u8; 16],
}

const TAG: &str = "$vbk$*";

impl Parse for Veeam {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let value = Self {
            salt: fields.hex_array("salt")?,
            iterations: fields.iterations()?,
            ciphertext: fields.hex_array("ciphertext")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Veeam {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}",
            crate::format::hex(self.salt),
            self.iterations,
            crate::format::hex(self.ciphertext)
        )
    }
}
