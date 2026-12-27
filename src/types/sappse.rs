//! SAP Personal Security Environments, rendered as
//! `$pse$1$<iterations>$<salt length>$<salt>$<IV length>$<IV>$<PIN length>$<PIN>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// SAP Personal Security Environment (PSE).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SAP PSE",
    slug = "sappse",
    hashcat = [],
    john = ["sappse"],
)]
pub struct Sappse {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 32 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// IV (at most 32 bytes, empty if derived)
    #[field(role = iv, encoding = hex)]
    pub iv: Vec<u8>,

    /// Encrypted PIN (at most 128 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub encrypted_pin: Vec<u8>,
}

const TAG: &str = "$pse$1$";
const MAX_SALT: usize = 32;
const MAX_IV: usize = 32;
const MAX_PIN: usize = 128;

impl Parse for Sappse {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            iterations: fields.iterations()?,
            salt: fields.sized_hex("salt", MAX_SALT)?,
            iv: fields.sized_hex("IV", MAX_IV)?,
            encrypted_pin: fields.sized_hex("encrypted PIN", MAX_PIN)?,
        };
        if value.encrypted_pin.is_empty() || !value.encrypted_pin.len().is_multiple_of(8) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "encrypted PIN must be whole 8-byte blocks",
            ));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Sappse {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}${}${}",
            self.iterations,
            self.salt.len(),
            crate::format::hex(&self.salt),
            self.iv.len(),
            crate::format::hex(&self.iv),
            self.encrypted_pin.len(),
            crate::format::hex(&self.encrypted_pin)
        )
    }
}
