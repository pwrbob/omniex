//! Google fscrypt protectors, rendered as
//! `$fscrypt$<iterations>*<memory>*<parallelism>*<salt>*<iv>*<key>*<mac>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Google fscrypt protector, derived with Argon2id.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Google fscrypt",
    slug = "fscrypt",
    hashcat = [38900],
)]
pub struct Fscrypt {
    /// Argon2 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Argon2 memory cost in KiB
    #[field(role = other, encoding = decimal)]
    pub memory: u32,

    /// Argon2 parallelism (1 to 255)
    #[field(role = other, encoding = decimal)]
    pub parallelism: u8,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// 16-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// Encrypted protector key
    #[field(role = ciphertext, encoding = hex)]
    pub encrypted_key: [u8; 32],

    /// HMAC-SHA256 of the IV and encrypted key
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 32],
}

const TAG: &str = "$fscrypt$";

impl Parse for Fscrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let iterations = fields.iterations()?;
        let memory = fields.decimal("memory cost")?;
        let parallelism = fields.decimal("parallelism")?;
        if memory == 0 || parallelism == 0 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "Argon2 costs must be at least 1",
            ));
        }
        let value = Self {
            iterations,
            memory,
            parallelism,
            salt: fields.hex_array("salt")?,
            iv: fields.hex_array("IV")?,
            encrypted_key: fields.hex_array("encrypted key")?,
            mac: fields.hex_array("MAC")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Fscrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}*{}*{}*{}",
            self.iterations,
            self.memory,
            self.parallelism,
            crate::format::hex(self.salt),
            crate::format::hex(self.iv),
            crate::format::hex(self.encrypted_key),
            crate::format::hex(self.mac)
        )
    }
}
