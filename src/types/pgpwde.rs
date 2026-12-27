//! PGP and Symantec whole disk encryption users, rendered as
//! `$pgpwde$<version>*<cipher>*<s2k type>*<iterations>*<salt>*<session key>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// PGP whole disk encryption user record.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "PGP WDE",
    slug = "pgpwde",
    hashcat = [],
    john = ["pgpwde"],
)]
pub struct Pgpwde {
    /// Record version
    #[field(role = other, encoding = decimal)]
    pub version: u32,

    /// Cipher (9 for AES-256)
    #[field(role = other, encoding = decimal)]
    pub cipher: u8,

    /// String-to-key type (100)
    #[field(role = other, encoding = decimal)]
    pub s2k_type: u8,

    /// Coded iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// Encrypted session key
    #[field(role = ciphertext, encoding = hex)]
    pub session_key: [u8; 128],
}

const TAG: &str = "$pgpwde$";
pub(crate) const CIPHER_AES256: u8 = 9;
pub(crate) const S2K_TYPE: u8 = 100;

impl Parse for Pgpwde {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let version = fields.decimal("version")?;
        fields.expect(&CIPHER_AES256.to_string(), "cipher")?;
        fields.expect(&S2K_TYPE.to_string(), "string-to-key type")?;
        let value = Self {
            version,
            cipher: CIPHER_AES256,
            s2k_type: S2K_TYPE,
            iterations: fields.decimal("iteration count")?,
            salt: fields.hex_array("salt")?,
            session_key: fields.hex_array("session key")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Pgpwde {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}*{}*{}",
            self.version,
            self.cipher,
            self.s2k_type,
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(self.session_key)
        )
    }
}
