//! Mozilla `key4.db` master passwords, rendered as
//! `$mozilla$*AES*<global salt>*<entry salt>*<iterations>*<IV>*<ciphertext>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Mozilla `key4.db` master password (PBKDF2-HMAC-SHA256, AES-256-CBC).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Mozilla AES",
    slug = "mozilla-aes",
    hashcat = [26100, 26150],
    modes_fn = mozilla_aes_modes,
)]
pub struct MozillaAes {
    /// Global salt (20 bytes, or 48 with SHA384)
    #[field(role = salt, encoding = hex)]
    pub global_salt: Vec<u8>,

    /// 32-byte entry salt
    #[field(role = salt, encoding = hex)]
    pub entry_salt: [u8; 32],

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 16-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// Encrypted check value
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: [u8; 16],
}

const TAG: &str = "$mozilla$*AES*";
const SHA1_SALT: usize = 20;
const SHA384_SALT: usize = 48;

fn mozilla_aes_modes(value: &MozillaAes) -> Vec<Mode> {
    vec![match value.global_salt.len() {
        SHA384_SALT => Mode::Hashcat(26150),
        _ => Mode::Hashcat(26100),
    }]
}

impl Parse for MozillaAes {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let global_salt = fields.hex("global salt", SHA384_SALT)?;
        if !matches!(global_salt.len(), SHA1_SALT | SHA384_SALT) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "global salt must be 20 or 48 bytes",
            ));
        }
        let value = Self {
            global_salt,
            entry_salt: fields.hex_array("entry salt")?,
            iterations: fields.iterations()?,
            iv: fields.hex_array("IV")?,
            ciphertext: fields.hex_array("ciphertext")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for MozillaAes {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}*{}",
            crate::format::hex(&self.global_salt),
            crate::format::hex(self.entry_salt),
            self.iterations,
            crate::format::hex(self.iv),
            crate::format::hex(self.ciphertext)
        )
    }
}
