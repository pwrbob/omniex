//! RACF KDFAES passphrases, rendered as
//! `$racf-kdfaes$*<user>*<parameters>*<salt>*<digest>`.

use super::racf_kdfaes::{Header, username};
use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// RACF KDFAES passphrase hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "RACF KDFAES Passphrase",
    slug = "racf-kdfaes-passphrase",
    hashcat = [37500],
)]
pub struct RacfKdfaesPassphrase {
    /// RACF user identifier (at most 8 characters)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Memory factor (binary logarithm of the bytes used)
    #[field(role = other, encoding = decimal)]
    pub memory_factor: u16,

    /// Repetition factor (hundreds of PBKDF2 iterations)
    #[field(role = iterations, encoding = decimal)]
    pub repetition_factor: u16,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$racf-kdfaes$*";
const HEADER: Header = Header::new(0x40);

impl Parse for RacfKdfaesPassphrase {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let username = username(&mut fields)?;
        let parameters = fields.hex_array("parameters")?;
        let (memory_factor, repetition_factor) = HEADER.factors(&parameters, fields.offset())?;
        let value = Self {
            username,
            memory_factor,
            repetition_factor,
            salt: fields.hex_array("salt")?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for RacfKdfaesPassphrase {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}",
            self.username,
            HEADER.render(self.memory_factor, self.repetition_factor),
            crate::format::hex(self.salt).to_uppercase(),
            crate::format::hex(self.digest).to_uppercase()
        )
    }
}
