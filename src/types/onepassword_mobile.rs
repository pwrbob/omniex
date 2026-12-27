//! 1Password 8 mobile accounts, rendered as a `$mobilekeychain$` field sequence.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// 1Password 8 mobile account key.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "1Password mobile keychain",
    slug = "onepassword-mobile",
    hashcat = [31800],
)]
pub struct OnepasswordMobile {
    /// Account e-mail address (at most 255 bytes)
    #[field(role = username, encoding = ascii)]
    pub email: String,

    /// 32-byte HKDF salt
    #[field(role = salt, encoding = hex)]
    pub hkdf_salt: [u8; 32],

    /// Key derived from the secret key
    #[field(role = key, encoding = hex)]
    pub hkdf_key: [u8; 32],

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// IV (12 to 16 bytes)
    #[field(role = iv, encoding = hex)]
    pub iv: Vec<u8>,

    /// Ciphertext (8 to 2048 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,

    /// 16-byte authentication tag
    #[field(role = digest, encoding = hex)]
    pub tag: [u8; 16],
}

const TAG: &str = "$mobilekeychain$";
const MAX_EMAIL: usize = 255;
const MAX_IV: usize = 16;
const MAX_CIPHERTEXT: usize = 2048;

impl OnepasswordMobile {
    /// Whether hashcat's buffers hold the values.
    pub(crate) fn fits(&self) -> bool {
        self.email.len() <= MAX_EMAIL
            && !self.email.contains('$')
            && (12..=MAX_IV).contains(&self.iv.len())
            && (8..=MAX_CIPHERTEXT).contains(&self.ciphertext.len())
    }
}

impl Parse for OnepasswordMobile {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let email = fields.text("e-mail address")?;
        parse::check_text_length(email, fields.offset(), MAX_EMAIL, "e-mail address")?;
        let value = Self {
            email: email.to_owned(),
            hkdf_salt: fields.hex_array("HKDF salt")?,
            hkdf_key: fields.hex_array("HKDF key")?,
            iterations: fields.iterations()?,
            iv: fields.hex("IV", MAX_IV)?,
            ciphertext: fields.hex("ciphertext", MAX_CIPHERTEXT)?,
            tag: fields.hex_array("authentication tag")?,
        };
        if !value.fits() {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "IV must be 12 to 16 bytes and ciphertext at least 8",
            ));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for OnepasswordMobile {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}${}${}",
            self.email,
            crate::format::hex(self.hkdf_salt),
            crate::format::hex(self.hkdf_key),
            self.iterations,
            crate::format::hex(&self.iv),
            crate::format::hex(&self.ciphertext),
            crate::format::hex(self.tag)
        )
    }
}
