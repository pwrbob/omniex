//! KDE KWallet files, rendered as `$kwallet$<length>$<ciphertext>`, followed by
//! `$1$<salt length>$<salt>$<iterations>` for wallets of KWallet 4.13 and later.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// KDE KWallet file (Blowfish).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "KWallet",
    slug = "kwallet",
    hashcat = [36400, 36410],
    john = ["kwallet"],
    modes_fn = kwallet_modes,
)]
pub struct Kwallet {
    /// Size of the whole ciphertext in bytes
    #[field(role = other, encoding = decimal)]
    pub length: u32,

    /// Ciphertext, or its first 64 or 65 bytes
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,

    /// Salt (KWallet 4.13 and later, at most 256 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Option<Vec<u8>>,

    /// PBKDF2-HMAC-SHA512 iterations (KWallet 4.13 and later)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: Option<u32>,
}

const TAG: &str = "$kwallet$";
const MAX_LENGTH: u32 = 0x100_0000;
const MAX_SALT: usize = 256;
/// Bytes hashcat and John need; John marks a shortened text with one more.
const KEPT: usize = 64;
const JOHN_KEPT: usize = 65;

fn kwallet_modes(value: &Kwallet) -> Vec<Mode> {
    let mut modes = vec![match value.salt {
        Some(_) => Mode::Hashcat(36400),
        None => Mode::Hashcat(36410),
    }];
    if value.ciphertext.len() != KEPT || value.length as usize == KEPT {
        modes.extend(Kwallet::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Kwallet {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let length = fields.decimal_max("ciphertext length", MAX_LENGTH)?;
        if length < KEPT as u32 || !length.is_multiple_of(8) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "ciphertext length must be whole 8-byte blocks, at least 64 bytes",
            ));
        }
        let ciphertext = fields.hex("ciphertext", length as usize)?;
        if ![length as usize, KEPT, JOHN_KEPT].contains(&ciphertext.len()) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "ciphertext must be whole, or its first 64 or 65 bytes",
            ));
        }
        let mut value = Self {
            length,
            ciphertext,
            salt: None,
            iterations: None,
        };
        if !fields.is_done() {
            fields.expect("1", "minor version")?;
            let salt = fields.sized_hex("salt", MAX_SALT)?;
            if salt.is_empty() {
                return Err(fields.error(ParseErrorKind::InvalidLength, "salt is empty"));
            }
            value.salt = Some(salt);
            value.iterations = Some(fields.iterations()?);
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Kwallet {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut line = format!(
            "{TAG}{}${}",
            self.length,
            crate::format::hex(&self.ciphertext)
        );
        if let (Some(salt), Some(iterations)) = (&self.salt, self.iterations) {
            line.push_str(&format!(
                "$1${}${}${iterations}",
                salt.len(),
                crate::format::hex(salt)
            ));
        }
        line
    }
}
