//! Bitwarden local vault keys, rendered for John as
//! `$bitwarden$0*5000*<email>*<IV>*<encrypted key>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Bitwarden's encrypted symmetric key as clients stored it: AES-256-CBC
/// under PBKDF2-SHA256 of the password, salted with the account e-mail
/// address, over 5000 iterations.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Bitwarden encrypted key",
    slug = "bitwarden-encrypted-key",
    hashcat = [],
    john = ["Bitwarden"]
)]
pub struct BitwardenEncryptedKey {
    /// Account e-mail address (at most 127 bytes)
    #[field(role = salt, encoding = ascii)]
    pub email: String,

    /// 16-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// 80-byte encrypted symmetric key
    #[field(role = ciphertext, encoding = hex)]
    pub encrypted_key: [u8; 80],
}

/// John reads version 0 with 5000 iterations only.
const TAG: &str = "$bitwarden$0*5000*";
const MAX_EMAIL: usize = 127;

fn lower_hex(text: &str, offset: usize) -> Result<(), ParseError> {
    match text
        .bytes()
        .position(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(index) => Err(parse::error(
            ParseErrorKind::InvalidHex,
            offset + index,
            "John's Bitwarden fields are lower-case hex",
        )),
        None => Ok(()),
    }
}

impl Parse for BitwardenEncryptedKey {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let fields = parse::split_fields(rest, '*', 3)?;
        let field = |index: usize| (fields[index].0, TAG.len() + fields[index].1);
        let (email, email_offset) = field(0);
        if email.is_empty() || email.len() > MAX_EMAIL {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                email_offset,
                "the Bitwarden e-mail salt is 1 to 127 bytes",
            ));
        }
        let (iv, iv_offset) = field(1);
        let (key, key_offset) = field(2);
        lower_hex(iv, iv_offset)?;
        lower_hex(key, key_offset)?;
        Ok(Self {
            email: email.to_owned(),
            iv: parse::decode_hex_field::<16>(iv, iv_offset, "IV")?,
            encrypted_key: parse::decode_hex_field::<80>(key, key_offset, "encrypted key")?,
        })
    }
}

impl Render for BitwardenEncryptedKey {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}",
            self.email,
            crate::format::hex(self.iv),
            crate::format::hex(self.encrypted_key)
        )
    }
}
