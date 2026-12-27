//! Oracle O3LOGON exchanges, rendered as `$o3logon$<user>$<session key>$<password>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Oracle O3LOGON authentication exchange.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Oracle O3LOGON",
    slug = "o3logon",
    hashcat = [],
    john = ["o3logon"],
)]
pub struct O3logon {
    /// User name (at most 30 characters)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Encrypted session key
    #[field(role = ciphertext, encoding = hex)]
    pub session_key: [u8; 16],

    /// Encrypted password (at most 40 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub password: Vec<u8>,
}

const TAG: &str = "$o3logon$";
const MAX_USERNAME: usize = 30;
const MAX_PASSWORD: usize = 40;

/// Checks a user name, which John holds as 30 UTF-16 units.
fn username(fields: &mut FieldReader) -> Result<String, ParseError> {
    let name = fields.text("user name")?;
    if name.encode_utf16().count() > MAX_USERNAME {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            format!("user name must be at most {MAX_USERNAME} characters"),
        ));
    }
    Ok(name.to_owned())
}

/// Reads an encrypted password of whole 8-byte blocks.
fn password(fields: &mut FieldReader) -> Result<Vec<u8>, ParseError> {
    let password = fields.hex("encrypted password", MAX_PASSWORD)?;
    if password.is_empty() || !password.len().is_multiple_of(8) {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            "encrypted password must be whole 8-byte blocks",
        ));
    }
    Ok(password)
}

impl Parse for O3logon {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            username: username(&mut fields)?,
            session_key: fields.hex_array("session key")?,
            password: password(&mut fields)?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for O3logon {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.username,
            crate::format::hex(self.session_key).to_uppercase(),
            crate::format::hex(&self.password).to_uppercase()
        )
    }
}
