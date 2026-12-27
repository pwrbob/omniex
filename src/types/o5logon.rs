//! Oracle O5LOGON exchanges, rendered as `$o5logon$<server key>*<salt>`,
//! followed by `*<password>*<client key>` when the client's answer is known.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Oracle O5LOGON authentication exchange.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Oracle O5LOGON",
    slug = "o5logon",
    hashcat = [],
    john = ["o5logon"],
)]
pub struct O5logon {
    /// Server's encrypted session key
    #[field(role = ciphertext, encoding = hex)]
    pub server_key: [u8; 48],

    /// 10-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 10],

    /// Encrypted password (if recorded)
    #[field(role = ciphertext, encoding = hex)]
    pub password: Option<Vec<u8>>,

    /// Client's encrypted session key (if recorded)
    #[field(role = ciphertext, encoding = hex)]
    pub client_key: Option<[u8; 48]>,
}

const TAG: &str = "$o5logon$";
/// John's longest password and one block of salt.
const MAX_PASSWORD: usize = 48;

impl Parse for O5logon {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let mut value = Self {
            server_key: fields.hex_array("server session key")?,
            salt: fields.hex_array("salt")?,
            password: None,
            client_key: None,
        };
        if !fields.is_done() {
            let password = fields.hex("encrypted password", MAX_PASSWORD)?;
            if password.len() < 32 || !password.len().is_multiple_of(16) {
                return Err(fields.error(
                    ParseErrorKind::InvalidLength,
                    "encrypted password must be whole 16-byte blocks, at least two",
                ));
            }
            value.password = Some(password);
            value.client_key = Some(fields.hex_array("client session key")?);
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for O5logon {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut line = format!(
            "{TAG}{}*{}",
            crate::format::hex(self.server_key).to_uppercase(),
            crate::format::hex(self.salt).to_uppercase()
        );
        if let (Some(password), Some(client_key)) = (&self.password, &self.client_key) {
            line.push('*');
            line.push_str(&crate::format::hex(password).to_uppercase());
            line.push('*');
            line.push_str(&crate::format::hex(client_key).to_uppercase());
        }
        line
    }
}
