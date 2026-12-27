//! Kerberos 5 ticket-granting tickets with DES3, rendered as `$krb5$<user>$<realm>$<ticket>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Kerberos 5 ticket-granting ticket encrypted with DES3.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5 TGT (DES3)",
    slug = "krb5-legacy",
    hashcat = [],
    john = ["krb5"],
)]
pub struct Krb5Legacy {
    /// Kerberos username (at most 62 bytes)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Kerberos realm (at most 62 bytes)
    #[field(role = other, encoding = ascii)]
    pub realm: String,

    /// Encrypted ticket (228 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub ticket: [u8; 228],
}

const TAG: &str = "$krb5$";
const MAX_NAME: usize = 62;

fn name(fields: &mut FieldReader, field: &str) -> Result<String, ParseError> {
    let text = fields.text(field)?;
    if text.is_empty() || text.len() > MAX_NAME {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            format!("{field} must be 1 to {MAX_NAME} bytes"),
        ));
    }
    Ok(text.to_owned())
}

impl Parse for Krb5Legacy {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            username: name(&mut fields, "username")?,
            realm: name(&mut fields, "realm")?,
            ticket: fields.hex_array("ticket")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Krb5Legacy {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.username,
            self.realm,
            crate::format::hex(self.ticket)
        )
    }
}
