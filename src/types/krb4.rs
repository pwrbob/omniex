//! Kerberos 4 ticket-granting tickets, rendered as `$af$<realm>$<ticket>`
//! for AFS and `$k4$$<ticket>` otherwise.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Start of a Kerberos 4 ticket-granting ticket.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 4",
    slug = "krb4",
    hashcat = [],
    john = ["krb4"],
)]
pub struct Krb4 {
    /// AFS realm (none for standard Kerberos keys)
    #[field(role = salt, encoding = ascii)]
    pub realm: Option<String>,

    /// First 16 bytes of the encrypted ticket
    #[field(role = ciphertext, encoding = hex)]
    pub ticket: [u8; 16],
}

const AFS_TAG: &str = "$af$";
const KERBEROS_TAG: &str = "$k4$";
const MAX_REALM: usize = 40;

impl Parse for Krb4 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let afs = input.starts_with(AFS_TAG);
        let tag = if afs { AFS_TAG } else { KERBEROS_TAG };
        let mut fields = FieldReader::new(input, tag, '$')?;
        let realm = fields.text("realm")?;
        if realm.len() > MAX_REALM || (realm.is_empty() == afs) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("realm must be 1 to {MAX_REALM} bytes, and empty after `{KERBEROS_TAG}`"),
            ));
        }
        let value = Self {
            realm: afs.then(|| realm.to_owned()),
            ticket: fields.hex_array("ticket")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Krb4 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let ticket = crate::format::hex(self.ticket);
        match &self.realm {
            Some(realm) => format!("{AFS_TAG}{realm}${ticket}"),
            None => format!("{KERBEROS_TAG}${ticket}"),
        }
    }
}
