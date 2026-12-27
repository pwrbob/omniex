//! HTTP digest access authentication (MD5) responses, rendered as
//! `$response$<digest>$<user>$<realm>$<method>$<uri>$<nonce>`, followed by
//! `$<nonce count>$<client nonce>$<qop>` when a quality of protection is used.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// HTTP digest access authentication response.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "HTTP digest access authentication (MD5)",
    slug = "hdaa",
    hashcat = [],
    john = ["hdaa"],
)]
pub struct Hdaa {
    /// Response digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],

    /// User name
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Authentication realm
    #[field(role = other, encoding = ascii)]
    pub realm: String,

    /// Request method
    #[field(role = other, encoding = ascii)]
    pub method: String,

    /// Request URI
    #[field(role = other, encoding = ascii)]
    pub uri: String,

    /// Server nonce
    #[field(role = salt, encoding = ascii)]
    pub nonce: String,

    /// Nonce count (only with a quality of protection)
    #[field(role = other, encoding = ascii)]
    pub nonce_count: Option<String>,

    /// Client nonce (only with a quality of protection)
    #[field(role = salt, encoding = ascii)]
    pub client_nonce: Option<String>,

    /// Quality of protection (e.g. `auth`)
    #[field(role = other, encoding = ascii)]
    pub qop: Option<String>,
}

const TAG: &str = "$response$";
const MAX_LINE: usize = 8192;
/// Room John leaves for the user and realm, and for the nonces and digests.
const MAX_BLOCK: usize = 479;

impl Parse for Hdaa {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        if input.len() > MAX_LINE {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("the line must be at most {MAX_LINE} bytes"),
            ));
        }
        let digest = fields.hex_array("digest")?;
        let username = fields.text("user name")?.to_owned();
        let realm = fields.text("realm")?.to_owned();
        if username.len() + realm.len() + 2 > MAX_BLOCK {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "user name and realm are too long",
            ));
        }
        let method = fields.text("request method")?.to_owned();
        let uri = fields.text("request URI")?.to_owned();
        let nonce = fields.text("nonce")?.to_owned();
        let mut value = Self {
            digest,
            username,
            realm,
            method,
            uri,
            nonce,
            nonce_count: None,
            client_nonce: None,
            qop: None,
        };
        if !fields.is_done() {
            let nonce_count = fields.text("nonce count")?.to_owned();
            // Lines without a quality of protection may end in a separator.
            if !(nonce_count.is_empty() && fields.is_done()) {
                value.nonce_count = Some(nonce_count);
                value.client_nonce = Some(fields.text("client nonce")?.to_owned());
                value.qop = Some(fields.text("quality of protection")?.to_owned());
            }
        }
        let block = [&value.nonce_count, &value.client_nonce, &value.qop]
            .into_iter()
            .flatten()
            .map(|text| text.len() + 1)
            .sum::<usize>()
            + value.nonce.len()
            + 34;
        if block > MAX_BLOCK {
            return Err(fields.error(ParseErrorKind::InvalidLength, "nonces are too long"));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Hdaa {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut line = format!(
            "{TAG}{}${}${}${}${}${}",
            crate::format::hex(self.digest),
            self.username,
            self.realm,
            self.method,
            self.uri,
            self.nonce
        );
        if let (Some(count), Some(client), Some(qop)) =
            (&self.nonce_count, &self.client_nonce, &self.qop)
        {
            line.push_str(&format!("${count}${client}${qop}"));
        }
        line
    }
}
