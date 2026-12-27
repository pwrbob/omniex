//! SIP digest authentication, rendered as a `$sip$*` field sequence.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// SIP digest authentication response (MD5).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SIP digest authentication",
    slug = "sip-digest",
    hashcat = [11400],
    john = ["SIP"],
)]
pub struct SipDigest {
    /// First address in the capture (not hashed)
    #[field(role = other, encoding = ascii)]
    pub address1: String,

    /// Second address in the capture (not hashed)
    #[field(role = other, encoding = ascii)]
    pub address2: String,

    /// User name
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Authentication realm
    #[field(role = other, encoding = ascii)]
    pub realm: String,

    /// Request method
    #[field(role = other, encoding = ascii)]
    pub method: String,

    /// URI scheme (e.g. `sip`)
    #[field(role = other, encoding = ascii)]
    pub uri_prefix: String,

    /// URI resource
    #[field(role = salt, encoding = ascii)]
    pub uri_resource: String,

    /// URI port or parameters
    #[field(role = other, encoding = ascii)]
    pub uri_suffix: String,

    /// Server nonce
    #[field(role = salt, encoding = ascii)]
    pub nonce: String,

    /// Client nonce (may be empty)
    #[field(role = salt, encoding = ascii)]
    pub nonce_client: String,

    /// Nonce count (may be empty)
    #[field(role = other, encoding = ascii)]
    pub nonce_count: String,

    /// Quality of protection (may be empty)
    #[field(role = other, encoding = ascii)]
    pub qop: String,

    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$sip$*";
/// The only algorithm the tools read.
const ALGORITHM: &str = "MD5";

impl Parse for SipDigest {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let mut text = |name: &str| fields.text(name).map(str::to_owned);
        let mut value = Self {
            address1: text("first address")?,
            address2: text("second address")?,
            username: text("user name")?,
            realm: text("realm")?,
            method: text("method")?,
            uri_prefix: text("URI scheme")?,
            uri_resource: text("URI resource")?,
            uri_suffix: text("URI suffix")?,
            nonce: text("nonce")?,
            nonce_client: text("client nonce")?,
            nonce_count: text("nonce count")?,
            qop: text("quality of protection")?,
            digest: [0; 16],
        };
        fields.expect(ALGORITHM, "algorithm")?;
        value.digest = fields.hex_array("digest")?;
        fields.finish()?;
        Ok(value)
    }
}

impl Render for SipDigest {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let fields = [
            &self.address1,
            &self.address2,
            &self.username,
            &self.realm,
            &self.method,
            &self.uri_prefix,
            &self.uri_resource,
            &self.uri_suffix,
            &self.nonce,
            &self.nonce_client,
            &self.nonce_count,
            &self.qop,
        ];
        let mut line = TAG.to_owned();
        for field in fields {
            line.push_str(field);
            line.push('*');
        }
        format!("{line}{ALGORITHM}*{}", crate::format::hex(self.digest))
    }
}
