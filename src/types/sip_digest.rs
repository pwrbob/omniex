//! SIP digest authentication, rendered as a `$sip$*` field sequence.

use crate::parse::FieldReader;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// SIP digest authentication response (MD5).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SIP digest authentication",
    slug = "sip-digest",
    hashcat = [11400],
    john = ["SIP"],
    modes_fn = sip_digest_modes,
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

/// hashcat joins fields in fixed buffers: the hashed method and URI, the user
/// and realm, and the nonces with the quality of protection.
fn hashcat_loads(value: &SipDigest) -> bool {
    let uri = [&value.uri_prefix, &value.uri_resource, &value.uri_suffix];
    let separators = uri.iter().filter(|part| !part.is_empty()).count();
    let request = value.method.len() + uri.iter().map(|part| part.len()).sum::<usize>();
    let nonces = match value.qop.as_str() {
        "auth" | "auth-int" => {
            value.nonce.len()
                + value.nonce_count.len()
                + value.nonce_client.len()
                + value.qop.len()
                + 37
        }
        _ => value.nonce.len() + 34,
    };
    [&value.address1, &value.address2]
        .iter()
        .all(|address| address.len() <= 512)
        && [&value.username, &value.realm]
            .iter()
            .all(|text| text.len() <= 116)
        && [&value.nonce_client, &value.nonce_count, &value.qop]
            .iter()
            .all(|text| text.len() <= 1024)
        && !value.uri_resource.is_empty()
        && !value.nonce.is_empty()
        && request + separators + 2 <= 256
        && nonces < 1024
        && value.username.len() + value.realm.len() + 2 <= 119
}

/// The fields rendered as they are; both tools split the line at `*`, and John
/// splits every line at `:` first.
fn text_fields(value: &SipDigest) -> [&str; 12] {
    [
        &value.address1,
        &value.address2,
        &value.username,
        &value.realm,
        &value.method,
        &value.uri_prefix,
        &value.uri_resource,
        &value.uri_suffix,
        &value.nonce,
        &value.nonce_client,
        &value.nonce_count,
        &value.qop,
    ]
}

fn john_loads(value: &SipDigest) -> bool {
    !text_fields(value).iter().any(|text| text.contains(':'))
        && [&value.address1, &value.address2, &value.realm]
            .iter()
            .all(|host| host.len() <= 256)
        && [
            &value.username,
            &value.nonce,
            &value.nonce_client,
            &value.nonce_count,
        ]
        .iter()
        .all(|text| text.len() <= 128)
        && value.method.len() <= 16
        && value.uri_prefix.len() + value.uri_resource.len() + value.uri_suffix.len() <= 256
        && value.qop.len() <= 8
        // John splits every line at the colon.
        && [
            &value.address1,
            &value.address2,
            &value.username,
            &value.realm,
            &value.uri_prefix,
            &value.uri_resource,
            &value.uri_suffix,
            &value.nonce,
            &value.nonce_client,
        ]
        .iter()
        .all(|text| !text.contains(':'))
}

fn sip_digest_modes(value: &SipDigest) -> Vec<Mode> {
    let mut modes = Vec::new();
    if text_fields(value).iter().any(|text| text.contains('*')) {
        return modes;
    }
    if hashcat_loads(value) {
        modes.push(Mode::Hashcat(11400));
    }
    if john_loads(value) {
        modes.extend(SipDigest::DESCRIPTOR.john_modes());
    }
    modes
}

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
