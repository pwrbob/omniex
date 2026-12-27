//! SASL DIGEST-MD5 responses, rendered as a `$sasl$DIGEST-MD5$` line for
//! hashcat and a `$DIGEST-MD5$` line for John.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// SASL DIGEST-MD5 response.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SASL DIGEST-MD5",
    slug = "sasl-digest-md5",
    hashcat = [37600],
    john = ["dmd5"],
    modes_fn = sasl_digest_md5_modes,
)]
pub struct SaslDigestMd5 {
    /// Authentication realm (may be empty)
    #[field(role = other, encoding = ascii)]
    pub realm: String,

    /// User name
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Server nonce
    #[field(role = salt, encoding = ascii)]
    pub nonce: String,

    /// Client nonce
    #[field(role = salt, encoding = ascii)]
    pub client_nonce: String,

    /// Nonce count (hex)
    #[field(role = other, encoding = ascii)]
    pub nonce_count: String,

    /// Quality of protection (`auth`/`auth-int`/`auth-conf`)
    #[field(role = other, encoding = ascii)]
    pub qop: String,

    /// Digest URI (`service/host`)
    #[field(role = other, encoding = ascii)]
    pub digest_uri: String,

    /// Authorization identity (unknown in hashcat's form)
    #[field(role = other, encoding = ascii)]
    pub authorization_id: Option<String>,

    /// Response digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const HASHCAT_TAG: &str = "$sasl$DIGEST-MD5$";
const JOHN_TAG: &str = "$DIGEST-MD5$";
const HASHCAT_MAX_BLOCK: usize = 255;
const JOHN_MAX_LINE: usize = 496;
const JOHN_MAX_NONCES: usize = 123;

fn sasl_digest_md5_modes(value: &SaslDigestMd5) -> Vec<Mode> {
    let mut modes = Vec::new();
    let nonces = value.nonce.len() + value.client_nonce.len() + 2;
    // hashcat hashes neither an authorization identity nor the empty body
    // digest that `auth-int` and `auth-conf` add.
    if value.qop == "auth"
        && value.authorization_id.is_none()
        && [
            &value.realm,
            &value.username,
            &value.nonce,
            &value.client_nonce,
        ]
        .iter()
        .all(|text| text.len() <= 128)
        && value.realm.len() + value.username.len() + 2 <= HASHCAT_MAX_BLOCK
        && nonces <= HASHCAT_MAX_BLOCK
        && "AUTHENTICATE:".len() + value.digest_uri.len() <= HASHCAT_MAX_BLOCK
        && nonces + value.nonce_count.len() + value.qop.len() + 35 <= HASHCAT_MAX_BLOCK
    {
        modes.push(Mode::Hashcat(37600));
    }
    let authorization = value
        .authorization_id
        .as_ref()
        .map_or(0, |identity| identity.len() + 1);
    if value.username.len() < 64
        && value.realm.len() < 64
        && value.nonce.len() < 64
        && value.digest_uri.len() < 124
        && value.client_nonce.len() <= 32
        && value.nonce_count.len() < 9
        && authorization <= 33
        && nonces + authorization <= JOHN_MAX_NONCES
        && value.john().len() <= JOHN_MAX_LINE
    {
        modes.extend(SaslDigestMd5::DESCRIPTOR.john_modes());
    }
    modes
}

impl SaslDigestMd5 {
    fn john(&self) -> String {
        let authorization = match &self.authorization_id {
            Some(identity) => format!("{identity}$"),
            None => String::new(),
        };
        format!(
            "{JOHN_TAG}{}${}${}${}${}${}${}${authorization}{}",
            self.username,
            self.realm,
            self.nonce,
            self.digest_uri,
            self.client_nonce,
            self.nonce_count,
            self.qop,
            crate::format::hex(self.digest)
        )
    }
}

fn text(fields: &mut FieldReader, name: &str) -> Result<String, ParseError> {
    let value = fields.text(name)?;
    if value.is_empty() {
        return Err(fields.error(ParseErrorKind::InvalidLength, format!("{name} is empty")));
    }
    Ok(value.to_owned())
}

fn nonce_count(fields: &mut FieldReader) -> Result<String, ParseError> {
    let value = text(fields, "nonce count")?;
    if value.len() > 16 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(fields.error(
            ParseErrorKind::InvalidHex,
            "nonce count must be at most 16 hexadecimal digits",
        ));
    }
    Ok(value)
}

fn qop(fields: &mut FieldReader) -> Result<String, ParseError> {
    let value = text(fields, "quality of protection")?;
    if !matches!(value.as_str(), "auth" | "auth-int" | "auth-conf") {
        return Err(fields.error(
            ParseErrorKind::InvalidCharacter,
            "quality of protection must be `auth`, `auth-int` or `auth-conf`",
        ));
    }
    Ok(value)
}

impl Parse for SaslDigestMd5 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.starts_with(JOHN_TAG) {
            let mut fields = FieldReader::new(input, JOHN_TAG, '$')?;
            let username = fields.text("user name")?.to_owned();
            let realm = fields.text("realm")?.to_owned();
            let nonce = text(&mut fields, "nonce")?;
            let digest_uri = text(&mut fields, "digest URI")?;
            let client_nonce = text(&mut fields, "client nonce")?;
            let nonce_count = nonce_count(&mut fields)?;
            let qop = qop(&mut fields)?;
            let authorization_id = match input.matches('$').count() {
                10 => Some(text(&mut fields, "authorization identity")?),
                _ => None,
            };
            let digest = fields.hex_array("digest")?;
            fields.finish()?;
            return Ok(Self {
                realm,
                username,
                nonce,
                client_nonce,
                nonce_count,
                qop,
                digest_uri,
                authorization_id,
                digest,
            });
        }

        let mut fields = FieldReader::new(input, HASHCAT_TAG, '$')?;
        let value = Self {
            realm: fields.text("realm")?.to_owned(),
            username: text(&mut fields, "user name")?,
            nonce: text(&mut fields, "nonce")?,
            client_nonce: text(&mut fields, "client nonce")?,
            nonce_count: nonce_count(&mut fields)?,
            qop: qop(&mut fields)?,
            digest_uri: text(&mut fields, "digest URI")?,
            authorization_id: None,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for SaslDigestMd5 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        match opts.tool {
            Tool::John => self.john(),
            _ => format!(
                "{HASHCAT_TAG}{}${}${}${}${}${}${}${}",
                self.realm,
                self.username,
                self.nonce,
                self.client_nonce,
                self.nonce_count,
                self.qop,
                self.digest_uri,
                crate::format::hex(self.digest)
            ),
        }
    }
}
