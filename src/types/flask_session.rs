//! Flask session cookies, rendered as `<payload>.<timestamp>.<signature>`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Signed session cookie of the Flask framework.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Flask Session Cookie",
    slug = "flask-session",
    hashcat = [40056],
)]
pub struct FlaskSession {
    /// Base64url payload (signed as text, at most 120 characters)
    #[field(role = salt, encoding = ascii)]
    pub payload: String,

    /// Base64url timestamp (signed as text)
    #[field(role = salt, encoding = ascii)]
    pub timestamp: String,

    /// HMAC-SHA1 signature
    #[field(role = digest, encoding = hex)]
    pub signature: [u8; 20],
}

const MAX_PAYLOAD: usize = 120;
const MAX_TIMESTAMP: usize = 6;

impl Parse for FlaskSession {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, "", '.')?;
        let payload = fields.text("payload")?;
        parse::check_text_length(payload, fields.offset(), MAX_PAYLOAD, "payload")?;
        if !payload.is_empty() {
            parse::decode_base64url(payload, fields.offset())?;
        }
        let timestamp = fields.text("timestamp")?;
        parse::check_text_length(timestamp, fields.offset(), MAX_TIMESTAMP, "timestamp")?;
        parse::decode_base64url(timestamp, fields.offset())?;
        let signature = fields.text("signature")?;
        let signature = parse::decode_base64url(signature, fields.offset())?
            .try_into()
            .map_err(|_| {
                fields.error(ParseErrorKind::InvalidLength, "signature must be 20 bytes")
            })?;
        fields.finish()?;
        Ok(Self {
            payload: payload.to_owned(),
            timestamp: timestamp.to_owned(),
            signature,
        })
    }
}

impl Render for FlaskSession {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}.{}.{}",
            self.payload,
            self.timestamp,
            URL_SAFE_NO_PAD.encode(self.signature)
        )
    }
}
