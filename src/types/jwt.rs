//! JSON web tokens, rendered as `<header>.<payload>.<signature>`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::hmac::john_format;
use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// JSON web token signed with an HMAC.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "JWT (JSON Web Token)",
    slug = "jwt",
    hashcat = [16500],
    john = ["HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"],
    modes_fn = jwt_modes,
)]
pub struct Jwt {
    /// Base64url header (signed as text)
    #[field(role = other, encoding = ascii)]
    pub header: String,

    /// Base64url payload (signed as text)
    #[field(role = salt, encoding = ascii)]
    pub payload: String,

    /// HMAC (32, 48 or 64 bytes)
    #[field(role = digest, encoding = hex)]
    pub signature: Vec<u8>,
}

const MAX_SEGMENT: usize = 2047;
/// Room hashcat has for the header, the payload and the dot.
const MAX_SIGNED: usize = 4096;

/// John's HMAC formats read tokens, within their own message lengths.
fn jwt_modes(value: &Jwt) -> Vec<crate::Mode> {
    let mut modes = vec![crate::Mode::Hashcat(16500)];
    if let Some((format, max_message)) = john_format(value.signature.len())
        && value.header.len() + 1 + value.payload.len() <= max_message
    {
        modes.push(crate::Mode::John(format));
    }
    modes
}

fn segment(fields: &mut FieldReader, name: &str) -> Result<String, ParseError> {
    let text = fields.text(name)?;
    parse::check_text_length(text, fields.offset(), MAX_SEGMENT, name)?;
    parse::decode_base64url(text, fields.offset())?;
    Ok(text.to_owned())
}

impl Parse for Jwt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, "", '.')?;
        let header = segment(&mut fields, "header")?;
        let payload = segment(&mut fields, "payload")?;
        if header.len() + payload.len() + 1 > MAX_SIGNED {
            return Err(fields.error(ParseErrorKind::InvalidLength, "token is too long"));
        }
        let signature = fields.text("signature")?;
        let signature = parse::decode_base64url(signature, fields.offset())?;
        if !matches!(signature.len(), 32 | 48 | 64) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "signature must be 32, 48 or 64 bytes",
            ));
        }
        fields.finish()?;
        Ok(Self {
            header,
            payload,
            signature,
        })
    }
}

impl Render for Jwt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}.{}.{}",
            self.header,
            self.payload,
            URL_SAFE_NO_PAD.encode(&self.signature)
        )
    }
}
