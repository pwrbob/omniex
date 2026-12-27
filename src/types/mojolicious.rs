//! Mojolicious session cookies, rendered as `mojolicious=<payload>---<signature>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Signed session cookie of the Mojolicious framework.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Perl Mojolicious session cookie",
    slug = "mojolicious",
    hashcat = [16501],
)]
pub struct Mojolicious {
    /// Base64 cookie payload (signed as text)
    #[field(role = salt, encoding = ascii)]
    pub payload: String,

    /// HMAC-SHA256 signature
    #[field(role = digest, encoding = hex)]
    pub signature: [u8; 32],
}

const TAG: &str = "mojolicious=";
const SEPARATOR: &str = "---";

impl Parse for Mojolicious {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let (payload, signature) = rest.rsplit_once(SEPARATOR).ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                input.len(),
                "expected `---` before the Mojolicious signature",
            )
        })?;
        parse::decode_base64(payload, TAG.len())?;
        Ok(Self {
            payload: payload.to_owned(),
            signature: parse::decode_hex_field(
                signature,
                input.len() - signature.len(),
                "signature",
            )?,
        })
    }
}

impl Render for Mojolicious {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}{SEPARATOR}{}",
            self.payload,
            crate::format::hex(self.signature)
        )
    }
}
