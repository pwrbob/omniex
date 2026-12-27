//! IPMI 2.0 RAKP exchanges, rendered as `$rakp$<session data>$<digest>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// IPMI 2.0 RAKP key exchange HMAC.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "RAKP",
    slug = "rakp",
    hashcat = [],
    john = ["RAKP-MD5", "RAKP-SHA1", "RAKP-SHA256"],
    modes_fn = rakp_modes,
)]
pub struct Rakp {
    /// Session IDs, random numbers, GUID, privilege and user (56 to 119 bytes)
    #[field(role = salt, encoding = hex)]
    pub session: Vec<u8>,

    /// HMAC (16 bytes for MD5, 20 for SHA1, 32 for SHA256)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

const TAG: &str = "$rakp$";
const MIN_SESSION: usize = 56;
const MAX_SESSION: usize = 119;

fn rakp_modes(value: &Rakp) -> Vec<Mode> {
    let label = match value.digest.len() {
        16 => "RAKP-MD5",
        20 => "RAKP-SHA1",
        _ => "RAKP-SHA256",
    };
    vec![Mode::John(label)]
}

impl Parse for Rakp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let session = fields.hex("session data", MAX_SESSION)?;
        if session.len() < MIN_SESSION {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("session data must be at least {MIN_SESSION} bytes"),
            ));
        }
        let digest = fields.hex("digest", 32)?;
        if !matches!(digest.len(), 16 | 20 | 32) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "digest must be 16, 20 or 32 bytes",
            ));
        }
        fields.finish()?;
        Ok(Self { session, digest })
    }
}

impl Render for Rakp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(&self.session),
            crate::format::hex(&self.digest)
        )
    }
}
