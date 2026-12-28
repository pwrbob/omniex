//! NetIQ SSPR hashes, rendered as `$pbkdf2-sha256$<iterations>$<salt>$<digest>`.

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// NetIQ Self Service Password Reset hash (PBKDF2-HMAC-SHA256).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "NetIQ SSPR (PBKDF2WithHmacSHA256)",
    slug = "sspr-pbkdf2-sha256",
    hashcat = [40065],
    modes_fn = sspr_pbkdf2_sha256_modes,
)]
pub struct SsprPbkdf2Sha256 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 32-byte salt
    #[field(role = salt, encoding = base64)]
    pub salt: [u8; 32],

    /// 32-byte digest
    #[field(role = digest, encoding = base64)]
    pub digest: [u8; 32],
}

const TAG: &str = "$pbkdf2-sha256$";
/// 32 bytes in base64 without padding.
const TEXT_LEN: usize = 43;

fn value(fields: &mut FieldReader, name: &str) -> Result<[u8; 32], ParseError> {
    let text = fields.text(name)?;
    if text.len() != TEXT_LEN {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            format!("{name} must be {TEXT_LEN} base64 characters"),
        ));
    }
    parse::decode_base64_field(text, fields.offset(), name)
}

fn sspr_pbkdf2_sha256_modes(value: &SsprPbkdf2Sha256) -> Vec<Mode> {
    super::sspr::pbkdf2_modes(40065, value.iterations)
}

impl Parse for SsprPbkdf2Sha256 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            iterations: fields.iterations()?,
            salt: value(&mut fields, "salt")?,
            digest: value(&mut fields, "digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for SsprPbkdf2Sha256 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.iterations,
            crate::format::base64_no_pad(self.salt),
            crate::format::base64_no_pad(self.digest)
        )
    }
}
