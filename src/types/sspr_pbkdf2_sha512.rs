//! NetIQ SSPR hashes, rendered as `$pbkdf2-hmac-sha512$<iterations>.<salt>.<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// NetIQ Self Service Password Reset hash (PBKDF2-HMAC-SHA512).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "NetIQ SSPR (PBKDF2WithHmacSHA512)",
    slug = "sspr-pbkdf2-sha512",
    hashcat = [40066],
    modes_fn = sspr_pbkdf2_sha512_modes,
)]
pub struct SsprPbkdf2Sha512 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// 64-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],
}

const TAG: &str = "$pbkdf2-hmac-sha512$";

fn sspr_pbkdf2_sha512_modes(value: &SsprPbkdf2Sha512) -> Vec<Mode> {
    super::sspr::pbkdf2_modes(40066, value.iterations)
}

impl Parse for SsprPbkdf2Sha512 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '.')?;
        let value = Self {
            iterations: fields.iterations()?,
            salt: fields.hex_array("salt")?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for SsprPbkdf2Sha512 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}.{}.{}",
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(self.digest)
        )
    }
}
