//! NetIQ SSPR hashes, rendered as `$pbkdf2-hmac-sha1$<iterations>$<salt>$<digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// NetIQ Self Service Password Reset hash (PBKDF2-HMAC-SHA1).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "NetIQ SSPR (PBKDF2WithHmacSHA1)",
    slug = "sspr-pbkdf2-sha1",
    hashcat = [40064],
    modes_fn = sspr_pbkdf2_sha1_modes,
)]
pub struct SsprPbkdf2Sha1 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// 20-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],
}

const TAG: &str = "$pbkdf2-hmac-sha1$";

fn sspr_pbkdf2_sha1_modes(value: &SsprPbkdf2Sha1) -> Vec<Mode> {
    super::sspr::pbkdf2_modes(40064, value.iterations)
}

impl Parse for SsprPbkdf2Sha1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            iterations: fields.iterations()?,
            salt: fields.hex_array("salt")?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for SsprPbkdf2Sha1 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(self.digest)
        )
    }
}
