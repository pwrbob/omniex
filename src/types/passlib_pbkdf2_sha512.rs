//! Python passlib PBKDF2 hashes, rendered as `$pbkdf2-sha512$<iterations>$<salt>$<digest>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Python passlib PBKDF2-HMAC-SHA512 hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Python passlib pbkdf2-sha512",
    slug = "passlib-pbkdf2-sha512",
    hashcat = [40042],
)]
pub struct PasslibPbkdf2Sha512 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 192 bytes)
    #[field(role = salt, encoding = base64)]
    pub salt: Vec<u8>,

    /// 64-byte digest
    #[field(role = digest, encoding = base64)]
    pub digest: [u8; 64],
}

const TAG: &str = "$pbkdf2-sha512$";
/// hashcat reads at most 256 characters of salt.
const MAX_SALT_LEN: usize = 256;

impl Parse for PasslibPbkdf2Sha512 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let iterations = fields.iterations()?;
        let salt = fields.text("salt")?;
        parse::check_text_length(salt, fields.offset(), MAX_SALT_LEN, "salt")?;
        let salt = parse::decode_adapted_base64(salt, fields.offset())?;
        let digest = fields.text("digest")?;
        let digest = parse::decode_adapted_base64(digest, fields.offset())?
            .try_into()
            .map_err(|_| {
                fields.error(ParseErrorKind::InvalidLength, "digest has the wrong length")
            })?;
        fields.finish()?;
        Ok(Self {
            iterations,
            salt,
            digest,
        })
    }
}

impl Render for PasslibPbkdf2Sha512 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.iterations,
            crate::format::adapted_base64(&self.salt),
            crate::format::adapted_base64(self.digest)
        )
    }
}
