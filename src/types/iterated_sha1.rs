//! Iterated salted SHA1 hashes, rendered as `$sisha1$<iterations>$<salt><digest>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Iterated salted SHA1 hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Iterated-SHA1",
    slug = "iterated-sha1",
    hashcat = [],
    john = ["Iterated-SHA1"],
)]
pub struct IteratedSha1 {
    /// Iteration count (at most 1048576)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 16 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// 20-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],
}

const TAG: &str = "$sisha1$";
const MAX_ITERATIONS: u32 = 1 << 20;
const MAX_SALT: usize = 16;

impl Parse for IteratedSha1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let iterations = fields.iterations()?;
        if iterations > MAX_ITERATIONS {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("iteration count must be at most {MAX_ITERATIONS}"),
            ));
        }
        let data = fields.hex("salt and digest", MAX_SALT + 20)?;
        let (salt, digest) = data
            .split_last_chunk()
            .ok_or_else(|| fields.error(ParseErrorKind::InvalidLength, "missing 20-byte digest"))?;
        let value = Self {
            iterations,
            salt: salt.to_vec(),
            digest: *digest,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for IteratedSha1 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}{}",
            self.iterations,
            crate::format::hex(&self.salt),
            crate::format::hex(self.digest)
        )
    }
}
