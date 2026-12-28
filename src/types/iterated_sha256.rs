//! Iterated salted SHA256 hashes, rendered as
//! `$sisha256$<iterations>$<salt><digest>`, or as the bare `<digest><salt>`
//! that Cisco ISE stores for 129 iterations and a 32-byte salt.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Iterated salted SHA256 hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "Iterated-SHA256", slug = "iterated-sha256", hashcat = [], john = ["Iterated-SHA256"])]
pub struct IteratedSha256 {
    /// Iteration count (at most 1048576)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 64 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// 32-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],
}

const TAG: &str = "$sisha256$";
const MAX_ITERATIONS: u32 = 1 << 20;
const MAX_SALT: usize = 64;
const DIGEST: usize = 32;
const BARE_ITERATIONS: u32 = 129;
const BARE_SALT: usize = 32;

impl Parse for IteratedSha256 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if !input.starts_with('$') {
            let mut fields = FieldReader::new(input, "", '$')?;
            let data: [u8; DIGEST + BARE_SALT] = fields.hex_array("digest and salt")?;
            fields.finish()?;
            let (digest, salt) = data.split_first_chunk().expect("32-byte digest");
            return Ok(Self {
                iterations: BARE_ITERATIONS,
                salt: salt.to_vec(),
                digest: *digest,
            });
        }
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let iterations = fields.iterations()?;
        if iterations > MAX_ITERATIONS {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("iteration count must be at most {MAX_ITERATIONS}"),
            ));
        }
        let data = fields.hex("salt and digest", MAX_SALT + DIGEST)?;
        let (salt, digest) = data
            .split_last_chunk()
            .ok_or_else(|| fields.error(ParseErrorKind::InvalidLength, "missing 32-byte digest"))?;
        let value = Self {
            iterations,
            salt: salt.to_vec(),
            digest: *digest,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for IteratedSha256 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let salt = crate::format::hex(&self.salt);
        let digest = crate::format::hex(self.digest);
        if self.iterations == BARE_ITERATIONS && self.salt.len() == BARE_SALT {
            return format!("{digest}{salt}");
        }
        format!("{TAG}{}${salt}{digest}", self.iterations)
    }
}
