//! macOS v10.8+ PBKDF2-SHA512, rendered as `$ml$<iterations>$<salt>$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// macOS v10.8+ PBKDF2-SHA512 hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "macOS v10.8+ (PBKDF2-SHA512)",
    slug = "macos-pbkdf2-sha512",
    hashcat = [40018],
    john = ["PBKDF2-HMAC-SHA512"],
    modes_fn = macos_pbkdf2_sha512_modes,
)]
pub struct MacosPbkdf2Sha512 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Entropy (64 bytes, or the 128 that macOS stores)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

const HASHCAT_MAX_ITERATIONS: u32 = 999_999;

pub fn macos_pbkdf2_sha512_modes(value: &MacosPbkdf2Sha512) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        modes.push(crate::Mode::Hashcat(40018));
    }
    modes.extend(MacosPbkdf2Sha512::DESCRIPTOR.john_modes());
    modes
}

impl Parse for MacosPbkdf2Sha512 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }

        let rest = parse::strip_prefix(input, "$ml$", 0)?;
        let fields = parse::split_fields(rest, '$', 3)?;
        let (iterations, iterations_offset) = fields[0];
        let (salt, salt_offset) = fields[1];
        let (digest, digest_offset) = fields[2];

        let iterations = parse::iterations(iterations, 4 + iterations_offset)?;
        let salt = parse::decode_hex(salt, 4 + salt_offset)?;
        if salt.len() != 32 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                4 + salt_offset,
                "macOS salt must be 32 bytes",
            ));
        }
        let digest = parse::decode_hex(digest, 4 + digest_offset)?;
        if !matches!(digest.len(), 64 | 128) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                4 + digest_offset,
                "macOS digest must be 64 or 128 bytes",
            ));
        }

        Ok(Self {
            iterations,
            salt,
            digest,
        })
    }
}

impl Render for MacosPbkdf2Sha512 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$ml${}${}${}",
            self.iterations,
            crate::format::hex(&self.salt),
            crate::format::hex(&self.digest)
        )
    }
}
