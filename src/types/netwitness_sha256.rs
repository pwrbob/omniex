//! RSA NetWitness hashes, rendered as `<digest>:<salt>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// RSA Security Analytics (NetWitness) hash (salted SHA256).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "NetWitness SHA2-256",
    slug = "netwitness-sha256",
    hashcat = [20712],
)]
pub struct NetWitnessSha256 {
    /// 32-byte SHA2-256 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],

    /// Salt (at most 256 bytes)
    #[field(role = salt, encoding = base64)]
    pub salt: Vec<u8>,
}

const MAX_SALT: usize = 256;

impl Parse for NetWitnessSha256 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (digest, salt, salt_offset) = parse::split_once(input, ':', 0)?;
        let digest = parse::decode_hex_field(digest, 0, "digest")?;
        let salt = parse::decode_base64(salt, salt_offset)?;
        if salt.len() > MAX_SALT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                salt_offset,
                format!("salt must be at most {MAX_SALT} bytes"),
            ));
        }
        Ok(Self { digest, salt })
    }
}

impl Render for NetWitnessSha256 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}:{}",
            crate::format::hex(self.digest).to_uppercase(),
            crate::format::base64(&self.salt)
        )
    }
}
