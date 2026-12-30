//! RedHat 389-DS LDAP PBKDF2-SHA256 hashes, rendered as
//! `{PBKDF2_SHA256}<base64>` over the iteration count, salt and digest.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// RedHat 389-DS LDAP PBKDF2-SHA256 hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "RedHat 389-DS LDAP",
    slug = "redhat-389ds",
    hashcat = [40025]
)]
pub struct Redhat389ds {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 64-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 64],

    /// 256-byte PBKDF2-SHA256 output
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 256],
}

const TAG: &str = "{PBKDF2_SHA256}";

impl Parse for Redhat389ds {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let bytes = parse::decode_base64_field::<324>(rest, TAG.len(), "389-DS payload")?;
        let length = || {
            parse::error(
                ParseErrorKind::InvalidLength,
                TAG.len(),
                "the payload must be 324 bytes",
            )
        };
        let (iterations, rest) = bytes.split_first_chunk::<4>().ok_or_else(length)?;
        let (salt, digest) = rest.split_first_chunk::<64>().ok_or_else(length)?;
        let iterations = u32::from_be_bytes(*iterations);
        if iterations == 0 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                TAG.len(),
                "the iteration count must be at least 1",
            ));
        }
        Ok(Self {
            iterations,
            salt: *salt,
            digest: digest.try_into().map_err(|_| length())?,
        })
    }
}

impl Render for Redhat389ds {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut payload = self.iterations.to_be_bytes().to_vec();
        payload.extend(self.salt);
        payload.extend(self.digest);
        format!("{TAG}{}", crate::format::base64(&payload))
    }
}
