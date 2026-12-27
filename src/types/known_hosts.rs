//! Hashed host names of `known_hosts` files, rendered as `$known_hosts$|1|<salt>|<digest>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Hashed host name of an OpenSSH `known_hosts` file (HMAC-SHA1).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "known_hosts",
    slug = "known-hosts",
    hashcat = [],
    john = ["known_hosts"],
)]
pub struct KnownHosts {
    /// 20-byte salt
    #[field(role = salt, encoding = base64)]
    pub salt: [u8; 20],

    /// HMAC-SHA1 of the host name
    #[field(role = digest, encoding = base64)]
    pub digest: [u8; 20],
}

const TAG: &str = "$known_hosts$|1|";

impl Parse for KnownHosts {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '|')?;
        let salt = fields.text("salt")?;
        let salt = parse::decode_base64_field(salt, fields.offset(), "salt")?;
        let digest = fields.text("digest")?;
        let digest = parse::decode_base64_field(digest, fields.offset(), "digest")?;
        fields.finish()?;
        Ok(Self { salt, digest })
    }
}

impl Render for KnownHosts {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}|{}",
            crate::format::base64(self.salt),
            crate::format::base64(self.digest)
        )
    }
}
