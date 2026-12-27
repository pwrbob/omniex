//! descrypt hashes, rendered as `<salt><digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Traditional DES crypt(3) hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "descrypt",
    slug = "descrypt",
    hashcat = [1500],
    john = ["descrypt", "crypt"],
)]
pub struct DesCrypt {
    /// 2-character salt
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 11-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const SALT_LEN: usize = 2;
const LEN: usize = 13;

impl Parse for DesCrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        parse::check_crypt64(input, 0, LEN, "descrypt hash")?;
        let (salt, digest) = input.split_at(SALT_LEN);
        Ok(Self {
            salt: salt.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

impl Render for DesCrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{}{}", self.salt, self.digest)
    }
}
