//! gost12256crypt hashes, rendered as
//! `$gost12256hash$[rounds=<n>$]<salt>$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// gost12256crypt hash (256-bit Streebog in the SHA-crypt scheme).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "streebog256crypt",
    slug = "streebog256crypt",
    hashcat = [],
    john = ["streebog256crypt"],
)]
pub struct Streebog256crypt {
    /// Round count (default 5000)
    #[field(role = iterations, encoding = decimal)]
    pub rounds: Option<u32>,

    /// Salt (at most 16 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 43-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const TAG: &str = "$gost12256hash$";
const MAX_SALT: usize = 16;
const DIGEST_LEN: usize = 43;

impl Parse for Streebog256crypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let line = parse::rounds_crypt(input, TAG, MAX_SALT, DIGEST_LEN)?;
        Ok(Self {
            rounds: line.rounds,
            salt: line.salt.to_owned(),
            digest: line.digest.to_owned(),
        })
    }
}

impl Render for Streebog256crypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::rounds_crypt(TAG, self.rounds, &self.salt, &self.digest)
    }
}
