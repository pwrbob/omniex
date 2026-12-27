//! sm3crypt hashes, rendered as
//! `$sm3$[rounds=<n>$]<salt>$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// sm3crypt hash (SM3 in the SHA-crypt scheme).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "sm3crypt",
    slug = "sm3crypt",
    hashcat = [35100],
    john = ["sm3crypt"],
)]
pub struct Sm3crypt {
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

const TAG: &str = "$sm3$";
const DIGEST_LEN: usize = 43;

impl Parse for Sm3crypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let line = parse::rounds_crypt(input, TAG, DIGEST_LEN)?;
        Ok(Self {
            rounds: line.rounds,
            salt: line.salt.to_owned(),
            digest: line.digest.to_owned(),
        })
    }
}

impl Render for Sm3crypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::rounds_crypt(TAG, self.rounds, &self.salt, &self.digest)
    }
}
