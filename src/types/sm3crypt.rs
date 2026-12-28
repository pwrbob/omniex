//! sm3crypt hashes, rendered as
//! `$sm3$[rounds=<n>$]<salt>$<digest>`.

use crate::parse;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// sm3crypt hash (SM3 in the SHA-crypt scheme).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "sm3crypt",
    slug = "sm3crypt",
    hashcat = [35100],
    john = ["sm3crypt"],
    modes_fn = sm3crypt_modes,
)]
pub struct Sm3crypt {
    /// Round count (default 5000)
    #[field(role = iterations, encoding = decimal)]
    pub rounds: Option<u32>,

    /// Salt (at most 20 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 43-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const TAG: &str = "$sm3$";
const MAX_SALT: usize = 20;
/// John hashes only this much of a longer salt.
const JOHN_MAX_SALT: usize = 16;
const DIGEST_LEN: usize = 43;

fn sm3crypt_modes(value: &Sm3crypt) -> Vec<Mode> {
    let mut modes = vec![Mode::Hashcat(35100)];
    if value.salt.len() <= JOHN_MAX_SALT {
        modes.extend(Sm3crypt::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Sm3crypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let line = parse::rounds_crypt(input, TAG, MAX_SALT, DIGEST_LEN)?;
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
