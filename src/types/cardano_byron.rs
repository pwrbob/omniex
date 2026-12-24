//! Cardano Byron-era (Daedalus) secret keys, rendered for John as
//! `$cardano$1$<encrypted key>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Cardano Byron-era `secret.key` keys: the extended secret key, public key
/// and chain code, encrypted under a key derived from the password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Cardano Byron secret key",
    slug = "cardano-byron",
    hashcat = [],
    john = ["cardano"]
)]
pub struct CardanoByron {
    /// 128-byte encrypted secret key, public key and chain code
    #[field(role = ciphertext, encoding = hex)]
    pub encrypted_key: Vec<u8>,
}

const TAG: &str = "$cardano$1$";
/// The secret key, public key and chain code: 64 + 32 + 32 bytes.
pub const ENCRYPTED_KEY: usize = 128;

impl Parse for CardanoByron {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let encrypted_key = parse::decode_hex(rest, TAG.len())?;
        if encrypted_key.len() != ENCRYPTED_KEY {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                TAG.len(),
                "the encrypted Byron key is 128 bytes",
            ));
        }
        Ok(Self { encrypted_key })
    }
}

impl Render for CardanoByron {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}", crate::format::hex(&self.encrypted_key))
    }
}
