//! RACF DES passphrase hashes, rendered as `<user>*<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// RACF DES passphrase hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "RACF DES Passphrase",
    slug = "racf-passphrase",
    hashcat = [37400]
)]
pub struct RacfPassphrase {
    /// RACF user name (1 to 8 characters)
    #[field(role = username, encoding = ascii)]
    pub user: String,

    /// Digest, one byte for each of the 9 to 100 characters
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

/// The lengths that hashcat 37400 reads.
const MAX_USER: usize = 8;
const DIGEST_BYTES: std::ops::RangeInclusive<usize> = 9..=100;

impl Parse for RacfPassphrase {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (user, digest, digest_offset) = parse::split_once(input, '*', 0)?;
        if !(1..=MAX_USER).contains(&user.len()) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "the RACF user must be 1 to 8 characters",
            ));
        }
        let digest = parse::decode_hex(digest, digest_offset)?;
        if !DIGEST_BYTES.contains(&digest.len()) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                digest_offset,
                "the RACF passphrase digest must be 9 to 100 bytes",
            ));
        }
        Ok(Self {
            user: user.to_owned(),
            digest,
        })
    }
}

impl Render for RacfPassphrase {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{}*{}",
            self.user,
            crate::format::hex(&self.digest).to_uppercase()
        )
    }
}
