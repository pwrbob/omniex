//! md5crypt (`$1$`), rendered as modular crypt.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// md5crypt password hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "md5crypt",
    slug = "md5crypt",
    hashcat = [500],
    john = ["md5crypt", "md5crypt-long"],
    modes_fn = md5crypt_modes,
)]
pub struct Md5Crypt {
    /// Round count (default 0)
    #[field(role = iterations, encoding = decimal)]
    pub rounds: u32,

    /// Salt (up to 8 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 22-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

/// Only hashcat reads a round count.
pub fn md5crypt_modes(value: &Md5Crypt) -> Vec<crate::Mode> {
    let mut modes = Md5Crypt::DESCRIPTOR.all_modes.to_vec();
    modes.retain(|mode| value.rounds == 0 || matches!(mode, crate::Mode::Hashcat(_)));
    modes
}

impl Parse for Md5Crypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }

        let rest = parse::strip_prefix(input, "$1$", 0)?;

        let (rounds, rest, base) = if let Some(after_rounds) = rest.strip_prefix("rounds=") {
            let (rounds, rest, next) = parse::split_once(after_rounds, '$', 10)?;
            let rounds = parse::decimal(rounds, 10, "md5crypt round count")?;
            (rounds, rest, next)
        } else {
            (0, rest, 3)
        };

        let (salt, digest, digest_offset) = parse::split_once(rest, '$', base)?;

        if salt.len() > 8 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                "md5crypt salt must contain at most 8 characters",
            ));
        }
        if salt.contains(':') {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                base,
                "md5crypt salt must not contain `:`",
            ));
        }
        if digest.len() != 22 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                digest_offset,
                "md5crypt digest must be 22 characters",
            ));
        }
        if !digest.bytes().all(is_crypt_character) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                digest_offset,
                "md5crypt digest must use the crypt alphabet",
            ));
        }

        Ok(Self {
            rounds,
            salt: salt.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

impl Render for Md5Crypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        if self.rounds == 0 {
            format!("$1${}${}", self.salt, self.digest)
        } else {
            format!("$1$rounds={}${}${}", self.rounds, self.salt, self.digest)
        }
    }
}

fn is_crypt_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'/')
}
