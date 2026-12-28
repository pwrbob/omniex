//! BLAKE2b with one salt, rendered as `$BLAKE2$<digest>:<salt>`.

use super::blake2b::{TAG, digest};
use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// BLAKE2b with one salt.
///
/// The digest length tells BLAKE2b-256 and BLAKE2b-512 apart.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Salted BLAKE2b",
    slug = "salted-blake2b",
    hashcat = [610, 620, 34810, 34820],
    modes_fn = salted_blake2b_modes,
)]
pub struct SaltedBlake2b {
    /// Digest, 32 or 64 bytes
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,

    /// Salt
    #[field(role = salt, encoding = ascii)]
    pub salt: String,
}

const MAX_SALT: usize = 256;

/// Selects the modes by digest length.
pub fn salted_blake2b_modes(value: &SaltedBlake2b) -> Vec<Mode> {
    if value.salt.len() > MAX_SALT {
        return Vec::new();
    }
    match value.digest.len() {
        32 => vec![Mode::Hashcat(34810), Mode::Hashcat(34820)],
        64 => vec![Mode::Hashcat(610), Mode::Hashcat(620)],
        _ => Vec::new(),
    }
}

impl Parse for SaltedBlake2b {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let (text, salt, salt_offset) = parse::split_once(rest, ':', TAG.len())?;
        if let Some(offset) = salt.find(':') {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                salt_offset + offset,
                "salt must not contain `:`",
            ));
        }
        Ok(Self {
            digest: digest(text, TAG.len())?,
            salt: salt.to_owned(),
        })
    }
}

impl Render for SaltedBlake2b {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}:{}", crate::format::hex(&self.digest), self.salt)
    }
}
