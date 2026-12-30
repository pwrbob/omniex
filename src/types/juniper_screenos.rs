//! Juniper (NetScreen) ScreenOS hashes, rendered as `<digest>:<user>` for hashcat
//! and `<user>$<digest>` for John.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Juniper ScreenOS administrator hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Juniper ScreenOS",
    slug = "juniper-screenos",
    hashcat = [22],
    john = ["md5ns"],
    modes_fn = juniper_screenos_modes,
)]
pub struct JuniperScreenos {
    /// 30-character ScreenOS digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,

    /// User name, which is the salt (at most 32 bytes)
    #[field(role = username, encoding = ascii)]
    pub username: String,
}

const DIGEST_LEN: usize = 30;
const MAX_USERNAME: usize = 32;
/// Letters that ScreenOS puts between the parts of the digest.
const FIXED_CHARS: [(usize, u8); 6] = [
    (0, b'n'),
    (6, b'r'),
    (12, b'c'),
    (17, b's'),
    (23, b't'),
    (29, b'n'),
];

/// Each tool ends the user name at its own separator, and John splits every
/// line at `:`.
pub fn juniper_screenos_modes(value: &JuniperScreenos) -> Vec<Mode> {
    let mut modes = Vec::new();
    if !value.username.contains(':') {
        modes.push(Mode::Hashcat(22));
        if !value.username.contains('$') {
            modes.push(Mode::John("md5ns"));
        }
    }
    modes
}

impl Parse for JuniperScreenos {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (digest, digest_offset, username, username_offset) = match input.split_once(':') {
            Some((digest, username)) => (digest, 0, username, digest.len() + 1),
            None => {
                let (username, digest, digest_offset) = parse::split_once(input, '$', 0)?;
                (digest, digest_offset, username, 0)
            }
        };
        parse::check_ascii(digest, digest_offset, "ScreenOS digest")?;
        if digest.len() != DIGEST_LEN {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                digest_offset,
                "ScreenOS digest must be 30 characters",
            ));
        }
        let layout = FIXED_CHARS
            .iter()
            .all(|(index, expected)| digest.as_bytes()[*index] == *expected);
        let base64 = digest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
        if !layout || !base64 {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                digest_offset,
                "the digest does not have the ScreenOS layout",
            ));
        }
        if username.is_empty() || username.contains(':') {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                username_offset,
                "expected a user name without `:`",
            ));
        }
        parse::check_text_length(username, username_offset, MAX_USERNAME, "user name")?;
        Ok(Self {
            digest: digest.to_owned(),
            username: username.to_owned(),
        })
    }
}

impl Render for JuniperScreenos {
    fn render_value(&self, opts: &RenderOptions) -> String {
        match opts.tool {
            Tool::Hashcat => format!("{}:{}", self.digest, self.username),
            Tool::John => format!("{}${}", self.username, self.digest),
        }
    }
}
