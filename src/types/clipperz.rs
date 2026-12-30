//! Clipperz SRP verifiers, rendered as `$clipperz$<verifier>$<salt>*<user>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Clipperz SRP verifier.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Clipperz",
    slug = "clipperz",
    hashcat = [],
    john = ["Clipperz"],
    modes_fn = clipperz_modes,
)]
pub struct Clipperz {
    /// SRP verifier (big-endian number)
    #[field(role = digest, encoding = hex)]
    pub verifier: [u8; 33],

    /// Salt (at most 127 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// User name (at most 127 characters)
    #[field(role = username, encoding = ascii)]
    pub username: String,
}

const TAG: &str = "$clipperz$";
const MAX_DIGITS: usize = 65;
const MAX_TEXT: usize = 127;

/// John splits every line at `:`.
fn clipperz_modes(value: &Clipperz) -> Vec<crate::Mode> {
    if value.salt.contains(':') || value.username.contains(':') {
        return Vec::new();
    }
    Clipperz::DESCRIPTOR.john_modes().collect()
}

impl Clipperz {
    /// Reads a verifier, whose leading zeros may be missing.
    pub(crate) fn verifier(text: &str, base: usize) -> Result<[u8; 33], ParseError> {
        if text.len() > MAX_DIGITS {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                format!("verifier must be at most {MAX_DIGITS} digits"),
            ));
        }
        parse::decode_hex_field(&format!("{text:0>66}"), base, "verifier")
    }
}

impl Parse for Clipperz {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, TAG, 0)?;
        let (verifier, rest, salt_offset) = parse::split_once(text, '$', TAG.len())?;
        let (salt, username, username_offset) = parse::split_once(rest, '*', salt_offset)?;
        if username.contains('*') {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                username_offset,
                "unexpected `*` in the user name",
            ));
        }
        parse::check_text_length(salt, salt_offset, MAX_TEXT, "salt")?;
        parse::check_text_length(username, username_offset, MAX_TEXT, "user name")?;
        Ok(Self {
            verifier: Self::verifier(verifier, TAG.len())?,
            salt: salt.to_owned(),
            username: username.to_owned(),
        })
    }
}

impl Render for Clipperz {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let verifier = crate::format::hex(self.verifier);
        format!(
            "{TAG}{}${}*{}",
            verifier.trim_start_matches('0'),
            self.salt,
            self.username
        )
    }
}
