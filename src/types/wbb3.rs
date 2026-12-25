//! Woltlab Burning Board 3, rendered as `<digest>:<salt>`, or for John as
//! `$wbb3$*1*<salt>*<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Woltlab Burning Board 3: SHA-1 of the salt and the hex SHA-1 of the salt
/// and the hex SHA-1 of the password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "WBB3",
    slug = "wbb3",
    hashcat = [8400],
    john = ["wbb3"],
    modes_fn = wbb3_modes,
)]
pub struct Wbb3 {
    /// 20-byte SHA-1 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],

    /// 40-character salt
    #[field(role = salt, encoding = ascii)]
    pub salt: String,
}

const SALT: usize = 40;
const JOHN_TAG: &str = "$wbb3$*1*";

/// John takes the salt as lower-case hex, as WBB3 writes it.
pub fn wbb3_modes(value: &Wbb3) -> Vec<crate::Mode> {
    let mut modes = vec![crate::Mode::Hashcat(8400)];
    if lower_hex(&value.salt) {
        modes.push(crate::Mode::John("wbb3"));
    }
    modes
}

fn lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn salt(salt: &str, offset: usize) -> Result<String, ParseError> {
    if salt.len() != SALT {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "WBB3 salts are 40 characters",
        ));
    }
    Ok(salt.to_owned())
}

impl Parse for Wbb3 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(rest) = input.strip_prefix(JOHN_TAG) {
            let (salt_text, digest, digest_offset) = parse::split_once(rest, '*', JOHN_TAG.len())?;
            if !lower_hex(salt_text) {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    JOHN_TAG.len(),
                    "John's WBB3 salt is lower-case hex",
                ));
            }
            return Ok(Self {
                salt: salt(salt_text, JOHN_TAG.len())?,
                digest: parse::decode_hex_field::<20>(digest, digest_offset, "digest")?,
            });
        }
        let (digest, salt_text, salt_offset) = parse::split_once(input, ':', 0)?;
        Ok(Self {
            digest: parse::decode_hex_field::<20>(digest, 0, "digest")?,
            salt: salt(salt_text, salt_offset)?,
        })
    }
}

impl Render for Wbb3 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        if opts.tool == crate::Tool::John {
            return format!("{JOHN_TAG}{}*{digest}", self.salt);
        }
        format!("{digest}:{}", self.salt)
    }
}
