//! World of Warcraft SRP verifiers, rendered as `$WoWSRP$<verifier>$<salt>*<user>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// World of Warcraft SRP verifier.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "WoWSRP",
    slug = "wowsrp",
    hashcat = [],
    john = ["WoWSRP"],
)]
pub struct Wowsrp {
    /// SRP verifier (big-endian number)
    #[field(role = digest, encoding = hex)]
    pub verifier: [u8; 32],

    /// Salt (at most 66 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// User name (at most 32 characters)
    #[field(role = username, encoding = ascii)]
    pub username: String,
}

const TAG: &str = "$WoWSRP$";
const MAX_DIGITS: usize = 64;
const MAX_SALT: usize = 66;
const MAX_USERNAME: usize = 32;

impl Parse for Wowsrp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        // The user name follows the salt or is the login of a password file line.
        let (login, line) = match input.split_once(':') {
            Some((login, line)) => (Some(login), line),
            None => (None, input),
        };
        let start = input.len() - line.len();
        let text = parse::strip_prefix(line, TAG, start)?;
        let base = start + TAG.len();
        let (verifier, rest, salt_offset) = parse::split_once(text, '$', base)?;
        let (salt, username) = match (rest.split_once('*'), login) {
            (Some((salt, username)), _) => (salt, username),
            (None, Some(login)) => (rest, login),
            (None, None) => {
                return Err(parse::error(
                    ParseErrorKind::InvalidLength,
                    input.len(),
                    "missing user name",
                ));
            }
        };
        parse::check_text_length(username, salt_offset, MAX_USERNAME, "user name")?;
        if verifier.len() > MAX_DIGITS {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                format!("verifier must be at most {MAX_DIGITS} digits"),
            ));
        }
        let salt = parse::decode_hex(salt, salt_offset)?;
        if salt.len() > MAX_SALT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                salt_offset,
                format!("salt must be at most {MAX_SALT} bytes"),
            ));
        }
        Ok(Self {
            verifier: parse::decode_hex_field(&format!("{verifier:0>64}"), base, "verifier")?,
            salt,
            username: username.to_owned(),
        })
    }
}

impl Render for Wowsrp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let verifier = crate::format::hex(self.verifier).to_uppercase();
        format!(
            "{TAG}{}${}*{}",
            verifier.trim_start_matches('0'),
            crate::format::hex(&self.salt).to_uppercase(),
            self.username
        )
    }
}
