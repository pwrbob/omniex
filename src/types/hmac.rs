//! HMAC, rendered as `<digest>:<salt>` for hashcat and `<salt>#<digest>` for
//! John.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// An HMAC digest of a password and one known value.
///
/// The underlying hash and output size are selected by the mode, and so is
/// the part each value takes: the password is the key and the known value the
/// message, or the reverse. John reads only the first arrangement.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "HMAC",
    slug = "hmac",
    hashcat = [50, 60, 150, 160, 40013, 40014, 1450, 1460, 40027, 40028, 40072, 40073, 40074, 1750, 1760, 40029, 40030],
    john = [
        "HMAC-MD5",
        "HMAC-SHA1",
        "HMAC-SHA224",
        "HMAC-SHA256",
        "HMAC-SHA384",
        "HMAC-SHA512",
    ],
    modes_fn = hmac_modes,
)]
pub struct Hmac {
    /// Digest (variable length)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,

    /// Known value: the message when the password is the key, otherwise the key
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// Whether the password is known to be the key, as in John's lines
    #[field(role = other, encoding = raw)]
    pub password_is_key: bool,
}

const HASHCAT_MAX_SALT: usize = 256;

/// John's format for a digest length, and the longest message it reads.
pub(super) fn john_format(digest_len: usize) -> Option<(&'static str, usize)> {
    match digest_len {
        16 => Some(("HMAC-MD5", 183)),
        20 => Some(("HMAC-SHA1", 55)),
        28 => Some(("HMAC-SHA224", 759)),
        32 => Some(("HMAC-SHA256", 759)),
        48 => Some(("HMAC-SHA384", 239)),
        64 => Some(("HMAC-SHA512", 239)),
        _ => None,
    }
}

/// hashcat's modes for a digest length, with the password as the key and with
/// the salt as the key.
fn hashcat_modes(digest_len: usize) -> (&'static [u32], &'static [u32]) {
    match digest_len {
        16 => (&[50], &[60]),
        20 => (&[150, 40013], &[160, 40014]),
        32 => (&[1450, 40027, 40072], &[1460, 40028]),
        40 => (&[40073], &[40074]),
        64 => (&[1750, 40029], &[1760, 40030]),
        _ => (&[], &[]),
    }
}

/// Selects the modes by digest length, salt length and, where it is known,
/// the part the password takes.
pub fn hmac_modes(value: &Hmac) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.salt.len() <= HASHCAT_MAX_SALT {
        let (password_key, salt_key) = hashcat_modes(value.digest.len());
        modes.extend(password_key.iter().copied().map(Mode::Hashcat));
        if !value.password_is_key {
            modes.extend(salt_key.iter().copied().map(Mode::Hashcat));
        }
    }
    if let Some((format, max_salt)) = john_format(value.digest.len())
        && value.salt.len() <= max_salt
        // John drops blanks at the start of a line, which changes the message.
        && !value.salt.starts_with([' ', '\t'])
        && !OTHER_TAGS.iter().any(|tag| value.salt.starts_with(tag))
    {
        modes.push(Mode::John(format));
    }
    modes
}

fn digest(input: &str, base: usize, john: bool) -> Result<Vec<u8>, ParseError> {
    let digest = parse::decode_hex(input, base)?;
    let known = if john {
        john_format(digest.len()).is_some()
    } else {
        !hashcat_modes(digest.len()).0.is_empty()
    };
    if !known {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            base,
            "HMAC digest has an unsupported length",
        ));
    }
    Ok(digest)
}

/// Tags of John's cached-logon lines, which end in `#<digest>` as well.
const OTHER_TAGS: [&str; 2] = ["$DCC2$", "M$"];

impl Parse for Hmac {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some((text, salt)) = input.split_once(':') {
            if salt.contains(':') {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    text.len() + 1,
                    "salt must not contain `:`",
                ));
            }
            return Ok(Self {
                digest: digest(text, 0, false)?,
                salt: salt.to_owned(),
                password_is_key: false,
            });
        }
        let Some((salt, text)) = input.rsplit_once('#') else {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                input.len(),
                "expected `<digest>:<salt>` or `<salt>#<digest>`",
            ));
        };
        if OTHER_TAGS.iter().any(|tag| input.starts_with(tag)) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                0,
                "the tag of a cached domain logon, not of an HMAC message",
            ));
        }
        Ok(Self {
            digest: digest(text, salt.len() + 1, true)?,
            salt: salt.to_owned(),
            password_is_key: true,
        })
    }
}

impl Render for Hmac {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(&self.digest);
        // SHA-224 and SHA-384 have no hashcat mode, so no hashcat line either.
        if opts.tool == Tool::John || hashcat_modes(self.digest.len()).0.is_empty() {
            format!("{}#{digest}", self.salt)
        } else {
            format!("{digest}:{}", self.salt)
        }
    }
}
