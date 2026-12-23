//! DragonFly BSD SHA-2 crypt, rendered as `$3$<salt>$<digest>` for SHA-256 and
//! `$4$<salt>$<digest>` for SHA-512.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// DragonFly BSD `$3$` and `$4$` password hashes.
///
/// The digest is one hash of the password and the salt, with the `$3$` or
/// `$4$` magic. 32-bit and 64-bit builds mixed the magic in differently, so
/// a hash does not say which of John's two formats for its variant cracks it.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "DragonFly BSD SHA-2 crypt",
    slug = "dragonfly-crypt",
    hashcat = [],
    john = ["dragonfly3-32", "dragonfly3-64", "dragonfly4-32", "dragonfly4-64"],
    modes_fn = dragonfly_crypt_modes,
)]
pub struct DragonflyCrypt {
    /// Variant (`3` for SHA-256, `4` for SHA-512)
    #[field(role = other, encoding = decimal)]
    pub variant: u8,

    /// Salt (at most 8 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// Crypt-base64 digest (44 or 84 characters)
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const MAX_SALT: usize = 8;
const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Both builds' formats for the variant.
pub fn dragonfly_crypt_modes(value: &DragonflyCrypt) -> Vec<crate::Mode> {
    match value.variant {
        3 => vec![
            crate::Mode::John("dragonfly3-32"),
            crate::Mode::John("dragonfly3-64"),
        ],
        4 => vec![
            crate::Mode::John("dragonfly4-32"),
            crate::Mode::John("dragonfly4-64"),
        ],
        _ => Vec::new(),
    }
}

impl Parse for DragonflyCrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (variant, digest_length) = if input.starts_with("$3$") {
            (3, 44)
        } else if input.starts_with("$4$") {
            (4, 84)
        } else {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                0,
                "expected prefix `$3$` or `$4$`",
            ));
        };
        let (salt, digest, digest_offset) = parse::split_once(&input[3..], '$', 3)?;
        if salt.len() > MAX_SALT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                3,
                "DragonFly BSD salts are at most 8 bytes",
            ));
        }
        if let Some(index) = digest.bytes().position(|byte| !ITOA64.contains(&byte)) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                digest_offset + index,
                "invalid crypt-base64 character",
            ));
        }
        if digest.len() != digest_length {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                digest_offset,
                format!("`${variant}$` digests are {digest_length} characters"),
            ));
        }
        Ok(Self {
            variant,
            salt: salt.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

impl Render for DragonflyCrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("${}${}${}", self.variant, self.salt, self.digest)
    }
}
