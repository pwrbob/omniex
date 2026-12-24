//! Jetico BestCrypt containers (`.jbc`), rendered for John as
//! `$BestCrypt$<version>$5$<key generator version>$<iterations>$240$<mode>$<hash>$<salt length>$<salt>$1$<key>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// BestCrypt 8 and 9 containers with key generator 5: an AES key slot
/// encrypted under a PKCS#12-style key from the password and the salt.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "BestCrypt container", slug = "bestcrypt-container", hashcat = [], john = ["BestCrypt"])]
pub struct BestcryptContainer {
    /// Container header version
    #[field(role = other, encoding = decimal)]
    pub version: u32,

    /// Key generator version
    #[field(role = other, encoding = decimal)]
    pub key_generator_version: u32,

    /// Key derivation iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Cipher mode (3154116610 CBC, 3154116612 XTS)
    #[field(role = other, encoding = decimal)]
    pub mode: u32,

    /// Hash (128 SHA-256, 10 SHA-512, 129 Whirlpool)
    #[field(role = other, encoding = decimal)]
    pub hash: u32,

    /// Salt (at most 64 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Encrypted key slot (at most 256 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub key: Vec<u8>,
}

const TAG: &str = "$BestCrypt$";
/// The only key generator, cipher and active key count John reads.
const KEY_GENERATOR: &str = "5";
const AES: &str = "240";
const ACTIVE_KEYS: &str = "1";
pub const MODE_CBC: u32 = 0xBC00_0002;
pub const MODE_XTS: u32 = 0xBC00_0004;
pub const HASH_SHA256: u32 = 0x80;
pub const HASH_WHIRLPOOL512: u32 = 0x81;
pub const HASH_SHA512: u32 = 10;
const MAX_SALT: usize = 64;
const MAX_KEY: usize = 256;

fn decimal(text: &str, offset: usize, name: &str) -> Result<u32, ParseError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            format!("invalid BestCrypt {name}"),
        ));
    }
    text.parse::<u32>().map_err(|_| {
        parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            format!("BestCrypt {name} is too large"),
        )
    })
}

fn lower_hex(text: &str, offset: usize, max: usize, name: &str) -> Result<Vec<u8>, ParseError> {
    if let Some(index) = text
        .bytes()
        .position(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(parse::error(
            ParseErrorKind::InvalidHex,
            offset + index,
            "John's BestCrypt fields are lower-case hex",
        ));
    }
    let value = parse::decode_hex(text, offset)?;
    if value.len() > max {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            format!("BestCrypt {name} is at most {max} bytes"),
        ));
    }
    Ok(value)
}

impl Parse for BestcryptContainer {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let fields = parse::split_fields(rest, '$', 11)?;
        let field = |index: usize| (fields[index].0, TAG.len() + fields[index].1);
        for (index, expected, name) in [
            (1, KEY_GENERATOR, "key generator"),
            (4, AES, "cipher"),
            (9, ACTIVE_KEYS, "active key count"),
        ] {
            let (text, offset) = field(index);
            if text != expected {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    offset,
                    format!("John reads a BestCrypt {name} of {expected}"),
                ));
            }
        }
        let mode = decimal(field(5).0, field(5).1, "cipher mode")?;
        if mode != MODE_CBC && mode != MODE_XTS {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                field(5).1,
                "John reads BestCrypt CBC and XTS modes",
            ));
        }
        let hash = decimal(field(6).0, field(6).1, "hash")?;
        if !matches!(hash, HASH_SHA256 | HASH_SHA512 | HASH_WHIRLPOOL512) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                field(6).1,
                "John reads BestCrypt SHA-256, SHA-512 and Whirlpool keys",
            ));
        }
        let salt_length = decimal(field(7).0, field(7).1, "salt length")? as usize;
        let salt = lower_hex(field(8).0, field(8).1, MAX_SALT, "salt")?;
        if salt.len() != salt_length {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                field(7).1,
                "BestCrypt salt does not match its length",
            ));
        }
        Ok(Self {
            version: decimal(field(0).0, field(0).1, "version")?,
            key_generator_version: decimal(field(2).0, field(2).1, "key generator version")?,
            iterations: decimal(field(3).0, field(3).1, "iteration count")?,
            mode,
            hash,
            salt,
            key: lower_hex(field(10).0, field(10).1, MAX_KEY, "key")?,
        })
    }
}

impl Render for BestcryptContainer {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${KEY_GENERATOR}${}${}${AES}${}${}${}${}${ACTIVE_KEYS}${}",
            self.version,
            self.key_generator_version,
            self.iterations,
            self.mode,
            self.hash,
            self.salt.len(),
            crate::format::hex(&self.salt),
            crate::format::hex(&self.key)
        )
    }
}
