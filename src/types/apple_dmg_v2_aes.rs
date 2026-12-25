//! Apple DMG `encrcdsa` (header version 2) images with an AES-192-wrapped
//! key blob, rendered as `$dmg$3*20*<salt>*192*64*<key blob>*<iterations>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Apple DMG version 2 headers whose 64-byte key blob is AES-192 key-wrapped
/// under a PBKDF2-SHA1 key from the password; hashcat checks the wrap's
/// integrity value.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Apple DMG (header v2, AES key blob)",
    slug = "apple-dmg-v2-aes",
    hashcat = [38300],
)]
pub struct AppleDmgV2Aes {
    /// 20-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 20],

    /// 64-byte key blob
    #[field(role = ciphertext, encoding = hex)]
    pub key_blob: [u8; 64],

    /// PBKDF2 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,
}

const TAG: &str = "$dmg$3*";
/// hashcat reads at most eight digits of iterations.
const MAX_ITERATIONS: u32 = 99_999_999;

impl Parse for AppleDmgV2Aes {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let fields = parse::split_fields(rest, '*', 6)?;
        let field = |index: usize| (fields[index].0, TAG.len() + fields[index].1);
        for (index, expected, name) in [
            (0, "20", "salt size"),
            (2, "192", "key size"),
            (3, "64", "key blob size"),
        ] {
            let (text, offset) = field(index);
            if text != expected {
                return Err(parse::error(
                    ParseErrorKind::InvalidLength,
                    offset,
                    format!("hashcat reads a DMG {name} of {expected}"),
                ));
            }
        }
        let (count, count_offset) = field(5);
        let iterations = Some(count)
            .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|text| text.parse::<u32>().ok())
            .filter(|iterations| (1..=MAX_ITERATIONS).contains(iterations))
            .ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidCharacter,
                    count_offset,
                    "invalid DMG iteration count",
                )
            })?;
        Ok(Self {
            salt: parse::decode_hex_field::<20>(field(1).0, field(1).1, "salt")?,
            key_blob: parse::decode_hex_field::<64>(field(4).0, field(4).1, "key blob")?,
            iterations,
        })
    }
}

impl Render for AppleDmgV2Aes {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}20*{}*192*64*{}*{}",
            crate::format::hex(self.salt),
            crate::format::hex(self.key_blob),
            self.iterations
        )
    }
}
