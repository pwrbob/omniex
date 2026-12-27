//! OpenVMS SYSUAF hashes, rendered as `$V$` and 26 characters of 6 bits each.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// OpenVMS SYSUAF hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "OpenVMS", slug = "openvms", hashcat = [], john = ["OpenVMS"])]
pub struct Openvms {
    /// 8-byte Purdy hash
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 8],

    /// Algorithm: 1 (`PURDY`), 2 (`PURDY_V`) or 3 (`PURDY_S`)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// 2-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 2],

    /// User name (at most 12 characters)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Flags (1 if the password is case-sensitive)
    #[field(role = other, encoding = decimal)]
    pub flags: u8,
}

const TAG: &str = "$V$";
const TEXT_LEN: usize = 26;
/// The encoder's alphabet, which swaps `S` and `T`, and `d` and `e`.
const ALPHABET: &[u8; 64] = b"-ABCDEFGHIJKLMNOPQRTSUVWXYZ0123456789abcedfghijklmnopqrstuvwxyz+";
const RAD50: &[u8; 40] = b" ABCDEFGHIJKLMNOPQRSTUVWXYZ$._0123456789";
const RAD50_WORDS: usize = 4;

fn unpack_username(words: &[u8]) -> Option<String> {
    let mut name = String::new();
    for word in words.chunks_exact(2) {
        let word = usize::from(u16::from_le_bytes([word[0], word[1]]));
        for index in [word % 40, word / 40 % 40, word / 1600] {
            name.push(char::from(*RAD50.get(index)?));
        }
    }
    name.truncate(name.trim_end().len());
    Some(name)
}

fn pack_username(name: &str) -> [u8; RAD50_WORDS * 2] {
    let mut characters = name.bytes().map(|byte| {
        RAD50
            .iter()
            .position(|other| *other == byte)
            .unwrap_or_default()
    });
    let mut packed = [0; RAD50_WORDS * 2];
    for word in packed.chunks_exact_mut(2) {
        let mut next = || characters.next().unwrap_or_default();
        let value = next() + next() * 40 + next() * 1600;
        word.copy_from_slice(&(value as u16).to_le_bytes());
    }
    packed
}

impl Parse for Openvms {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, TAG, 0)?;
        if text.len() != TEXT_LEN {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                TAG.len(),
                format!("expected {TEXT_LEN} characters after `{TAG}`"),
            ));
        }
        let mut bytes = Vec::with_capacity(20);
        let (mut bits, mut count) = (0u32, 0);
        for (index, byte) in text.bytes().enumerate() {
            let value = ALPHABET
                .iter()
                .position(|other| *other == byte)
                .ok_or_else(|| {
                    parse::error(
                        ParseErrorKind::InvalidCharacter,
                        TAG.len() + index,
                        "invalid character in an OpenVMS hash",
                    )
                })?;
            bits |= (value as u32) << count;
            count += 6;
            if count >= 8 {
                bytes.push(bits as u8);
                bits >>= 8;
                count -= 8;
            }
        }
        bytes.push(bits as u8);
        Self::from_bytes(&bytes)
    }
}

impl Openvms {
    /// Splits the 19 bytes and 4 flag bits of a decoded hash.
    fn from_bytes(bytes: &[u8]) -> Result<Self, ParseError> {
        let invalid = |message: &str| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                TAG.len(),
                message.to_owned(),
            )
        };
        if !(1..=3).contains(&bytes[8]) {
            return Err(invalid("algorithm must be 1, 2 or 3"));
        }
        let mut value = Self {
            digest: [0; 8],
            algorithm: bytes[8],
            salt: [bytes[9], bytes[10]],
            username: unpack_username(&bytes[11..19])
                .ok_or_else(|| invalid("invalid character in the packed user name"))?,
            flags: bytes[19],
        };
        value.digest.copy_from_slice(&bytes[..8]);
        Ok(value)
    }
}

impl Render for Openvms {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut bytes = self.digest.to_vec();
        bytes.push(self.algorithm);
        bytes.extend_from_slice(&self.salt);
        bytes.extend_from_slice(&pack_username(&self.username));
        bytes.push(self.flags);
        let mut line = TAG.to_owned();
        let (mut bits, mut count) = (0u32, 0);
        for byte in bytes {
            bits |= u32::from(byte) << count;
            count += 8;
            while count >= 6 && line.len() < TAG.len() + TEXT_LEN {
                line.push(char::from(ALPHABET[(bits & 63) as usize]));
                bits >>= 6;
                count -= 6;
            }
        }
        line
    }
}
