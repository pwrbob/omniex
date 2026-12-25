//! Apple DMG `encrcdsa` (header version 2) images with a 3DES-wrapped key
//! blob, rendered for John as
//! `$dmg$2*<salt length>*<salt>*<IV length>*<IV>*<blob length>*<key blob>*<chunk number>*<chunk length>*<chunk>*<0|1>[*<first chunk>][*<iterations>]`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Apple DMG version 2 headers whose key blob is wrapped with 3DES-EDE under a
/// PBKDF2-SHA1 key from the password. John checks a candidate by decrypting
/// a data chunk with the unwrapped key.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Apple DMG (header v2, 3DES key blob)",
    slug = "apple-dmg-v2-3des",
    hashcat = [],
    john = ["dmg"],
)]
pub struct AppleDmgV2Des {
    /// PBKDF2 salt (at most 20 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Key blob IV (at most 32 bytes)
    #[field(role = iv, encoding = hex)]
    pub iv: Vec<u8>,

    /// Wrapped key blob (at most 128 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub key_blob: Vec<u8>,

    /// Number of the data chunk
    #[field(role = other, encoding = decimal)]
    pub chunk_number: u32,

    /// Encrypted data chunk (at most 8192 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub chunk: Vec<u8>,

    /// First 4096-byte data chunk (if recorded)
    #[field(role = ciphertext, encoding = hex)]
    pub first_chunk: Option<Vec<u8>>,

    /// PBKDF2 iteration count (John assumes 1000 when absent)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: Option<u32>,
}

const TAG: &str = "$dmg$2*";
const FIRST_CHUNK: usize = 4096;

/// The `*`-separated fields of a John DMG line, with their offsets.
pub(crate) struct JohnFields<'a> {
    input: &'a str,
    fields: std::iter::Peekable<std::vec::IntoIter<(&'a str, usize)>>,
}

impl<'a> JohnFields<'a> {
    pub(crate) fn new(input: &'a str, rest: &'a str, base: usize) -> Self {
        let mut offset = base;
        let mut fields = Vec::new();
        for field in rest.split('*') {
            fields.push((field, offset));
            offset += field.len() + 1;
        }
        Self {
            input,
            fields: fields.into_iter().peekable(),
        }
    }

    pub(crate) fn next(&mut self, name: &str) -> Result<(&'a str, usize), ParseError> {
        self.fields.next().ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidLength,
                self.input.len(),
                format!("missing DMG {name}"),
            )
        })
    }

    pub(crate) fn is_done(&mut self) -> bool {
        self.fields.peek().is_none()
    }

    pub(crate) fn number(&mut self, name: &str) -> Result<u32, ParseError> {
        let (text, offset) = self.next(name)?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                offset,
                format!("invalid DMG {name}"),
            ));
        }
        text.parse::<u32>().map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidLength,
                offset,
                format!("DMG {name} is too large"),
            )
        })
    }

    /// Lower-case hex bytes, as John reads them.
    pub(crate) fn hex(&mut self, name: &str) -> Result<Vec<u8>, ParseError> {
        let (text, offset) = self.next(name)?;
        if let Some(index) = text
            .bytes()
            .position(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(parse::error(
                ParseErrorKind::InvalidHex,
                offset + index,
                "John's DMG fields are lower-case hex",
            ));
        }
        parse::decode_hex(text, offset)
    }

    /// A length field, then that many bytes of hex.
    pub(crate) fn sized(&mut self, name: &str, max: usize) -> Result<Vec<u8>, ParseError> {
        let (_, offset) = *self.fields.peek().ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidLength,
                self.input.len(),
                format!("missing DMG {name}"),
            )
        })?;
        let length = self.number(name)? as usize;
        if length > max {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                offset,
                format!("John reads at most {max} bytes of DMG {name}"),
            ));
        }
        let value = self.hex(name)?;
        if value.len() != length {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                offset,
                format!("DMG {name} does not match its length"),
            ));
        }
        Ok(value)
    }

    pub(crate) fn finish(mut self) -> Result<(), ParseError> {
        match self.fields.next() {
            Some((_, offset)) => Err(parse::error(
                ParseErrorKind::InvalidLength,
                offset.saturating_sub(1),
                "unexpected DMG field",
            )),
            None => Ok(()),
        }
    }
}

pub(crate) fn optional_iterations(fields: &mut JohnFields<'_>) -> Result<Option<u32>, ParseError> {
    if fields.is_done() {
        Ok(None)
    } else {
        fields.number("iteration count").map(Some)
    }
}

impl Parse for AppleDmgV2Des {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let mut fields = JohnFields::new(input, rest, TAG.len());
        let salt = fields.sized("salt", 20)?;
        let iv = fields.sized("IV", 32)?;
        let key_blob = fields.sized("key blob", 128)?;
        let chunk_number = fields.number("chunk number")?;
        let chunk = fields.sized("chunk", 8192)?;
        let (flag, flag_offset) = fields.next("first-chunk flag")?;
        let first_chunk = match flag {
            "0" => None,
            "1" => {
                let first = fields.hex("first chunk")?;
                if first.len() != FIRST_CHUNK {
                    return Err(parse::error(
                        ParseErrorKind::InvalidLength,
                        flag_offset + 2,
                        "the first DMG chunk is 4096 bytes",
                    ));
                }
                Some(first)
            }
            _ => {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    flag_offset,
                    "the first-chunk flag is 0 or 1",
                ));
            }
        };
        let iterations = optional_iterations(&mut fields)?;
        fields.finish()?;
        Ok(Self {
            salt,
            iv,
            key_blob,
            chunk_number,
            chunk,
            first_chunk,
            iterations,
        })
    }
}

impl Render for AppleDmgV2Des {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut line = format!(
            "{TAG}{}*{}*{}*{}*{}*{}*{}*{}*{}",
            self.salt.len(),
            crate::format::hex(&self.salt),
            self.iv.len(),
            crate::format::hex(&self.iv),
            self.key_blob.len(),
            crate::format::hex(&self.key_blob),
            self.chunk_number,
            self.chunk.len(),
            crate::format::hex(&self.chunk)
        );
        match &self.first_chunk {
            Some(first) => line.push_str(&format!("*1*{}", crate::format::hex(first))),
            None => line.push_str("*0"),
        }
        if let Some(iterations) = self.iterations {
            line.push_str(&format!("*{iterations}"));
        }
        line
    }
}
