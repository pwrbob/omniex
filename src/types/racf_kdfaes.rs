//! RACF KDFAES passwords, rendered as
//! `$racf-kdfaes$*<user>*<parameters>*<salt>*<digest>` for hashcat and
//! `$racf$*<user>*<parameters><salt><digest>` for John.

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// RACF KDFAES password hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "RACF KDFAES",
    slug = "racf-kdfaes",
    hashcat = [14200],
    john = ["RACF-KDFAES"],
    modes_fn = racf_kdfaes_modes,
)]
pub struct RacfKdfaes {
    /// RACF user identifier (at most 8 characters)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Memory factor (binary logarithm of the bytes used)
    #[field(role = other, encoding = decimal)]
    pub memory_factor: u16,

    /// Repetition factor (hundreds of PBKDF2 iterations)
    #[field(role = iterations, encoding = decimal)]
    pub repetition_factor: u16,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const HASHCAT_TAG: &str = "$racf-kdfaes$*";
const JOHN_TAG: &str = "$racf$*";
/// `XPWX` in EBCDIC, the header's version and the password flag.
const HEADER: Header = Header::new(0x80);
const JOHN_DIGITS: usize = 96;
const MAX_USERNAME: usize = 8;

/// The constant parts of the 16 parameter bytes.
pub(super) struct Header {
    start: [u8; 8],
}

impl Header {
    /// `kind` is 0x80 for a password and 0x40 for a passphrase.
    pub(super) const fn new(kind: u8) -> Self {
        Self {
            start: [0xe7, 0xd7, 0xe6, 0x6d, 0x00, 0x01, kind, 0x00],
        }
    }

    /// Lengths of the salt and digest.
    const END: [u8; 4] = [0x00, 0x10, 0x00, 0x10];

    /// Reads the memory and repetition factors.
    pub(super) fn factors(&self, bytes: &[u8; 16], base: usize) -> Result<(u16, u16), ParseError> {
        if bytes[..8] != self.start || bytes[12..] != Self::END {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                base,
                "unexpected KDFAES parameters",
            ));
        }
        let memory = u16::from_be_bytes([bytes[8], bytes[9]]);
        let repetition = u16::from_be_bytes([bytes[10], bytes[11]]);
        if memory == 0 || repetition == 0 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base + 16,
                "KDFAES factors must be at least 1",
            ));
        }
        Ok((memory, repetition))
    }

    /// Writes the parameter bytes in uppercase hexadecimal.
    pub(super) fn render(&self, memory: u16, repetition: u16) -> String {
        let bytes = [
            &self.start[..],
            &memory.to_be_bytes(),
            &repetition.to_be_bytes(),
            &Self::END,
        ]
        .concat();
        crate::format::hex(bytes).to_uppercase()
    }
}

/// Reads a RACF user identifier.
pub(super) fn username(fields: &mut FieldReader) -> Result<String, ParseError> {
    let name = fields.text("user name")?;
    parse::check_text_length(name, fields.offset(), MAX_USERNAME, "user name")?;
    parse::check_ascii(name, fields.offset(), "user name")?;
    Ok(name.to_owned())
}

fn racf_kdfaes_modes(value: &RacfKdfaes) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.memory_factor <= 10 {
        modes.push(Mode::Hashcat(14200));
    }
    if !value.username.is_empty()
        && (8..=16).contains(&value.memory_factor)
        && (50..=1000).contains(&value.repetition_factor)
    {
        modes.extend(RacfKdfaes::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for RacfKdfaes {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.starts_with(JOHN_TAG) {
            let mut fields = FieldReader::new(input, JOHN_TAG, '*')?;
            let username = username(&mut fields)?;
            let text = fields.text("hash")?;
            let base = fields.offset();
            fields.finish()?;
            parse::check_hex_length(text, base, JOHN_DIGITS, "hash")?;
            let part = |index: usize, name: &str| {
                let start = index * 32;
                parse::decode_hex_field(&text[start..start + 32], base + start, name)
            };
            let (memory_factor, repetition_factor) =
                HEADER.factors(&part(0, "parameters")?, base)?;
            return Ok(Self {
                username,
                memory_factor,
                repetition_factor,
                salt: part(1, "salt")?,
                digest: part(2, "digest")?,
            });
        }

        let mut fields = FieldReader::new(input, HASHCAT_TAG, '*')?;
        let username = username(&mut fields)?;
        let parameters = fields.hex_array("parameters")?;
        let (memory_factor, repetition_factor) = HEADER.factors(&parameters, fields.offset())?;
        let value = Self {
            username,
            memory_factor,
            repetition_factor,
            salt: fields.hex_array("salt")?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for RacfKdfaes {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let user = &self.username;
        let parameters = HEADER.render(self.memory_factor, self.repetition_factor);
        let salt = crate::format::hex(self.salt).to_uppercase();
        let digest = crate::format::hex(self.digest).to_uppercase();
        match opts.tool {
            Tool::John => format!("{JOHN_TAG}{user}*{parameters}{salt}{digest}"),
            _ => format!("{HASHCAT_TAG}{user}*{parameters}*{salt}*{digest}"),
        }
    }
}
