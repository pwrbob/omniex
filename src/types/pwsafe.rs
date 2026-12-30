//! Password Safe v3 databases: for John as
//! `$pwsafe$*<version>*<salt>*<iterations>*<digest>`, for hashcat as the first
//! 360 bytes of the database in hex.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Password Safe v3 database.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Password Safe v3",
    slug = "pwsafe",
    hashcat = [40011],
    john = ["pwsafe"],
    modes_fn = pwsafe_modes,
)]
pub struct Pwsafe {
    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// Iteration count of the SHA2-256 key stretching
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 32-byte verification hash
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],

    /// The 288 bytes after the verification hash: wrapped keys, IV and the
    /// first records (only in hashcat's form)
    #[field(role = ciphertext, encoding = hex)]
    pub header: Option<Vec<u8>>,
}

const JOHN_TAG: &str = "$pwsafe$*";
const VERSION: &str = "3";
const MAGIC: &str = "50575333";
const HEADER_DIGITS: usize = 720;

pub fn pwsafe_modes(value: &Pwsafe) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.header.is_some() {
        modes.push(Mode::Hashcat(40011));
    }
    modes.push(Mode::John("pwsafe"));
    modes
}

fn parse_john(input: &str) -> Result<Pwsafe, ParseError> {
    let rest = parse::strip_prefix(input, JOHN_TAG, 0)?;
    let fields = parse::split_fields_at(rest, input.len() - rest.len(), '*', 4)?;
    if fields[0].0 != VERSION {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            fields[0].1,
            "Password Safe version must be 3",
        ));
    }
    Ok(Pwsafe {
        salt: parse::decode_hex_field::<32>(fields[1].0, fields[1].1, "salt")?,
        iterations: parse::decimal(fields[2].0, fields[2].1, "Password Safe iteration count")?,
        digest: parse::decode_hex_field::<32>(fields[3].0, fields[3].1, "digest")?,
        header: None,
    })
}

impl Parse for Pwsafe {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if input.starts_with(JOHN_TAG) {
            return parse_john(input);
        }
        if input.len() != HEADER_DIGITS {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                input.len(),
                "Password Safe v3 header must be 720 hexadecimal digits",
            ));
        }
        parse::check_ascii(input, 0, "header")?;
        if &input[..8] != MAGIC {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                0,
                "expected `PWS3` signature",
            ));
        }
        let iterations = parse::decode_hex_field::<4>(&input[72..80], 72, "iterations")?;
        Ok(Self {
            salt: parse::decode_hex_field::<32>(&input[8..72], 8, "salt")?,
            iterations: u32::from_le_bytes(iterations),
            digest: parse::decode_hex_field::<32>(&input[80..144], 80, "digest")?,
            header: Some(parse::decode_hex(&input[144..], 144)?),
        })
    }
}

impl Render for Pwsafe {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let salt = crate::format::hex(self.salt);
        let digest = crate::format::hex(self.digest);
        match (&self.header, opts.tool) {
            (Some(header), Tool::Hashcat) => format!(
                "{MAGIC}{salt}{}{digest}{}",
                crate::format::hex(self.iterations.to_le_bytes()),
                crate::format::hex(header)
            ),
            _ => format!("{JOHN_TAG}{VERSION}*{salt}*{}*{digest}", self.iterations),
        }
    }
}
