//! KeePass KDBX v1 and v2 hashes, rendered as
//! `$keepass$*<version>*<rounds>*<algorithm>*<seed>*<transform seed>*<iv>*<details>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// KeePass KDBX v1 and v2 hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "KeePass (KDBX v2/v3)",
    slug = "keepass",
    hashcat = [13400, 29700], john = ["KeePass"],
    modes_fn = keepass_modes,
)]
pub struct Keepass {
    /// Database format version
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// AES key derivation rounds
    #[field(role = iterations, encoding = decimal)]
    pub rounds: u64,

    /// Cipher algorithm identifier
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// Hexadecimal master seed
    #[field(role = salt, encoding = ascii)]
    pub seed: String,

    /// Hexadecimal transform seed
    #[field(role = other, encoding = ascii)]
    pub transform_seed: String,

    /// IV (hex)
    #[field(role = other, encoding = ascii)]
    pub iv: String,

    /// Version-specific fields
    #[field(role = other, encoding = ascii)]
    pub details: String,
}

pub fn keepass_modes(value: &Keepass) -> Vec<crate::Mode> {
    match value.version {
        2 if value.iv.len() == 24 => vec![crate::Mode::John("KeePass")],
        2 => vec![
            crate::Mode::Hashcat(13400),
            crate::Mode::Hashcat(29700),
            crate::Mode::John("KeePass"),
        ],
        1 => vec![crate::Mode::John("KeePass")],
        _ => Vec::new(),
    }
}

impl Parse for Keepass {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$keepass$*", 0)?;
        let fields: Vec<&str> = rest.split('*').collect();
        if fields.len() < 7 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                rest.len(),
                "KeePass hashes have at least seven fields",
            ));
        }
        let version = fields[0].parse::<u8>().map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                10,
                "invalid KeePass version",
            )
        })?;
        if !matches!(version, 1 | 2) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                10,
                "this type supports KeePass versions 1 and 2",
            ));
        }
        let rounds = fields[1].parse::<u64>().map_err(|_| {
            parse::error(ParseErrorKind::InvalidCharacter, 10, "invalid round count")
        })?;
        let algorithm = fields[2].parse::<u8>().map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                10,
                "invalid KeePass algorithm",
            )
        })?;

        let seed_len = if version == 1 { 32 } else { 64 };
        parse::check_hex_length(fields[3], 0, seed_len, "master seed")?;
        parse::check_hex_length(fields[4], 0, 64, "transform seed")?;
        if fields[5].len() != 24 {
            parse::check_hex_length(fields[5], 0, 32, "IV")?;
        }
        parse::check_hex(fields[5], 0, "IV")?;
        let keyfile = check_details(version, &fields[6..])?;
        if keyfile {
            check_keyfile(&fields[fields.len() - 3..])?;
        }

        Ok(Self {
            version,
            rounds,
            algorithm,
            seed: fields[3].to_owned(),
            transform_seed: fields[4].to_owned(),
            iv: fields[5].to_owned(),
            details: fields[6..].join("*"),
        })
    }
}

/// Validates the version-specific fields and reports whether a key file
/// digest follows them.
fn check_details(version: u8, details: &[&str]) -> Result<bool, ParseError> {
    let required = if version == 1 { 4 } else { 2 };
    let keyfile = match details.len().checked_sub(required) {
        Some(0) => false,
        Some(3) => true,
        _ => {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "unexpected number of KeePass fields",
            ));
        }
    };
    parse::check_hex_length(details[0], 0, 64, "contents hash")?;
    if version == 2 {
        parse::check_hex_length(details[1], 0, 64, "expected start bytes")?;
        return Ok(keyfile);
    }
    if details[1] != "1" {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            0,
            "KeePass 1 contents must be inline",
        ));
    }
    let size = details[2]
        .parse::<usize>()
        .ok()
        .filter(|size| *size > 0 && details[2].len() <= 8 && !details[2].starts_with('0'))
        .ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                0,
                "invalid KeePass 1 contents size",
            )
        })?;
    parse::check_hex(details[3], 0, "contents")?;
    if details[3].len() != size * 2 {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            0,
            "KeePass 1 contents do not match their size",
        ));
    }
    Ok(keyfile)
}

fn check_keyfile(fields: &[&str]) -> Result<(), ParseError> {
    if fields[0] != "1" || fields[1] != "64" {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            0,
            "invalid KeePass key file marker",
        ));
    }
    parse::check_hex_length(fields[2], 0, 64, "key file digest")
}

impl Render for Keepass {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut value = format!(
            "$keepass$*{}*{}*{}*{}*{}*{}",
            self.version, self.rounds, self.algorithm, self.seed, self.transform_seed, self.iv
        );
        if !self.details.is_empty() {
            value.push('*');
            value.push_str(&self.details);
        }
        value
    }
}
