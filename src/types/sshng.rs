//! Encrypted SSH private keys, rendered as
//! `$sshng$<cipher>$<salt length>$<salt>$<length>$<data>`, followed by
//! `$<rounds>$<offset>` for keys that use bcrypt-pbkdf.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Encrypted SSH private key.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "OpenSSH private keys",
    slug = "sshng",
    hashcat = [22911, 22921, 22931, 22941, 22951, 36800],
    john = ["SSH"],
    modes_fn = sshng_modes,
)]
pub struct Sshng {
    /// Cipher: 0 (3DES), 1 (AES-128), 3 (AES-128, EC key), 4 (AES-192), 5 (AES-256), 2 or 6 (AES-256 with bcrypt-pbkdf), 6 without rounds (DES)
    #[field(role = other, encoding = decimal)]
    pub cipher: u8,

    /// IV and salt (8 or 16 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Encrypted key data
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,

    /// bcrypt-pbkdf rounds (new format only)
    #[field(role = iterations, encoding = decimal)]
    pub rounds: Option<u32>,

    /// Start of the ciphertext in the data (new format only)
    #[field(role = other, encoding = decimal)]
    pub ciphertext_offset: Option<u32>,
}

const TAG: &str = "$sshng$";
const MAX_CIPHER: u32 = 6;
const MAX_DATA: usize = 65_536;
const HASHCAT_DATA: std::ops::RangeInclusive<usize> = 32..=32_768;
const JOHN_DATA: std::ops::RangeInclusive<usize> = 128..=8192;

fn sshng_modes(value: &Sshng) -> Vec<Mode> {
    let mut modes = Vec::new();
    let (mode, salt) = match (value.cipher, value.rounds) {
        (2 | 6, Some(_)) => (36800, 16),
        (0, _) => (22911, 8),
        (6, None) => (22921, 8),
        (1 | 3, _) => (22931, 16),
        (4, _) => (22941, 16),
        _ => (22951, 16),
    };
    let blocks = value.rounds.is_some() || value.data.len().is_multiple_of(salt);
    if value.salt.len() == salt && blocks && HASHCAT_DATA.contains(&value.data.len()) {
        modes.push(Mode::Hashcat(mode));
    }
    if JOHN_DATA.contains(&value.data.len()) {
        modes.extend(Sshng::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Sshng {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let cipher = fields.decimal_max("cipher", MAX_CIPHER)? as u8;
        let salt = fields.sized_hex("salt", 16)?;
        if salt.len() < 8 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "salt must be at least 8 bytes",
            ));
        }
        let mut value = Self {
            cipher,
            salt,
            data: fields.sized_hex("data", MAX_DATA)?,
            rounds: None,
            ciphertext_offset: None,
        };
        if !fields.is_done() {
            if !matches!(cipher, 2 | 6) {
                return Err(fields.error(
                    ParseErrorKind::InvalidCharacter,
                    "only ciphers 2 and 6 use bcrypt-pbkdf",
                ));
            }
            value.rounds = Some(fields.iterations()?);
            let offset: u32 = fields.decimal("ciphertext offset")?;
            if offset as usize + 16 > value.data.len() {
                return Err(fields.error(
                    ParseErrorKind::InvalidLength,
                    "ciphertext offset is past the last block",
                ));
            }
            value.ciphertext_offset = Some(offset);
        } else if cipher == 2 || (cipher == 6 && value.salt.len() != 8) {
            return Err(fields.error(ParseErrorKind::InvalidLength, "missing bcrypt-pbkdf rounds"));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Sshng {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut line = format!(
            "{TAG}{}${}${}${}${}",
            self.cipher,
            self.salt.len(),
            crate::format::hex(&self.salt),
            self.data.len(),
            crate::format::hex(&self.data)
        );
        if let (Some(rounds), Some(offset)) = (self.rounds, self.ciphertext_offset) {
            line.push_str(&format!("${rounds}${offset}"));
        }
        line
    }
}
