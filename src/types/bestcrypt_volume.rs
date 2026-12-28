//! BestCrypt Volume Encryption headers, rendered as
//! `$bcve$<version>$<cipher>$<salt>$<encrypted header>` with a two-digit cipher
//! ID, or one digit where it fits for John.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// BestCrypt Volume Encryption headers: version 3 derives the key with
/// PBKDF2 from an 8-byte salt, version 4 with scrypt from a 24-byte salt.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "BestCrypt Volume Encryption",
    slug = "bestcrypt-volume",
    hashcat = [23900, 24000],
    john = ["BestCryptVE4"],
    modes_fn = bestcrypt_volume_modes,
)]
pub struct BestcryptVolume {
    /// Header version (3 or 4)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Cipher ID (8 AES, 9 Twofish, 10 Serpent, 11 RC6, 15 Camellia)
    #[field(role = other, encoding = decimal)]
    pub cipher: u8,

    /// Salt (8 bytes for version 3, 24 for version 4)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// 96-byte encrypted header
    #[field(role = ciphertext, encoding = hex)]
    pub data: [u8; 96],
}

const TAG: &str = "$bcve$";

/// John's format reads version 4 headers, and not their RC6 cipher.
pub fn bestcrypt_volume_modes(value: &BestcryptVolume) -> Vec<crate::Mode> {
    match value.version {
        3 => vec![crate::Mode::Hashcat(23900)],
        4 if matches!(value.cipher, 8 | 9 | 10 | 15) => vec![
            crate::Mode::Hashcat(24000),
            crate::Mode::John("BestCryptVE4"),
        ],
        4 => vec![crate::Mode::Hashcat(24000)],
        _ => Vec::new(),
    }
}

impl Parse for BestcryptVolume {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let fields = parse::split_fields(rest, '$', 4)?;
        let field = |index: usize| (fields[index].0, TAG.len() + fields[index].1);
        let (version, salt_length) = match field(0).0 {
            "3" => (3, 8),
            "4" => (4, 24),
            _ => {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    TAG.len(),
                    "BestCrypt volume header versions are 3 and 4",
                ));
            }
        };
        let (cipher, cipher_offset) = field(1);
        if !(1..=2).contains(&cipher.len()) || !cipher.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                cipher_offset,
                "the BestCrypt cipher ID is one or two decimal digits",
            ));
        }
        let salt = parse::decode_hex(field(2).0, field(2).1)?;
        if salt.len() != salt_length {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                field(2).1,
                format!("BestCrypt version {version} salts are {salt_length} bytes"),
            ));
        }
        Ok(Self {
            version,
            cipher: parse::decimal(cipher, cipher_offset, "BestCrypt cipher ID")?,
            salt,
            data: parse::decode_hex_field::<96>(field(3).0, field(3).1, "encrypted header")?,
        })
    }
}

impl Render for BestcryptVolume {
    /// hashcat reads the cipher ID as two digits; John's own lines write one.
    fn render_value(&self, opts: &RenderOptions) -> String {
        let cipher = if opts.tool == crate::Tool::John {
            self.cipher.to_string()
        } else {
            format!("{:02}", self.cipher)
        };
        format!(
            "{TAG}{}${cipher}${}${}",
            self.version,
            crate::format::hex(&self.salt),
            crate::format::hex(self.data)
        )
    }
}
