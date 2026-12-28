//! scrypt crypt(3) hashes, rendered as `$7$<parameters><salt>$<digest>`.

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// scrypt hash in the crypt(3) format.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "scryptcrypt",
    slug = "scryptcrypt",
    hashcat = [36300],
    john = ["scrypt"],
    modes_fn = scryptcrypt_modes,
)]
pub struct Scryptcrypt {
    /// Binary logarithm of the CPU/memory cost (1 to 31)
    #[field(role = iterations, encoding = decimal)]
    pub log_n: u8,

    /// Block size parameter
    #[field(role = other, encoding = decimal)]
    pub r: u32,

    /// Parallelization parameter
    #[field(role = other, encoding = decimal)]
    pub p: u32,

    /// Salt (at most 197 characters, may be empty)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 43-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const TAG: &str = "$7$";
/// The crypt(3) base64 alphabet.
const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// One character for the cost and five for each other parameter.
const PARAMETERS_LEN: usize = 11;
/// John reads lines of at most 255 characters.
const MAX_SALT: usize = 197;
const HASHCAT_MAX_SALT: usize = 64;
const DIGEST_LEN: usize = 43;

fn scryptcrypt_modes(value: &Scryptcrypt) -> Vec<Mode> {
    let mut modes = Vec::new();
    if (1..=HASHCAT_MAX_SALT).contains(&value.salt.len()) {
        modes.push(Mode::Hashcat(36300));
    }
    modes.extend(Scryptcrypt::DESCRIPTOR.john_modes());
    modes
}

/// Reads a number stored six bits per character, least significant first.
fn decode(text: &str) -> u32 {
    text.bytes()
        .rev()
        .filter_map(|byte| ALPHABET.iter().position(|other| *other == byte))
        .fold(0, |number, value| number << 6 | value as u32)
}

fn encode(number: u32, len: usize) -> String {
    (0..len)
        .map(|index| char::from(ALPHABET[(number >> (6 * index) & 63) as usize]))
        .collect()
}

impl Parse for Scryptcrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let setting = fields.text("parameters")?;
        let base = fields.offset();
        let (parameters, salt) = setting
            .split_at_checked(PARAMETERS_LEN)
            .ok_or_else(|| fields.error(ParseErrorKind::InvalidLength, "truncated parameters"))?;
        parse::check_crypt64(parameters, base, PARAMETERS_LEN, "parameters")?;
        let log_n = decode(&parameters[..1]);
        let (r, p) = (decode(&parameters[1..6]), decode(&parameters[6..]));
        if !(1..=31).contains(&log_n) || r == 0 || p == 0 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "scrypt parameters are out of range",
            ));
        }
        parse::check_text_length(salt, base + PARAMETERS_LEN, MAX_SALT, "salt")?;
        let digest = fields.text("digest")?;
        parse::check_crypt64(digest, fields.offset(), DIGEST_LEN, "digest")?;
        fields.finish()?;
        Ok(Self {
            log_n: log_n as u8,
            r,
            p,
            salt: salt.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

impl Render for Scryptcrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}{}{}{}${}",
            encode(u32::from(self.log_n), 1),
            encode(self.r, 5),
            encode(self.p, 5),
            self.salt,
            self.digest
        )
    }
}
