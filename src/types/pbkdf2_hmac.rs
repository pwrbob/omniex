//! Generic PBKDF2-HMAC, rendered for hashcat as
//! `<hash>:<iterations>:<base64 salt>:<base64 digest>` and for John as
//! `$pbkdf2-hmac-<hash>$<iterations>$<hex salt>$<hex digest>`, except SHA-256,
//! which John reads in passlib's `$pbkdf2-sha256$` form, and SHA-512, which
//! John separates with dots.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// PBKDF2-HMAC hashes with an explicit hash function.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "PBKDF2-HMAC",
    slug = "pbkdf2-hmac",
    hashcat = [40031, 40032, 40024, 40034],
    john = [
        "PBKDF2-HMAC-MD4",
        "PBKDF2-HMAC-MD5",
        "PBKDF2-HMAC-SHA1",
        "PBKDF2-HMAC-SHA256",
        "PBKDF2-HMAC-SHA512",
    ],
    modes_fn = pbkdf2_hmac_modes,
)]
pub struct Pbkdf2Hmac {
    /// HMAC hash function
    #[field(role = other, encoding = ascii)]
    pub prf: Pbkdf2Prf,

    /// Iteration count (at least 1)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 256 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Derived key, 16 to 256 bytes
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

/// The hash function PBKDF2 uses in its HMAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pbkdf2Prf {
    /// MD4.
    Md4,
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

impl Pbkdf2Prf {
    /// Every hash function.
    pub const ALL: [Self; 5] = [Self::Md4, Self::Md5, Self::Sha1, Self::Sha256, Self::Sha512];

    /// Lower-case name, also hashcat's signature.
    pub fn name(self) -> &'static str {
        match self {
            Self::Md4 => "md4",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    fn hashcat_mode(self) -> Option<u32> {
        match self {
            Self::Md4 => None,
            Self::Md5 => Some(40031),
            Self::Sha1 => Some(40032),
            Self::Sha256 => Some(40024),
            Self::Sha512 => Some(40034),
        }
    }

    /// The most iteration digits hashcat's tokenizer takes.
    fn hashcat_iteration_digits(self) -> usize {
        if self == Self::Md5 { 6 } else { 8 }
    }

    fn john_format(self) -> &'static str {
        match self {
            Self::Md4 => "PBKDF2-HMAC-MD4",
            Self::Md5 => "PBKDF2-HMAC-MD5",
            Self::Sha1 => "PBKDF2-HMAC-SHA1",
            Self::Sha256 => "PBKDF2-HMAC-SHA256",
            Self::Sha512 => "PBKDF2-HMAC-SHA512",
        }
    }

    fn john_tag(self) -> &'static str {
        match self {
            Self::Md4 => "$pbkdf2-hmac-md4$",
            Self::Md5 => "$pbkdf2-hmac-md5$",
            Self::Sha1 => "$pbkdf2-hmac-sha1$",
            Self::Sha256 => "$pbkdf2-sha256$",
            Self::Sha512 => "$pbkdf2-hmac-sha512$",
        }
    }

    /// John's salt limit: three hash blocks, or one SHA-512 block, less the
    /// block counter.
    fn john_max_salt(self) -> usize {
        if self == Self::Sha512 { 107 } else { 179 }
    }

    /// The digest lengths John accepts; it compares the first hash output and
    /// checks up to four of them.
    fn john_digest(self) -> std::ops::RangeInclusive<usize> {
        match self {
            Self::Md4 | Self::Md5 => 16..=64,
            Self::Sha1 => 20..=80,
            Self::Sha256 => 32..=32,
            Self::Sha512 => 64..=256,
        }
    }

    /// John's line limit: the tag, six iteration digits, the largest salt and
    /// the largest digest with their separators.
    fn john_max_line(self) -> usize {
        let tag = self.john_tag().len();
        match self {
            Self::Md4 | Self::Md5 => tag + 6 + 1 + 2 * 179 + 1 + 2 * 64,
            Self::Sha1 => tag + 6 + 1 + 2 * 179 + 1 + 2 * 80,
            Self::Sha256 => {
                tag + 6 + 1 + (179 * 4usize).div_ceil(3) + 1 + (128 * 4usize).div_ceil(3)
            }
            Self::Sha512 => tag + 6 + 1 + 2 * 107 + 1 + 2 * 256,
        }
    }
}

impl AsRef<[u8]> for Pbkdf2Prf {
    fn as_ref(&self) -> &[u8] {
        self.name().as_bytes()
    }
}

const MAX_SALT: usize = 256;
const MIN_DIGEST: usize = 16;
const MAX_DIGEST: usize = 256;
/// hashcat's base64 digest token holds at most 256 characters.
const HASHCAT_MAX_DIGEST: usize = 192;

/// Selects the hashcat mode and John format of the hash function, each when
/// the values fit that tool's parser.
pub fn pbkdf2_hmac_modes(value: &Pbkdf2Hmac) -> Vec<Mode> {
    let prf = value.prf;
    let mut modes = Vec::new();
    if let Some(mode) = prf.hashcat_mode()
        && value.iterations.to_string().len() <= prf.hashcat_iteration_digits()
        && value.digest.len() <= HASHCAT_MAX_DIGEST
    {
        modes.push(Mode::Hashcat(mode));
    }
    let signed_iterations =
        !matches!(prf, Pbkdf2Prf::Md4 | Pbkdf2Prf::Md5) || i32::try_from(value.iterations).is_ok();
    // John reads a 14-character salt at 20000 iterations as a Cisco type 8
    // salt and uses its text instead of decoding it.
    let cisco8 = prf == Pbkdf2Prf::Sha256
        && value.iterations == 20000
        && crate::format::adapted_base64(&value.salt).len() == 14;
    if signed_iterations
        && !cisco8
        && value.salt.len() <= prf.john_max_salt()
        && prf.john_digest().contains(&value.digest.len())
        && john(value).len() <= prf.john_max_line()
    {
        modes.push(Mode::John(prf.john_format()));
    }
    modes
}

fn john(value: &Pbkdf2Hmac) -> String {
    let prf = value.prf;
    match prf {
        Pbkdf2Prf::Sha256 => format!(
            "{}{}${}${}",
            prf.john_tag(),
            value.iterations,
            crate::format::adapted_base64(&value.salt),
            crate::format::adapted_base64(&value.digest)
        ),
        Pbkdf2Prf::Sha512 => format!(
            "{}{}.{}.{}",
            prf.john_tag(),
            value.iterations,
            crate::format::hex(&value.salt),
            crate::format::hex(&value.digest)
        ),
        _ => format!(
            "{}{}${}${}",
            prf.john_tag(),
            value.iterations,
            crate::format::hex(&value.salt),
            crate::format::hex(&value.digest)
        ),
    }
}

fn parse_iterations(text: &str, offset: usize) -> Result<u32, ParseError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            "invalid PBKDF2 iteration count",
        ));
    }
    match text.parse::<u32>() {
        Ok(0) | Err(_) => Err(parse::error(
            ParseErrorKind::InvalidLength,
            offset,
            "PBKDF2 iteration count must be between 1 and 4294967295",
        )),
        Ok(iterations) => Ok(iterations),
    }
}

fn check_lengths(
    salt: &[u8],
    salt_offset: usize,
    digest: &[u8],
    digest_offset: usize,
) -> Result<(), ParseError> {
    if salt.len() > MAX_SALT {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            salt_offset,
            format!("PBKDF2 salt must be at most {MAX_SALT} bytes"),
        ));
    }
    if !(MIN_DIGEST..=MAX_DIGEST).contains(&digest.len()) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            digest_offset,
            format!("PBKDF2 digest must be {MIN_DIGEST} to {MAX_DIGEST} bytes"),
        ));
    }
    Ok(())
}

fn parse_hashcat(input: &str) -> Option<Result<Pbkdf2Hmac, ParseError>> {
    let (name, rest) = input.split_once(':')?;
    let prf = Pbkdf2Prf::ALL
        .into_iter()
        .find(|prf| prf.hashcat_mode().is_some() && prf.name() == name)?;
    let base = name.len() + 1;
    Some((|| {
        let fields = parse::split_fields(rest, ':', 3)?;
        let iterations = parse_iterations(fields[0].0, base + fields[0].1)?;
        let salt = if fields[1].0.is_empty() {
            Vec::new()
        } else {
            parse::decode_base64(fields[1].0, base + fields[1].1)?
        };
        let digest = parse::decode_base64(fields[2].0, base + fields[2].1)?;
        check_lengths(&salt, base + fields[1].1, &digest, base + fields[2].1)?;
        Ok(Pbkdf2Hmac {
            prf,
            iterations,
            salt,
            digest,
        })
    })())
}

fn parse_john(input: &str) -> Result<Pbkdf2Hmac, ParseError> {
    let Some(prf) = Pbkdf2Prf::ALL
        .into_iter()
        .find(|prf| input.starts_with(prf.john_tag()))
    else {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            0,
            "expected `<hash>:` or a `$pbkdf2-` tag",
        ));
    };
    let base = prf.john_tag().len();
    let rest = &input[base..];
    let separator = match prf {
        Pbkdf2Prf::Sha256 => '$',
        Pbkdf2Prf::Sha512 => '.',
        _ if rest.contains('.') => '.',
        _ => '$',
    };
    let fields = parse::split_fields(rest, separator, 3)?;
    let iterations = parse_iterations(fields[0].0, base + fields[0].1)?;
    let (salt, digest) = if prf == Pbkdf2Prf::Sha256 {
        let salt = if fields[1].0.is_empty() {
            Vec::new()
        } else {
            parse::decode_adapted_base64(fields[1].0, base + fields[1].1)?
        };
        (
            salt,
            parse::decode_adapted_base64(fields[2].0, base + fields[2].1)?,
        )
    } else {
        (
            parse::decode_hex(fields[1].0, base + fields[1].1)?,
            parse::decode_hex(fields[2].0, base + fields[2].1)?,
        )
    };
    check_lengths(&salt, base + fields[1].1, &digest, base + fields[2].1)?;
    Ok(Pbkdf2Hmac {
        prf,
        iterations,
        salt,
        digest,
    })
}

impl Parse for Pbkdf2Hmac {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        match parse_hashcat(input) {
            Some(result) => result,
            None => parse_john(input),
        }
    }
}

impl Render for Pbkdf2Hmac {
    fn render_value(&self, opts: &RenderOptions) -> String {
        match self.prf.hashcat_mode() {
            Some(_) if opts.tool == Tool::Hashcat => format!(
                "{}:{}:{}:{}",
                self.prf.name(),
                self.iterations,
                crate::format::base64(&self.salt),
                crate::format::base64(&self.digest)
            ),
            _ => john(self),
        }
    }
}
