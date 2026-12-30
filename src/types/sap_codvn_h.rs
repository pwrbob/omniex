//! SAP CODVN H hashes, rendered as
//! `{x-<scheme>, <iterations>}<base64 payload>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// SAP CODVN H (PWDSALTEDHASH) hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SAP CODVN H",
    slug = "sap-codvn-h",
    hashcat = [40023, 40078, 40081, 40082], john = ["saph"],
    modes_fn = sap_codvn_h_modes,
)]
pub struct SapCodvnH {
    /// Scheme name (`issha`, `isSHA256`, `isSHA384` or `isSHA512`)
    #[field(role = other, encoding = ascii)]
    pub scheme: String,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Digest, whose size the scheme gives
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,

    /// Salt (at most 32 bytes; hashcat takes 192 for SHA-512)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,
}

/// Scheme, digest size, hashcat mode and longest salt hashcat takes.
const SCHEMES: [(&str, usize, u32, usize); 4] = [
    ("issha", 20, 40023, 16),
    ("isSHA256", 32, 40081, 32),
    ("isSHA384", 48, 40082, 32),
    ("isSHA512", 64, 40078, 192),
];
const HASHCAT_MIN_SALT: usize = 4;
const HASHCAT_MAX_ITERATIONS: u32 = 999_999;
const JOHN_MAX_SALT: usize = 32;

pub fn sap_codvn_h_modes(value: &SapCodvnH) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    for (scheme, size, mode, max_salt) in SCHEMES {
        if value.scheme != scheme || value.digest.len() != size {
            continue;
        }
        if (HASHCAT_MIN_SALT..=max_salt).contains(&value.salt.len())
            && value.iterations <= HASHCAT_MAX_ITERATIONS
        {
            modes.push(crate::Mode::Hashcat(mode));
        }
        if (1..=JOHN_MAX_SALT).contains(&value.salt.len()) {
            modes.extend(SapCodvnH::DESCRIPTOR.john_modes());
        }
    }
    modes
}

impl Parse for SapCodvnH {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "{x-", 0)?;
        let (scheme, rest, rest_offset) = parse::split_once(rest, ',', 3)?;
        let rest = rest.strip_prefix(' ').ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                rest_offset,
                "expected a space after the SAP scheme",
            )
        })?;
        let rest_offset = rest_offset + 1;
        let iterations_text = rest.split_once('}').ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                rest_offset,
                "expected a closing brace",
            )
        })?;
        let iterations = parse::iterations(iterations_text.0, rest_offset)?;
        let Some((_, size, _, max_salt)) = SCHEMES.into_iter().find(|(name, ..)| *name == scheme)
        else {
            return Err(parse::error(
                ParseErrorKind::Unsupported,
                3,
                "the scheme must be issha, isSHA256, isSHA384 or isSHA512",
            ));
        };
        let offset = rest_offset + iterations_text.0.len() + 1;
        let payload = parse::decode_base64(iterations_text.1, offset)?;
        let limit = size + max_salt.max(JOHN_MAX_SALT);
        if !(size + 1..=limit).contains(&payload.len()) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                offset,
                format!("the digest and salt must be {} to {limit} bytes", size + 1),
            ));
        }
        let (digest, salt) = payload.split_at(size);
        Ok(Self {
            scheme: scheme.to_owned(),
            iterations,
            digest: digest.to_vec(),
            salt: salt.to_vec(),
        })
    }
}

impl Render for SapCodvnH {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{{x-{}, {}}}{}",
            self.scheme,
            self.iterations,
            crate::format::base64([self.digest.as_slice(), &self.salt].concat())
        )
    }
}
