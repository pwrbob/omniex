//! Lotus Notes/Domino 8 hashes, rendered as `(H<48 characters>)`.

use super::lotus6::{decode, encode, payload};
use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Lotus Notes/Domino 8 hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Lotus Notes/Domino 8",
    slug = "lotus8",
    hashcat = [9100],
    john = ["dominosec8"],
    modes_fn = lotus8_modes,
)]
pub struct Lotus8 {
    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// PBKDF2-HMAC-SHA1 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 2 characters after the iteration count (not checked by the tools)
    #[field(role = other, encoding = hex)]
    pub marker: [u8; 2],

    /// First 8 bytes of the digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 8],
}

const TEXT_LEN: usize = 48;
const ITERATIONS: std::ops::Range<usize> = 16..26;

fn lotus8_modes(value: &Lotus8) -> Vec<Mode> {
    let mut modes = vec![Mode::Hashcat(9100)];
    if value.iterations <= i32::MAX as u32 {
        modes.extend(Lotus8::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Lotus8 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let bytes = decode(payload(input, 'H', TEXT_LEN)?)?;
        let iterations = std::str::from_utf8(&bytes[ITERATIONS]).map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                2,
                "iteration count must be a decimal number",
            )
        })?;
        let mut value = Self {
            salt: [0; 16],
            iterations: parse::iterations(iterations, 2)?,
            marker: [0; 2],
            digest: [0; 8],
        };
        value.salt.copy_from_slice(&bytes[..16]);
        value.marker.copy_from_slice(&bytes[26..28]);
        value.digest.copy_from_slice(&bytes[28..]);
        Ok(value)
    }
}

impl Render for Lotus8 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let bytes = [
            &self.salt[..],
            format!("{:010}", self.iterations).as_bytes(),
            &self.marker,
            &self.digest,
        ]
        .concat();
        format!("(H{})", encode(bytes))
    }
}
