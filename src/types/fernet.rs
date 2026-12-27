//! Fernet tokens, rendered as URL-safe base64.

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Fernet token whose key is the SHA256 of a password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Fernet (key = SHA256($pass))",
    slug = "fernet",
    hashcat = [40083],
)]
pub struct Fernet {
    /// Unix time of the token
    #[field(role = other, encoding = decimal)]
    pub timestamp: u64,

    /// 16-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// Ciphertext (whole AES blocks)
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,

    /// HMAC-SHA256 of the preceding data
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 32],
}

const VERSION: u8 = 0x80;
const MAX_LEN: usize = 376;

fn split(data: &[u8]) -> Option<Fernet> {
    let rest = data.strip_prefix(&[VERSION])?;
    let (timestamp, rest) = rest.split_first_chunk()?;
    let (iv, rest) = rest.split_first_chunk()?;
    let (ciphertext, mac) = rest.split_last_chunk()?;
    (!ciphertext.is_empty() && ciphertext.len().is_multiple_of(16)).then(|| Fernet {
        timestamp: u64::from_be_bytes(*timestamp),
        iv: *iv,
        ciphertext: ciphertext.to_vec(),
        mac: *mac,
    })
}

impl Parse for Fernet {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = input.trim_end_matches('=');
        if input.len() > MAX_LEN || !matches!(input.len() - text.len(), 0..=2) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                input.len(),
                format!("a Fernet token is at most {MAX_LEN} characters"),
            ));
        }
        let data = URL_SAFE_NO_PAD.decode(text).map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidBase64,
                0,
                "invalid Fernet token encoding",
            )
        })?;
        split(&data).ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "invalid Fernet token structure",
            )
        })
    }
}

impl Render for Fernet {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let data = [
            &[VERSION][..],
            &self.timestamp.to_be_bytes(),
            &self.iv,
            &self.ciphertext,
            &self.mac,
        ]
        .concat();
        URL_SAFE.encode(data)
    }
}
