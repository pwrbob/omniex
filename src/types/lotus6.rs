//! Lotus Notes/Domino 6 hashes, rendered as `(G<19 characters>)`.

use base64::Engine;
use base64::alphabet::Alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Lotus Notes/Domino 6 hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Lotus Notes/Domino 6",
    slug = "lotus6",
    hashcat = [8700],
    john = ["dominosec"],
)]
pub struct Lotus6 {
    /// 5-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 5],

    /// First 9 bytes of the digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 9],

    /// Next 2 bits of the digest (not checked by the tools)
    #[field(role = other, encoding = decimal)]
    pub digest_bits: u8,
}

const ALPHABET: Alphabet =
    match Alphabet::new("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/") {
        Ok(alphabet) => alphabet,
        Err(_) => panic!("the Domino alphabet has 64 characters"),
    };

const LOTUS64: GeneralPurpose = GeneralPurpose::new(
    &ALPHABET,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

const TEXT_LEN: usize = 19;

/// Domino stores the fourth salt byte increased by four.
const SALT_SHIFT: u8 = 4;

/// Strips the parentheses and the version letter from a Domino hash.
pub(super) fn payload(input: &str, version: char, len: usize) -> Result<&str, ParseError> {
    if input.is_empty() {
        return Err(parse::empty());
    }
    let prefix = format!("({version}");
    let payload = parse::strip_prefix(input, &prefix, 0)?
        .strip_suffix(')')
        .ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                input.len(),
                "expected a closing parenthesis",
            )
        })?;
    if payload.len() != len {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            prefix.len(),
            format!("expected {len} characters between the parentheses"),
        ));
    }
    Ok(payload)
}

/// Decodes a payload and undoes the shift of the fourth byte.
pub(super) fn decode(payload: &str) -> Result<Vec<u8>, ParseError> {
    let mut bytes = LOTUS64.decode(payload).map_err(|_| {
        parse::error(
            ParseErrorKind::InvalidBase64,
            2,
            "invalid character in a Domino hash",
        )
    })?;
    bytes[3] = bytes[3].wrapping_sub(SALT_SHIFT);
    Ok(bytes)
}

/// Encodes salt and digest bytes with the shift of the fourth byte.
pub(super) fn encode(mut bytes: Vec<u8>) -> String {
    bytes[3] = bytes[3].wrapping_add(SALT_SHIFT);
    LOTUS64.encode(bytes)
}

impl Parse for Lotus6 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let payload = payload(input, 'G', TEXT_LEN)?;
        // The 19 characters hold 14 bytes and two bits; the digit `0` completes
        // a fifteenth byte with those bits at the top.
        let bytes = decode(&format!("{payload}0"))?;
        let mut salt = [0; 5];
        let mut digest = [0; 9];
        salt.copy_from_slice(&bytes[..5]);
        digest.copy_from_slice(&bytes[5..14]);
        Ok(Self {
            salt,
            digest,
            digest_bits: bytes[14] >> 6,
        })
    }
}

impl Render for Lotus6 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut bytes = [&self.salt[..], &self.digest].concat();
        bytes.push(self.digest_bits << 6);
        let text = encode(bytes);
        format!("(G{})", &text[..TEXT_LEN])
    }
}
