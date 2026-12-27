//! MEGA password-protected links, rendered as `P!` and base64url data.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// MEGA password-protected link (PBKDF2-HMAC-SHA512, 100000 iterations).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "MEGA password-protected link",
    slug = "mega",
    hashcat = [33400],
)]
pub struct Mega {
    /// Link kind: 0 (folder) or 1 (file)
    #[field(role = other, encoding = decimal)]
    pub kind: u8,

    /// Public file or folder handle
    #[field(role = other, encoding = hex)]
    pub handle: [u8; 6],

    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// Encrypted key (16 bytes for a folder, 32 for a file)
    #[field(role = ciphertext, encoding = hex)]
    pub encrypted_key: Vec<u8>,

    /// HMAC-SHA256 of the preceding data
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 32],
}

const TAG: &str = "P!";
/// Algorithm byte of current links, the only one hashcat loads.
const ALGORITHM: u8 = 2;

fn split(data: &[u8]) -> Option<Mega> {
    let (header, rest) = data.split_first_chunk::<2>()?;
    let (handle, rest) = rest.split_first_chunk()?;
    let (salt, rest) = rest.split_first_chunk()?;
    let (encrypted_key, mac) = rest.split_last_chunk()?;
    let key_len = match header {
        [ALGORITHM, 0] => 16,
        [ALGORITHM, 1] => 32,
        _ => return None,
    };
    (encrypted_key.len() == key_len).then(|| Mega {
        kind: header[1],
        handle: *handle,
        salt: *salt,
        encrypted_key: encrypted_key.to_vec(),
        mac: *mac,
    })
}

impl Parse for Mega {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, TAG, 0)?;
        let data = URL_SAFE_NO_PAD.decode(text).map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidBase64,
                TAG.len(),
                "invalid base64url",
            )
        })?;
        split(&data).ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidLength,
                TAG.len(),
                "not a version 2 file or folder link of the right length",
            )
        })
    }
}

impl Render for Mega {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let data = [
            &[ALGORITHM, self.kind][..],
            &self.handle,
            &self.salt,
            &self.encrypted_key,
            &self.mac,
        ]
        .concat();
        format!("{TAG}{}", URL_SAFE_NO_PAD.encode(data))
    }
}
