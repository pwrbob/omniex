//! BitShares wallet keys and backups, rendered as
//! `$BitShares$<payload type>*<hex payload>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// BitShares 2 wallet payloads in John's serialization.
///
/// Type 0 is the last two AES-CBC blocks of a wallet's `encryption_key`: the
/// key is SHA-512 of the password, and the last block decrypts to padding.
/// Type 1 is a backup file: a 33-byte public key followed by AES-CBC data
/// keyed through ECDH with SHA-256 of the password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "BitShares payload", slug = "bitshares-payload", hashcat = [], john = ["bitshares"])]
pub struct BitsharesJohn {
    /// Payload type (`0` wallet key, `1` backup)
    #[field(role = other, encoding = decimal)]
    pub payload_type: u8,

    /// Encrypted payload
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$BitShares$";
const BLOCK: usize = 16;
const BACKUP_PUBLIC_KEY: usize = 33;

impl BitsharesJohn {
    /// John's largest payload, in bytes.
    pub const MAX_PAYLOAD: usize = 1024;

    /// Why John would not load a payload of this type and length, if it would not.
    pub fn payload_error(payload_type: u8, length: usize) -> Option<&'static str> {
        if length > Self::MAX_PAYLOAD {
            return Some("John reads BitShares payloads of at most 1024 bytes");
        }
        match payload_type {
            0 if length < 2 * BLOCK || !length.is_multiple_of(BLOCK) => {
                Some("a wallet key payload is two or more 16-byte AES blocks")
            }
            1 if length < 256 || !(length - BACKUP_PUBLIC_KEY).is_multiple_of(BLOCK) => {
                Some("a backup payload is a 33-byte public key and AES blocks, 256 bytes or more")
            }
            0 | 1 => None,
            _ => Some("BitShares payload types are 0 and 1"),
        }
    }
}

impl Parse for BitsharesJohn {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let (kind, data, data_offset) = parse::split_once(rest, '*', TAG.len())?;
        let payload_type = match kind {
            "0" => 0,
            "1" => 1,
            _ => {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    TAG.len(),
                    "BitShares payload types are 0 and 1",
                ));
            }
        };
        let data = parse::decode_hex(data, data_offset)?;
        if let Some(message) = Self::payload_error(payload_type, data.len()) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                data_offset,
                message,
            ));
        }
        Ok(Self { payload_type, data })
    }
}

impl Render for BitsharesJohn {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}",
            self.payload_type,
            crate::format::hex(&self.data)
        )
    }
}
