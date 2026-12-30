//! Blockchain wallet second passwords, rendered as a base64 blob.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Blockchain wallet second-password hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Blockchain, My Wallet, Second Password",
    slug = "blockchain-second",
    hashcat = [40040]
)]
pub struct BlockchainSecond {
    /// `bs:`, 32-byte digest, 16-byte salt, iteration count and CRC-32
    #[field(role = salt, encoding = base64)]
    pub payload: Vec<u8>,
}

const PAYLOAD_LEN: usize = 59;

impl Parse for BlockchainSecond {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let payload = parse::decode_base64(input, 0)?;
        if payload.len() != PAYLOAD_LEN || !payload.starts_with(b"bs:") {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "expected `bs:` and 56 bytes of digest, salt, iterations and checksum",
            ));
        }
        Ok(Self { payload })
    }
}

impl Render for BlockchainSecond {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::base64(&self.payload)
    }
}
