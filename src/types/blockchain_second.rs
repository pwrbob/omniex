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
    /// `dpasswordhash`, the iterated SHA-256 of the salt and the password
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],

    /// Shared key of the wallet, a UUID in binary
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// SHA-256 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// CRC-32 of the bytes before it, which hashcat does not check
    #[field(role = other, encoding = decimal)]
    pub checksum: u32,
}

const SIGNATURE: &[u8; 3] = b"bs:";
const PAYLOAD_LEN: usize = 59;

impl BlockchainSecond {
    /// Builds a hash with its checksum.
    #[must_use]
    pub fn new(digest: [u8; 32], salt: [u8; 16], iterations: u32) -> Self {
        let mut hash = Self {
            digest,
            salt,
            iterations,
            checksum: 0,
        };
        hash.checksum = hash.expected_checksum();
        hash
    }

    /// The CRC-32 that the other fields give.
    #[must_use]
    pub fn expected_checksum(&self) -> u32 {
        let payload = self.payload();
        !payload[..PAYLOAD_LEN - 4]
            .iter()
            .fold(u32::MAX, |crc, byte| {
                (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
                    (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
                })
            })
    }

    fn payload(&self) -> Vec<u8> {
        [
            SIGNATURE.as_slice(),
            &self.digest,
            &self.salt,
            &self.iterations.to_le_bytes(),
            &self.checksum.to_le_bytes(),
        ]
        .concat()
    }
}

impl Parse for BlockchainSecond {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let payload = parse::decode_base64(input, 0)?;
        if payload.len() != PAYLOAD_LEN || !payload.starts_with(SIGNATURE) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "expected `bs:` and 56 bytes of digest, salt, iterations and checksum",
            ));
        }
        let number =
            |at: usize| u32::from_le_bytes(payload[at..at + 4].try_into().expect("four bytes"));
        let iterations = number(51);
        if iterations == 0 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "the iteration count must not be 0",
            ));
        }
        Ok(Self {
            digest: payload[3..35].try_into().expect("32 bytes"),
            salt: payload[35..51].try_into().expect("16 bytes"),
            iterations,
            checksum: number(55),
        })
    }
}

impl Render for BlockchainSecond {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        crate::format::base64(self.payload())
    }
}
