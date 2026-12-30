//! Armory wallet hashes, rendered as base64 of `ar:` and the fields below,
//! followed by their CRC-32.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Armory wallet key, derived with Armory's memory-hard ROMix over SHA-512.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "Armory", slug = "armory", hashcat = [], john = ["armory"])]
pub struct Armory {
    /// 20-byte hash of the address
    #[field(role = digest, encoding = hex)]
    pub address: [u8; 20],

    /// Encrypted private key
    #[field(role = ciphertext, encoding = hex)]
    pub private_key: [u8; 32],

    /// 16-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// Memory of the key derivation, in bytes (a power of two)
    #[field(role = other, encoding = decimal)]
    pub memory: u32,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 32-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],
}

const TAG: &[u8] = b"ar:";
const PAYLOAD_LEN: usize = 115;
const TEXT_LEN: usize = PAYLOAD_LEN.div_ceil(3) * 4;

impl Armory {
    /// Whether John accepts a memory size.
    pub(crate) fn memory_fits(memory: u32) -> bool {
        memory >= 1024 && memory.is_power_of_two()
    }
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
        })
    })
}

impl Parse for Armory {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        parse::strip_prefix(input, "YXI6", 0)?;
        if input.len() != TEXT_LEN {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                format!("an Armory hash has {TEXT_LEN} characters"),
            ));
        }
        let payload = parse::decode_base64(input, 0)?;
        let invalid = |message: &str| parse::error(ParseErrorKind::InvalidCharacter, 0, message);
        let (data, crc) = payload
            .split_last_chunk::<4>()
            .filter(|_| payload.len() == PAYLOAD_LEN)
            .ok_or_else(|| invalid("an Armory hash holds 115 bytes"))?;
        if crc32(data) != u32::from_le_bytes(*crc) {
            return Err(invalid("the checksum of the Armory hash is wrong"));
        }
        let mut rest = &data[TAG.len()..];
        let value = Self {
            address: take(&mut rest),
            private_key: take(&mut rest),
            iv: take(&mut rest),
            memory: u32::from_le_bytes(take(&mut rest)),
            iterations: u32::from_le_bytes(take(&mut rest)),
            salt: take(&mut rest),
        };
        if !Self::memory_fits(value.memory) {
            return Err(invalid(
                "the memory of an Armory hash is a power of two of 1024 bytes or more",
            ));
        }
        Ok(value)
    }
}

/// Takes the next field of a payload whose length was checked.
fn take<const N: usize>(rest: &mut &[u8]) -> [u8; N] {
    let (field, tail) = rest
        .split_first_chunk()
        .expect("the payload has its length");
    *rest = tail;
    *field
}

impl Render for Armory {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut payload = Vec::with_capacity(PAYLOAD_LEN);
        payload.extend_from_slice(TAG);
        payload.extend_from_slice(&self.address);
        payload.extend_from_slice(&self.private_key);
        payload.extend_from_slice(&self.iv);
        payload.extend_from_slice(&self.memory.to_le_bytes());
        payload.extend_from_slice(&self.iterations.to_le_bytes());
        payload.extend_from_slice(&self.salt);
        payload.extend_from_slice(&crc32(&payload).to_le_bytes());
        crate::format::base64(&payload)
    }
}
