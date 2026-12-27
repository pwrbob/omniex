//! Bitcoin address checks shared by the types that attack an address.

use sha2::{Digest, Sha256};

/// Kind of output script an address stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressKind {
    /// Base58 address of a public key hash
    P2pkh,
    /// Base58 address of a script hash
    P2sh,
    /// Bech32 address of a public key hash
    P2wpkh,
}

const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATOR: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];
/// Version, 32 characters of a 20-byte program and 6 of checksum.
const P2WPKH_LEN: usize = 39;
const MAX_BASE58_LEN: usize = 35;

/// Checks an address of the main network, or of a test network when
/// `testnet` is set, and returns its kind.
pub(crate) fn kind(address: &str, testnet: bool) -> Option<AddressKind> {
    if let Some((prefix, data)) = address.rsplit_once('1')
        && matches!(prefix.to_ascii_lowercase().as_str(), "bc" | "tb" | "bcrt")
    {
        let mixed = address.bytes().any(|byte| byte.is_ascii_lowercase())
            && address.bytes().any(|byte| byte.is_ascii_uppercase());
        let network = testnet || prefix.eq_ignore_ascii_case("bc");
        return (!mixed && network && bech32(&prefix.to_ascii_lowercase(), data))
            .then_some(AddressKind::P2wpkh);
    }
    match (base58(address)?, testnet) {
        (0x00, _) | (0x6f, true) => Some(AddressKind::P2pkh),
        (0x05, _) | (0xc4, true) => Some(AddressKind::P2sh),
        _ => None,
    }
}

/// Decodes a 25-byte base58check payload and returns its version.
fn base58(address: &str) -> Option<u8> {
    if address.len() > MAX_BASE58_LEN {
        return None;
    }
    let mut bytes = [0u8; 25];
    for character in address.bytes() {
        let mut carry = BASE58.iter().position(|other| *other == character)?;
        for byte in bytes.iter_mut().rev() {
            carry += usize::from(*byte) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return None;
        }
    }
    let ones = address.bytes().take_while(|byte| *byte == b'1').count();
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let (payload, checksum) = bytes.split_at(21);
    let digest = Sha256::digest(Sha256::digest(payload));
    (ones == zeros && digest[..4] == *checksum).then_some(bytes[0])
}

/// Checks a version 0 witness address of a 20-byte program.
fn bech32(prefix: &str, data: &str) -> bool {
    let Some(values) = data
        .bytes()
        .map(|byte| {
            BECH32
                .iter()
                .position(|other| *other == byte.to_ascii_lowercase())
                .map(|value| value as u8)
        })
        .collect::<Option<Vec<u8>>>()
    else {
        return false;
    };
    let expanded = prefix
        .bytes()
        .map(|byte| byte >> 5)
        .chain([0])
        .chain(prefix.bytes().map(|byte| byte & 31));
    let checksum = expanded
        .chain(values.iter().copied())
        .fold(1, |sum, value| {
            let top = sum >> 25;
            let sum: u32 = (sum & 0x01ff_ffff) << 5 ^ u32::from(value);
            BECH32_GENERATOR
                .iter()
                .enumerate()
                .filter(|(index, _)| top >> index & 1 == 1)
                .fold(sum, |sum, (_, generator)| sum ^ generator)
        });
    values.len() == P2WPKH_LEN && values[0] == 0 && checksum == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_checked_and_classified() {
        for (address, testnet, expected) in [
            (
                "14Fqy5AGRehazZ4NLzxFWy2E4BiNFdH9Ut",
                false,
                Some(AddressKind::P2pkh),
            ),
            (
                "3JqAMRQN3Gd6i8yV3Kw7v55RmFxW7iW2Aq",
                false,
                Some(AddressKind::P2sh),
            ),
            (
                "bc1q926ca6n7wz7gm2gfd8xc5p0vu687ngvnknpx74",
                false,
                Some(AddressKind::P2wpkh),
            ),
            (
                "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                false,
                Some(AddressKind::P2wpkh),
            ),
            (
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
                true,
                Some(AddressKind::P2wpkh),
            ),
            ("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", false, None),
            ("14Fqy5AGRehazZ4NLzxFWy2E4BiNFdH9Uu", false, None),
            ("114Fqy5AGRehazZ4NLzxFWy2E4BiNFdH9Ut", false, None),
            ("bc1q926ca6n7wz7gm2gfd8xc5p0vu687ngvnknpx75", false, None),
            ("bc1", false, None),
            ("", false, None),
        ] {
            assert_eq!(kind(address, testnet), expected, "{address}");
        }
    }
}
