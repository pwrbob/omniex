//! Cardano Eternl wallets, rendered as
//! `ETERNL:<salt><nonce><tag><ciphertext>` in hex.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Cardano Eternl wallet keys: ChaCha20-Poly1305 under a PBKDF2-HMAC-SHA512
/// key from the password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "Cardano Eternl Wallet", slug = "cardano-eternl", hashcat = [37700])]
pub struct CardanoEternl {
    /// 32-byte PBKDF2 salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// 12-byte ChaCha20 nonce
    #[field(role = iv, encoding = hex)]
    pub nonce: [u8; 12],

    /// 16-byte Poly1305 tag
    #[field(role = digest, encoding = hex)]
    pub tag: [u8; 16],

    /// 165-byte encrypted key
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,
}

const TAG: &str = "ETERNL:";
const CIPHERTEXT: usize = 165;

impl Parse for CardanoEternl {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        if rest.len() != 2 * (32 + 12 + 16 + CIPHERTEXT) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                TAG.len(),
                "Eternl lines are 450 hexadecimal digits after `ETERNL:`",
            ));
        }
        let bytes = parse::decode_hex(rest, TAG.len())?;
        let (salt, rest) = bytes.split_at(32);
        let (nonce, rest) = rest.split_at(12);
        let (tag, ciphertext) = rest.split_at(16);
        Ok(Self {
            salt: salt.try_into().expect("32 bytes"),
            nonce: nonce.try_into().expect("12 bytes"),
            tag: tag.try_into().expect("16 bytes"),
            ciphertext: ciphertext.to_vec(),
        })
    }
}

impl Render for CardanoEternl {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}{}{}{}",
            crate::format::hex(self.salt),
            crate::format::hex(self.nonce),
            crate::format::hex(self.tag),
            crate::format::hex(&self.ciphertext)
        )
    }
}
