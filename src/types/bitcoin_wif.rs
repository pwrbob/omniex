//! Bitcoin private keys, attacked through the address they belong to.

use super::bitcoin_address::{self, AddressKind};
use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Bitcoin address whose private key is attacked.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Bitcoin WIF private key",
    slug = "bitcoin-wif",
    hashcat = [28501, 28502, 28503, 28504, 28505, 28506, 30901, 30902, 30903, 30904, 30905, 30906],
    modes_fn = bitcoin_wif_modes,
)]
pub struct BitcoinWif {
    /// Bitcoin address (Base58Check or Bech32)
    #[field(role = digest, encoding = ascii)]
    pub address: String,
}

fn bitcoin_wif_modes(value: &BitcoinWif) -> Vec<Mode> {
    let modes = match bitcoin_address::kind(&value.address, false) {
        Some(AddressKind::P2pkh) => [28501, 28502, 30901, 30902],
        Some(AddressKind::P2wpkh) => [28503, 28504, 30903, 30904],
        Some(AddressKind::P2sh) => [28505, 28506, 30905, 30906],
        None => return Vec::new(),
    };
    modes.map(Mode::Hashcat).to_vec()
}

impl Parse for BitcoinWif {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let kind = bitcoin_address::kind(input, false).ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                0,
                "expected a Base58Check or Bech32 Bitcoin address",
            )
        })?;
        // Bech32 may be written in upper case, which hashcat does not read.
        let address = match kind {
            AddressKind::P2wpkh => input.to_ascii_lowercase(),
            AddressKind::P2pkh | AddressKind::P2sh => input.to_owned(),
        };
        Ok(Self { address })
    }
}

impl Render for BitcoinWif {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        self.address.clone()
    }
}
