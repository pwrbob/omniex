//! Tezos fundraiser wallets, rendered as
//! `$tezos$1*2048*<mnemonic>*<email>*<address>*<raw address>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Tezos fundraiser wallet.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Tezos",
    slug = "tezos",
    hashcat = [],
    john = ["tezos"],
)]
pub struct Tezos {
    /// Mnemonic words (at most 128 bytes)
    #[field(role = salt, encoding = ascii)]
    pub mnemonic: String,

    /// Account e-mail address (at most 255 bytes)
    #[field(role = salt, encoding = ascii)]
    pub email: String,

    /// Wallet address (`tz1`)
    #[field(role = other, encoding = ascii)]
    pub address: String,

    /// Hash of the public key
    #[field(role = digest, encoding = hex)]
    pub raw_address: [u8; 20],
}

const TAG: &str = "$tezos$1*2048*";
/// Prefix of a `tz1` address before base58 encoding, without its first byte.
const RAW_PREFIX: [u8; 2] = [0xa1, 0x9f];
const MAX_MNEMONIC: usize = 128;
const MAX_EMAIL: usize = 255;
const MAX_ADDRESS: usize = 61;

impl Tezos {
    /// Whether John's buffers hold the texts, which must not break the line.
    pub(crate) fn fits(&self) -> bool {
        [
            (&self.mnemonic, MAX_MNEMONIC),
            (&self.email, MAX_EMAIL),
            (&self.address, MAX_ADDRESS),
        ]
        .iter()
        .all(|(text, max)| text.len() <= *max && !text.contains('*'))
    }
}

impl Parse for Tezos {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let mut text = |name: &str, max: usize| -> Result<String, ParseError> {
            let value = fields.text(name)?;
            crate::parse::check_text_length(value, fields.offset(), max, name)?;
            Ok(value.to_owned())
        };
        let mnemonic = text("mnemonic", MAX_MNEMONIC)?;
        let email = text("email", MAX_EMAIL)?;
        let address = text("address", MAX_ADDRESS)?;
        let raw: [u8; 22] = fields.hex_array("raw address")?;
        if raw[..2] != RAW_PREFIX {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "raw address must be of the `tz1` type",
            ));
        }
        let mut raw_address = [0; 20];
        raw_address.copy_from_slice(&raw[2..]);
        fields.finish()?;
        Ok(Self {
            mnemonic,
            email,
            address,
            raw_address,
        })
    }
}

impl Render for Tezos {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}{}",
            self.mnemonic,
            self.email,
            self.address,
            crate::format::hex(RAW_PREFIX),
            crate::format::hex(self.raw_address)
        )
    }
}
