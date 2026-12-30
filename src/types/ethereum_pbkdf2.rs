//! Ethereum PBKDF2 wallets, rendered as `$ethereum$p*<iterations>*<salt>*<ciphertext>*<mac>`.

use crate::parse;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Ethereum PBKDF2-HMAC-SHA256 wallets.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Ethereum Wallet, PBKDF2-HMAC-SHA256",
    slug = "ethereum-pbkdf2",
    hashcat = [15600], john = ["ethereum"],
    modes_fn = ethereum_pbkdf2_modes,
)]
pub struct EthereumPbkdf2 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Ciphertext
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,

    /// MAC
    #[field(role = digest, encoding = hex)]
    pub mac: Vec<u8>,
}

fn ethereum_pbkdf2_modes(value: &EthereumPbkdf2) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.iterations == 0 || value.ciphertext.len() != 32 || value.mac.len() != 32 {
        return modes;
    }
    if value.iterations <= 999_999 && matches!(value.salt.len(), 16 | 32) {
        modes.push(Mode::Hashcat(15600));
    }
    if value.salt.len() <= 64 {
        modes.push(Mode::John("ethereum"));
    }
    modes
}

impl Parse for EthereumPbkdf2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$ethereum$p*", 0)?;
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '*', 4)?;
        Ok(Self {
            iterations: parse::decimal(fields[0].0, fields[0].1, "Ethereum iteration count")?,
            salt: parse::decode_hex(fields[1].0, fields[1].1)?,
            ciphertext: parse::decode_hex(fields[2].0, fields[2].1)?,
            mac: parse::decode_hex(fields[3].0, fields[3].1)?,
        })
    }
}

impl Render for EthereumPbkdf2 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$ethereum$p*{}*{}*{}*{}",
            self.iterations,
            crate::format::hex(&self.salt),
            crate::format::hex(&self.ciphertext),
            crate::format::hex(&self.mac)
        )
    }
}
