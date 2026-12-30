//! Ethereum scrypt wallets, rendered as `$ethereum$s*<n>*<r>*<p>*<salt>*<ciphertext>*<mac>`.

use crate::parse;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Ethereum scrypt wallets.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Ethereum Wallet, SCRYPT",
    slug = "ethereum-scrypt",
    hashcat = [15700],
    john = ["ethereum"],
    modes_fn = ethereum_scrypt_modes,
)]
pub struct EthereumScrypt {
    /// CPU/memory cost parameter
    #[field(role = iterations, encoding = decimal)]
    pub n: u32,

    /// Block size parameter
    #[field(role = other, encoding = decimal)]
    pub r: u32,

    /// Parallelization parameter
    #[field(role = other, encoding = decimal)]
    pub p: u32,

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

fn ethereum_scrypt_modes(value: &EthereumScrypt) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.n < 2
        || !value.n.is_power_of_two()
        || value.r == 0
        || value.p == 0
        || value.salt.len() != 32
        || value.mac.len() != 32
    {
        return modes;
    }
    if value.n.is_multiple_of(1024)
        && [value.n, value.r, value.p]
            .iter()
            .all(|number| *number <= 999_999)
        && value.ciphertext.len() == 32
    {
        modes.push(Mode::Hashcat(15700));
    }
    if value.ciphertext.len() <= 64 {
        modes.push(Mode::John("ethereum"));
    }
    modes
}

impl Parse for EthereumScrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$ethereum$s*", 0)?;
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '*', 6)?;
        let number = |field: (&str, usize), name: &str| {
            parse::decimal::<u32>(field.0, field.1, &format!("scrypt {name}"))
        };
        Ok(Self {
            n: number(fields[0], "cost")?,
            r: number(fields[1], "block size")?,
            p: number(fields[2], "parallelization")?,
            salt: parse::decode_hex(fields[3].0, fields[3].1)?,
            ciphertext: parse::decode_hex(fields[4].0, fields[4].1)?,
            mac: parse::decode_hex(fields[5].0, fields[5].1)?,
        })
    }
}

impl Render for EthereumScrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$ethereum$s*{}*{}*{}*{}*{}*{}",
            self.n,
            self.r,
            self.p,
            crate::format::hex(&self.salt),
            crate::format::hex(&self.ciphertext),
            crate::format::hex(&self.mac)
        )
    }
}
