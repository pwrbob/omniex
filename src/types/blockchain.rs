//! Blockchain wallet, rendered as `$blockchain$[v2$]<iterations>$<length>$<data>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Blockchain wallet hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Blockchain, My Wallet",
    slug = "blockchain",
    hashcat = [12700, 15200, 34700], john = ["Blockchain"],
    modes_fn = blockchain_modes,
)]
pub struct Blockchain {
    /// Version (`1` or `v2`)
    #[field(role = other, encoding = ascii)]
    pub version: String,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Data length
    #[field(role = other, encoding = decimal)]
    pub length: u32,

    /// Data
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

impl Blockchain {
    /// Shortest data hashcat loads, in bytes.
    pub(crate) const HASHCAT_MIN_DATA: usize = 72;
    /// Longest version 1 data hashcat loads, in bytes.
    pub(crate) const HASHCAT_V1_MAX_DATA: usize = 32_768;
    const HASHCAT_V2_MAX_DATA: usize = 499_999;
    /// Longest data John loads, in bytes.
    pub(crate) const JOHN_MAX_DATA: usize = 262_144;
    /// Bytes of the data the tools use at most; whatever follows is ignored.
    pub(crate) const READ_DATA: usize = 160;
}

pub fn blockchain_modes(value: &Blockchain) -> Vec<crate::Mode> {
    let length = value.data.len();
    // Data that is not whole blocks was encrypted in OFB mode, which only
    // hashcat 34700 tries.
    let blocks = length.is_multiple_of(16);
    let mut modes = Vec::new();
    let v2 = value.version == "v2";
    if v2 {
        if blocks
            && (Blockchain::HASHCAT_MIN_DATA..=Blockchain::HASHCAT_V2_MAX_DATA).contains(&length)
            && (1..=999_999).contains(&value.iterations)
            && value.length <= 999_999
        {
            modes.push(crate::Mode::Hashcat(15200));
        }
    } else if (Blockchain::HASHCAT_MIN_DATA..=Blockchain::HASHCAT_V1_MAX_DATA).contains(&length)
        && value.iterations <= 999_999
    {
        if blocks {
            modes.push(crate::Mode::Hashcat(12700));
        }
        modes.push(crate::Mode::Hashcat(34700));
    }
    let stated = if v2 { value.length } else { value.iterations };
    if blocks && (32..=Blockchain::JOHN_MAX_DATA).contains(&length) && stated as usize == length {
        modes.push(crate::Mode::John("Blockchain"));
    }
    modes
}

impl Parse for Blockchain {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$blockchain$", 0)?;
        if let Some(rest) = rest.strip_prefix("v2$") {
            let fields = parse::split_fields_at(rest, input.len() - rest.len(), '$', 3)?;
            return Ok(Self {
                version: "v2".to_owned(),
                iterations: parse::decimal(fields[0].0, fields[0].1, "Blockchain iteration count")?,
                length: parse::decimal(fields[1].0, fields[1].1, "Blockchain data length")?,
                data: parse::decode_hex(fields[2].0, fields[2].1)?,
            });
        }
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '$', 2)?;
        let data = parse::decode_hex(fields[1].0, fields[1].1)?;
        Ok(Self {
            version: "1".to_owned(),
            iterations: parse::decimal(fields[0].0, fields[0].1, "Blockchain iteration count")?,
            length: data.len() as u32,
            data,
        })
    }
}

impl Render for Blockchain {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        if self.version == "v2" {
            format!(
                "$blockchain$v2${}${}${}",
                self.iterations,
                self.length,
                crate::format::hex(&self.data)
            )
        } else {
            format!(
                "$blockchain${}${}",
                self.iterations,
                crate::format::hex(&self.data)
            )
        }
    }
}
