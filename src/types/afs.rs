//! AFS (Kerberos 4) keys, rendered as `$K4$<key>,<cell>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// AFS password key.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "AFS",
    slug = "afs",
    hashcat = [],
    john = ["AFS"],
)]
pub struct Afs {
    /// 8-byte DES key (odd parity)
    #[field(role = digest, encoding = hex)]
    pub key: [u8; 8],

    /// Cell name
    #[field(role = salt, encoding = ascii)]
    pub cell: String,
}

const TAG: &str = "$K4$";

impl Parse for Afs {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, TAG, 0)?;
        let (key, cell, _) = parse::split_once(text, ',', TAG.len())?;
        let key: [u8; 8] = parse::decode_hex_field(key, TAG.len(), "key")?;
        if key.iter().any(|byte| byte.count_ones() % 2 == 0) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                TAG.len(),
                "a DES key must have odd parity",
            ));
        }
        Ok(Self {
            key,
            cell: cell.to_owned(),
        })
    }
}

impl Render for Afs {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{},{}", crate::format::hex(self.key), self.cell)
    }
}
