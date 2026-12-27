//! SecureCRT configuration passphrases, rendered as
//! `S:"Config Passphrase"=02:<ciphertext>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// SecureCRT configuration passphrase, version 2.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SecureCRT MasterPassphrase v2",
    slug = "securecrt",
    hashcat = [31400],
)]
pub struct SecureCrt {
    /// Encrypted passphrase (48 to 112 bytes, whole AES blocks)
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,
}

const TAG: &str = "S:\"Config Passphrase\"=02:";
const MIN_DATA: usize = 48;
const MAX_DATA: usize = 112;

impl Parse for SecureCrt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let text = parse::strip_prefix(input, TAG, 0)?;
        let ciphertext = parse::decode_hex(text, TAG.len())?;
        if !(MIN_DATA..=MAX_DATA).contains(&ciphertext.len())
            || !ciphertext.len().is_multiple_of(16)
        {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                TAG.len(),
                "ciphertext must be 48 to 112 bytes in whole 16-byte blocks",
            ));
        }
        Ok(Self { ciphertext })
    }
}

impl Render for SecureCrt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}", crate::format::hex(&self.ciphertext))
    }
}
