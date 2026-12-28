//! eCryptfs passphrase hashes, rendered as
//! `$ecryptfs$0$1$<salt>$<signature>`. John also reads the line without the
//! `1` and the salt, for the salt of version 1 files.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// eCryptfs passphrase hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "eCryptfs", slug = "ecryptfs", hashcat = [12200], john = ["eCryptfs"])]
pub struct Ecryptfs {
    /// 8-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 8],

    /// 8-byte signature
    #[field(role = digest, encoding = hex)]
    pub signature: [u8; 8],
}

const TAG: &str = "$ecryptfs$";

impl Ecryptfs {
    /// The salt of version 1 files, unless `.ecryptfsrc` replaces it.
    pub(crate) const DEFAULT_SALT: [u8; 8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
}

impl Parse for Ecryptfs {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        fields.expect("0", "eCryptfs version")?;
        let mut unsalted = fields.clone();
        let signature = unsalted.hex_array("signature");
        if unsalted.is_done() {
            return Ok(Self {
                salt: Self::DEFAULT_SALT,
                signature: signature?,
            });
        }
        fields.expect("1", "eCryptfs salt flag")?;
        let value = Self {
            salt: fields.hex_array("salt")?,
            signature: fields.hex_array("signature")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Ecryptfs {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}0$1${}${}",
            crate::format::hex(self.salt),
            crate::format::hex(self.signature)
        )
    }
}
