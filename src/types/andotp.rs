//! andOTP encrypted backups, rendered as `$andotp$0*<iv>*<ciphertext>*<tag>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// andOTP encrypted backups (AES-256-GCM).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "andOTP", slug = "andotp", hashcat = [], john = ["andOTP"])]
pub struct Andotp {
    /// 12-byte IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 12],

    /// Ciphertext (at most 1 MiB)
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,

    /// 16-byte GCM tag
    #[field(role = digest, encoding = hex)]
    pub tag: [u8; 16],
}

const TAG: &str = "$andotp$";
const MIN_CIPHERTEXT: usize = 2;
const MAX_CIPHERTEXT: usize = 1 << 20;

impl Parse for Andotp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        fields.expect("0", "andOTP version")?;
        let iv = fields.hex_array("IV")?;
        let ciphertext = fields.hex("ciphertext", MAX_CIPHERTEXT)?;
        if ciphertext.len() < MIN_CIPHERTEXT {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "ciphertext must be at least 2 bytes",
            ));
        }
        let value = Self {
            iv,
            ciphertext,
            tag: fields.hex_array("GCM tag")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Andotp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}0*{}*{}*{}",
            crate::format::hex(self.iv),
            crate::format::hex(&self.ciphertext),
            crate::format::hex(self.tag)
        )
    }
}
