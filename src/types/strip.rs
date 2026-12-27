//! STRIP password manager databases, rendered as `$strip$*<salt><data>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// STRIP password manager database (SQLCipher, 4000 iterations).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "STRIP",
    slug = "strip",
    hashcat = [],
    john = ["STRIP"],
)]
pub struct Strip {
    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// Rest of the first database page (1008 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$strip$*";
pub(crate) const HEADER_LEN: usize = 1024;

impl Strip {
    /// Splits the start of a database, which must be `HEADER_LEN` bytes.
    pub(crate) fn from_header(header: &[u8]) -> Option<Self> {
        if header.len() != HEADER_LEN {
            return None;
        }
        let (salt, data) = header.split_first_chunk()?;
        Some(Self {
            salt: *salt,
            data: data.to_vec(),
        })
    }
}

impl Parse for Strip {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let header = fields.hex("database header", HEADER_LEN)?;
        let value = Self::from_header(&header).ok_or_else(|| {
            fields.error(
                ParseErrorKind::InvalidLength,
                format!("database header must be {HEADER_LEN} bytes"),
            )
        })?;
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Strip {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}{}",
            crate::format::hex(self.salt),
            crate::format::hex(&self.data)
        )
    }
}
