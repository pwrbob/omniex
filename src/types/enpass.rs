//! Enpass databases, rendered as `$enpass$<version>$<iterations>$<salt><data>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Enpass SQLCipher database.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Enpass",
    slug = "enpass",
    hashcat = [],
    john = ["enpass"],
)]
pub struct Enpass {
    /// KDF: 0 for PBKDF2-HMAC-SHA1 (Enpass 5), 1 for PBKDF2-HMAC-SHA512 (Enpass 6)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// Rest of the first database page (1008 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$enpass$";

/// Bytes read from the start of the database: the salt and the data.
pub(crate) const HEADER_LEN: usize = 1024;

impl Enpass {
    /// Splits the start of a database, which must be `HEADER_LEN` bytes.
    pub(crate) fn from_header(version: u8, iterations: u32, header: &[u8]) -> Option<Self> {
        if header.len() != HEADER_LEN {
            return None;
        }
        let (salt, data) = header.split_first_chunk()?;
        Some(Self {
            version,
            iterations,
            salt: *salt,
            data: data.to_vec(),
        })
    }
}

impl Parse for Enpass {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let version = fields.decimal_max("version", 1)?;
        let iterations = fields.iterations()?;
        let header = fields.hex("database header", HEADER_LEN)?;
        let value = Self::from_header(version as u8, iterations, &header).ok_or_else(|| {
            fields.error(
                ParseErrorKind::InvalidLength,
                format!("database header must be {HEADER_LEN} bytes"),
            )
        })?;
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Enpass {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}{}",
            self.version,
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(&self.data)
        )
    }
}
