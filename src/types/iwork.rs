//! Apple iWork, rendered as `$iwork$<hash version>$<file version>$<format>$<iterations>$<salt>$<iv>$<data>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Apple iWork encrypted documents.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Apple iWork",
    slug = "iwork",
    hashcat = [23300], john = ["iwork"],
    modes_fn = iwork_modes,
)]
pub struct Iwork {
    /// Hash version (1 or 2)
    #[field(role = other, encoding = decimal)]
    pub hash_version: u8,

    /// File version: 1 (iWork 2009) or 2 (2013 and later)
    #[field(role = other, encoding = decimal)]
    pub file_version: u8,

    /// Format version (1)
    #[field(role = other, encoding = decimal)]
    pub format_version: u8,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt: 8 bytes in iWork 2009 files, 16 in later ones
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// IV
    #[field(role = iv, encoding = hex)]
    pub iv: [u8; 16],

    /// 64-byte encrypted verifier
    #[field(role = ciphertext, encoding = hex)]
    pub data: [u8; 64],
}

const HASHCAT_ITERATIONS: std::ops::RangeInclusive<u32> = 1000..=999_999;

pub fn iwork_modes(value: &Iwork) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if HASHCAT_ITERATIONS.contains(&value.iterations) {
        modes.push(crate::Mode::Hashcat(23300));
    }
    modes.extend(Iwork::DESCRIPTOR.john_modes());
    modes
}

impl Parse for Iwork {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, "$iwork$", '$')?;
        let version = |fields: &mut FieldReader, name: &str, max: u8| {
            let value = fields.decimal::<u8>(name)?;
            if !(1..=max).contains(&value) {
                return Err(fields.error(
                    ParseErrorKind::Unsupported,
                    format!("the {name} must be 1 to {max}"),
                ));
            }
            Ok(value)
        };
        let hash_version = version(&mut fields, "hash version", 2)?;
        let file_version = version(&mut fields, "file version", 2)?;
        let format_version = version(&mut fields, "format version", 1)?;
        let iterations = fields.iterations()?;
        let salt_length = if file_version == 1 { 8 } else { 16 };
        let salt = fields.hex("salt", salt_length)?;
        if salt.len() != salt_length {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("the salt must be {salt_length} bytes"),
            ));
        }
        let value = Self {
            hash_version,
            file_version,
            format_version,
            iterations,
            salt,
            iv: fields.hex_array("IV")?,
            data: fields.hex_array("verifier")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Iwork {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$iwork${}${}${}${}${}${}${}",
            self.hash_version,
            self.file_version,
            self.format_version,
            self.iterations,
            crate::format::hex(&self.salt),
            crate::format::hex(self.iv),
            crate::format::hex(self.data)
        )
    }
}
