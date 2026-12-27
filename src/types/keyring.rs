//! GNOME Keyring files, rendered as
//! `$keyring$<salt>*<iterations>*<data length>*<inlined>*<data>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// GNOME Keyring file.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "GNOME Keyring",
    slug = "keyring",
    hashcat = [],
    john = ["keyring"],
    modes_fn = keyring_modes,
)]
pub struct Keyring {
    /// 8-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 8],

    /// SHA256 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Inlined flag (always 0)
    #[field(role = other, encoding = decimal)]
    pub inlined: u32,

    /// Encrypted items (whole AES blocks)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$keyring$";
/// Half of John's line buffer.
const JOHN_MAX_DATA: usize = 608;

fn keyring_modes(value: &Keyring) -> Vec<Mode> {
    if value.data.len() > JOHN_MAX_DATA {
        return Vec::new();
    }
    Keyring::DESCRIPTOR.john_modes().collect()
}

impl Parse for Keyring {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let salt = fields.hex_array("salt")?;
        let iterations = fields.iterations()?;
        let length: usize = fields.decimal("data length")?;
        let value = Self {
            salt,
            iterations,
            inlined: fields.decimal("inlined flag")?,
            data: fields.hex_of_length("data", length, usize::MAX)?,
        };
        if value.data.is_empty() || !value.data.len().is_multiple_of(16) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "data must be whole 16-byte blocks",
            ));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Keyring {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}*{}",
            crate::format::hex(self.salt),
            self.iterations,
            self.data.len(),
            self.inlined,
            crate::format::hex(&self.data)
        )
    }
}
