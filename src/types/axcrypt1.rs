//! AxCrypt 1, rendered as
//! `$axcrypt$*1*<iterations>*<salt>*<wrapped key>[*<key file>]`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// AxCrypt 1 encrypted files.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "AxCrypt 1",
    slug = "axcrypt1",
    hashcat = [13200],
    john = ["AxCrypt"],
    modes_fn = axcrypt1_modes,
)]
pub struct Axcrypt1 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// 24-byte wrapped key
    #[field(role = ciphertext, encoding = hex)]
    pub wrapped_key: [u8; 24],

    /// Key file contents (if the file needs one)
    #[field(role = key, encoding = hex)]
    pub key_file: Option<Vec<u8>>,
}

const TAG: &str = "$axcrypt$*";
const HASHCAT_MAX_ITERATIONS: u32 = 999_999;

/// Only John reads a key file.
fn axcrypt1_modes(value: &Axcrypt1) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.key_file.is_none() && value.iterations <= HASHCAT_MAX_ITERATIONS {
        modes.push(Mode::Hashcat(13200));
    }
    modes.extend(Axcrypt1::DESCRIPTOR.john_modes());
    modes
}

impl Parse for Axcrypt1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        fields.expect("1", "AxCrypt version")?;
        let iterations = fields.iterations()?;
        let salt = fields.hex_array("salt")?;
        let wrapped_key = fields.hex_array("wrapped key")?;
        let key_file = if fields.is_done() {
            None
        } else {
            let key_file = fields.hex("key file", input.len())?;
            if key_file.is_empty() {
                return Err(fields.error(ParseErrorKind::InvalidLength, "the key file is empty"));
            }
            Some(key_file)
        };
        fields.finish()?;
        Ok(Self {
            iterations,
            salt,
            wrapped_key,
            key_file,
        })
    }
}

impl Render for Axcrypt1 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let key_file = match &self.key_file {
            Some(key_file) => format!("*{}", crate::format::hex(key_file)),
            None => String::new(),
        };
        format!(
            "{TAG}1*{}*{}*{}{key_file}",
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(self.wrapped_key)
        )
    }
}
