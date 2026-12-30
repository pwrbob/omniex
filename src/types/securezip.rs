//! SecureZIP AES archives, rendered as
//! `$zip3$*0*1*<key bits>*0*<IV>*<random data>*0*0*0*<file name>`.

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// SecureZIP AES archive entry.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SecureZIP AES",
    slug = "securezip",
    hashcat = [23001, 23002, 23003],
    john = ["securezip"],
    modes_fn = securezip_modes,
)]
pub struct Securezip {
    /// AES key size in bits (128, 192 or 256)
    #[field(role = other, encoding = decimal)]
    pub key_bits: u16,

    /// IV (at most 16 bytes)
    #[field(role = iv, encoding = hex)]
    pub iv: Vec<u8>,

    /// Encrypted random data (at most 255 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub random_data: Vec<u8>,

    /// Name of the entry
    #[field(role = other, encoding = ascii)]
    pub file_name: String,
}

const TAG: &str = "$zip3$*0*1*";
const MAX_IV: usize = 16;
const MAX_RANDOM_DATA: usize = 255;
const HASHCAT_RANDOM_DATA: usize = 144;
const HASHCAT_MAX_NAME: usize = 64;

fn securezip_modes(value: &Securezip) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.random_data.len() == HASHCAT_RANDOM_DATA {
        modes.push(match value.key_bits {
            128 => Mode::Hashcat(23001),
            192 => Mode::Hashcat(23002),
            _ => Mode::Hashcat(23003),
        });
    }
    // John splits every line at `:`.
    if !value.file_name.contains(':') {
        modes.extend(Securezip::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Securezip {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let key_bits = fields.decimal("key size")?;
        if !matches!(key_bits, 128 | 192 | 256) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "key size must be 128, 192 or 256 bits",
            ));
        }
        fields.expect("0", "reserved field")?;
        let iv = fields.hex("IV", MAX_IV)?;
        let random_data = fields.hex("random data", MAX_RANDOM_DATA)?;
        for _ in 0..3 {
            fields.expect("0", "reserved field")?;
        }
        let file_name = fields.remainder("file name")?;
        parse::check_text_length(file_name, fields.offset(), 65_535, "file name")?;
        Ok(Self {
            key_bits,
            iv,
            random_data,
            file_name: file_name.to_owned(),
        })
    }
}

impl Render for Securezip {
    fn render_value(&self, opts: &RenderOptions) -> String {
        // hashcat only shows the name, and refuses a longer one.
        let name = match opts.tool {
            Tool::Hashcat => {
                let end = (0..=HASHCAT_MAX_NAME)
                    .rev()
                    .find(|end| self.file_name.is_char_boundary(*end))
                    .unwrap_or_default();
                self.file_name.get(..end).unwrap_or(&self.file_name)
            }
            Tool::John => &self.file_name,
        };
        format!(
            "{TAG}{}*0*{}*{}*0*0*0*{}",
            self.key_bits,
            crate::format::hex(&self.iv),
            crate::format::hex(&self.random_data),
            name
        )
    }
}
