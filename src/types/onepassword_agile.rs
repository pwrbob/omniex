//! 1Password agilekeychain keys, rendered as `<iterations>:<salt>:<data>` for
//! hashcat and `$agilekeychain$1*<iterations>*8*<salt>*1040*<data>` for John.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// One encrypted key of a 1Password agilekeychain.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "1Password, agilekeychain",
    slug = "onepassword-agile",
    hashcat = [6600],
    john = ["agilekeychain"],
    modes_fn = onepassword_agile_modes,
)]
pub struct OnepasswordAgile {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 8-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 8],

    /// Encrypted key (1040 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const JOHN_TAG: &str = "$agilekeychain$";
const HASHCAT_MAX_ITERATIONS: u32 = 999_999;

impl OnepasswordAgile {
    /// Size of an encrypted key: 1024 random bytes and one block of padding.
    pub(crate) const DATA_LEN: usize = 1040;
}

fn onepassword_agile_modes(value: &OnepasswordAgile) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        modes.push(Mode::Hashcat(6600));
    }
    if value.iterations <= i32::MAX as u32 {
        modes.extend(OnepasswordAgile::DESCRIPTOR.john_modes());
    }
    modes
}

fn check_data(data: Vec<u8>, fields: &FieldReader) -> Result<Vec<u8>, ParseError> {
    if data.len() != OnepasswordAgile::DATA_LEN {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            format!("key data must be {} bytes", OnepasswordAgile::DATA_LEN),
        ));
    }
    Ok(data)
}

impl Parse for OnepasswordAgile {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.starts_with(JOHN_TAG) {
            let mut fields = FieldReader::new(input, JOHN_TAG, '*')?;
            let keys = fields.decimal_max("key count", 2)?;
            let mut key = || -> Result<Self, ParseError> {
                Ok(Self {
                    iterations: fields.iterations()?,
                    salt: fields.sized_hex_array("salt")?,
                    data: {
                        let data = fields.sized_hex("key data", Self::DATA_LEN)?;
                        check_data(data, &fields)?
                    },
                })
            };
            // John attacks the first key of a line only.
            let first = key()?;
            if keys == 2 {
                key()?;
            } else if !fields.is_done() {
                // Old versions of 1password2john append a digest.
                fields.hex_array::<16>("trailing digest")?;
            }
            fields.finish()?;
            return Ok(first);
        }

        let mut fields = FieldReader::new(input, "", ':')?;
        let value = Self {
            iterations: fields.iterations()?,
            salt: fields.hex_array("salt")?,
            data: {
                let data = fields.hex("key data", Self::DATA_LEN)?;
                check_data(data, &fields)?
            },
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for OnepasswordAgile {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let iterations = self.iterations;
        let salt = crate::format::hex(self.salt);
        let data = crate::format::hex(&self.data);
        match opts.tool {
            Tool::John => format!(
                "{JOHN_TAG}1*{iterations}*{}*{salt}*{}*{data}",
                self.salt.len(),
                self.data.len()
            ),
            _ => format!("{iterations}:{salt}:{data}"),
        }
    }
}
