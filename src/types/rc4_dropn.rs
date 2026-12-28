//! RC4 with a known plaintext, rendered as
//! `$rc4$<key bits>$<drop>$<ciphertext>$<offset>$<plaintext>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// RC4 ciphertext with a known plaintext, after dropping key stream bytes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "RC4 DropN",
    slug = "rc4-dropn",
    hashcat = [33500, 33501, 33502],
    modes_fn = rc4_dropn_modes,
)]
pub struct Rc4Dropn {
    /// Key size in bits (40, 72 or 104)
    #[field(role = other, encoding = decimal)]
    pub key_bits: u8,

    /// Key stream bytes to drop (at most 999)
    #[field(role = other, encoding = decimal)]
    pub drop_count: u16,

    /// Ciphertext (at most 64 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,

    /// Position of the plaintext (0 to 9)
    #[field(role = other, encoding = decimal)]
    pub offset: u8,

    /// Known plaintext (at most 8 bytes)
    #[field(role = digest, encoding = hex)]
    pub plaintext: Vec<u8>,
}

const TAG: &str = "$rc4$";
const MAX_DROP: u32 = 999;
const MAX_OFFSET: u32 = 9;
const MAX_CIPHERTEXT: usize = 64;
const MAX_PLAINTEXT: usize = 8;

fn rc4_dropn_modes(value: &Rc4Dropn) -> Vec<Mode> {
    vec![match value.key_bits {
        40 => Mode::Hashcat(33500),
        72 => Mode::Hashcat(33501),
        _ => Mode::Hashcat(33502),
    }]
}

impl Parse for Rc4Dropn {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let key_bits = fields.decimal("key size")?;
        if !matches!(key_bits, 40 | 72 | 104) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "key size must be 40, 72 or 104 bits",
            ));
        }
        let value = Self {
            key_bits,
            drop_count: fields.decimal_max("drop count", MAX_DROP)? as u16,
            ciphertext: fields.hex("ciphertext", MAX_CIPHERTEXT)?,
            offset: fields.decimal_max("plaintext offset", MAX_OFFSET)? as u8,
            plaintext: fields.hex("plaintext", MAX_PLAINTEXT)?,
        };
        if value.ciphertext.is_empty() || value.plaintext.is_empty() {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "ciphertext and plaintext must not be empty",
            ));
        }
        if usize::from(value.offset) + value.plaintext.len() > value.ciphertext.len() {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "plaintext runs past the ciphertext",
            ));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Rc4Dropn {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}",
            self.key_bits,
            self.drop_count,
            crate::format::hex(&self.ciphertext),
            self.offset,
            crate::format::hex(&self.plaintext)
        )
    }
}
