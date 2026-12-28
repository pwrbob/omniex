//! OpenDocument files, rendered as an `$odf$*` field sequence. StarOffice
//! and old OpenOffice files, which John's converter writes as `$sxc$*` with
//! an extra content length, use the same scheme.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Encrypted OpenDocument file.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Open Document Format",
    slug = "odf",
    hashcat = [18400, 18600],
    john = ["ODF"],
    modes_fn = odf_modes,
)]
pub struct Odf {
    /// Algorithms: 0 (Blowfish, SHA1) or 1 (AES, SHA256)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// PBKDF2-HMAC-SHA1 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Key size in bytes (16 or 32)
    #[field(role = other, encoding = decimal)]
    pub key_size: u8,

    /// Checksum of the decrypted content (20 or 32 bytes)
    #[field(role = digest, encoding = hex)]
    pub checksum: Vec<u8>,

    /// IV (at most 16 bytes)
    #[field(role = iv, encoding = hex)]
    pub iv: Vec<u8>,

    /// Salt (at most 32 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Content length without padding (StarOffice only, else 0)
    #[field(role = other, encoding = decimal)]
    pub original_length: u32,

    /// Start of the encrypted content (at most 1024 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$odf$*";
const STAROFFICE_TAG: &str = "$sxc$*";
const ALGORITHM_BLOWFISH: u8 = 0;
const MAX_IV: usize = 16;
const MAX_SALT: usize = 32;
const MAX_DATA: usize = 1024;
const HASHCAT_SALT: usize = 16;
const HASHCAT_MIN_DATA: usize = 8;
const HASHCAT_ITERATIONS: std::ops::RangeInclusive<u32> = 1_000..=999_999;

impl Odf {
    /// Whether the checksum covers all of the data, which is all hashcat
    /// supports. John reads an original length of 0 that way too.
    fn checks_all_data(&self) -> bool {
        self.original_length == 0 || self.original_length as usize == self.data.len()
    }
}

fn odf_modes(value: &Odf) -> Vec<Mode> {
    let (mode, key_size, iv) = match value.algorithm {
        ALGORITHM_BLOWFISH => (18600, 16, 8),
        _ => (18400, 32, 16),
    };
    let mut modes = Vec::new();
    if value.key_size == key_size
        && value.iv.len() == iv
        && value.salt.len() == HASHCAT_SALT
        && value.checks_all_data()
        && value.data.len() >= HASHCAT_MIN_DATA
        && HASHCAT_ITERATIONS.contains(&value.iterations)
    {
        modes.push(Mode::Hashcat(mode));
    }
    modes.extend(Odf::DESCRIPTOR.john_modes());
    modes
}

impl Parse for Odf {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let staroffice = input.starts_with(STAROFFICE_TAG);
        let tag = if staroffice { STAROFFICE_TAG } else { TAG };
        let mut fields = FieldReader::new(input, tag, '*')?;
        let algorithm = fields.decimal_max("cipher", 1)? as u8;
        fields.expect(&algorithm.to_string(), "checksum type")?;
        let iterations = fields.iterations()?;
        let key_size = fields.decimal("key size")?;
        if !matches!(key_size, 16 | 32) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "key size must be 16 or 32 bytes",
            ));
        }
        let checksum_len = if algorithm == ALGORITHM_BLOWFISH {
            20
        } else {
            32
        };
        let mut value = Self {
            algorithm,
            iterations,
            key_size,
            checksum: fields.hex_of_length("checksum", checksum_len, checksum_len)?,
            iv: fields.sized_hex("IV", MAX_IV)?,
            salt: fields.sized_hex("salt", MAX_SALT)?,
            original_length: fields.decimal_max("original length", MAX_DATA as u32)?,
            data: Vec::new(),
        };
        value.data = if staroffice {
            fields.sized_hex("content", MAX_DATA)?
        } else {
            fields.hex("content", MAX_DATA)?
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Odf {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let original_length = if opts.tool == Tool::Hashcat && self.checks_all_data() {
            0
        } else {
            self.original_length
        };
        format!(
            "{TAG}{0}*{0}*{1}*{2}*{3}*{4}*{5}*{6}*{7}*{8}*{9}",
            self.algorithm,
            self.iterations,
            self.key_size,
            crate::format::hex(&self.checksum),
            self.iv.len(),
            crate::format::hex(&self.iv),
            self.salt.len(),
            crate::format::hex(&self.salt),
            original_length,
            crate::format::hex(&self.data)
        )
    }
}
