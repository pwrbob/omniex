//! 1Password cloudkeychain master keys, rendered as
//! `<digest>:<salt>:<iterations>:<data>` for hashcat and as a
//! `$cloudkeychain$` line for John.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Master key of a 1Password cloudkeychain.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "1Password, cloudkeychain",
    slug = "onepassword-cloud",
    hashcat = [8200],
    john = ["cloudkeychain"],
    modes_fn = onepassword_cloud_modes,
)]
pub struct OnepasswordCloud {
    /// HMAC-SHA256 of the data
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],

    /// Salt (at most 32 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Authenticated `opdata01` header, IV and ciphertext
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const JOHN_TAG: &str = "$cloudkeychain$";
const OPDATA_MAGIC: &[u8] = b"opdata01";
const MAX_SALT: usize = 32;
const MAX_DATA: usize = 2048;
const IV_LEN: usize = 16;
const DIGEST_LEN: usize = 32;
const HASHCAT_SALT: usize = 16;
const HASHCAT_MAX_DATA: usize = 1024;
const HASHCAT_MAX_ITERATIONS: u32 = 999_999;

fn onepassword_cloud_modes(value: &OnepasswordCloud) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.salt.len() == HASHCAT_SALT
        && value.data.len() <= HASHCAT_MAX_DATA
        && value.iterations <= HASHCAT_MAX_ITERATIONS
    {
        modes.push(Mode::Hashcat(8200));
    }
    if value.opdata().is_none_or(|parts| {
        value.data.len() + DIGEST_LEN <= MAX_DATA && parts.length <= u64::from(u32::MAX)
    }) {
        modes.extend(OnepasswordCloud::DESCRIPTOR.john_modes());
    }
    modes
}

struct Opdata<'a> {
    length: u64,
    iv: &'a [u8],
    ciphertext: &'a [u8],
}

impl OnepasswordCloud {
    /// The values John's line repeats from the authenticated data.
    fn opdata(&self) -> Option<Opdata<'_>> {
        let rest = self.data.strip_prefix(OPDATA_MAGIC)?;
        let (length, rest) = rest.split_first_chunk::<8>()?;
        let (iv, ciphertext) = rest.split_at_checked(IV_LEN)?;
        Some(Opdata {
            length: u64::from_le_bytes(*length),
            iv,
            ciphertext,
        })
    }

    fn john(&self) -> String {
        let hex = |bytes: &[u8]| format!("{}${}", bytes.len(), crate::format::hex(bytes));
        // John computes the HMAC only, so the other values may be empty.
        let (master_key, length, iv, ciphertext) = match self.opdata() {
            Some(parts) => (
                [&self.data[..], &self.digest].concat(),
                parts.length,
                parts.iv,
                parts.ciphertext,
            ),
            None => (Vec::new(), 0, &[][..], &[][..]),
        };
        format!(
            "{JOHN_TAG}{}${}${}${length}${}${}${}${}",
            hex(&self.salt),
            self.iterations,
            hex(&master_key),
            hex(iv),
            hex(ciphertext),
            hex(&self.digest),
            hex(&self.data)
        )
    }
}

impl Parse for OnepasswordCloud {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.starts_with(JOHN_TAG) {
            let mut fields = FieldReader::new(input, JOHN_TAG, '$')?;
            let salt = fields.sized_hex("salt", MAX_SALT)?;
            let iterations = fields.iterations()?;
            fields.sized_hex("master key", MAX_DATA)?;
            fields.decimal::<u32>("plaintext length")?;
            fields.sized_hex("IV", IV_LEN)?;
            fields.sized_hex("ciphertext", MAX_DATA)?;
            let value = Self {
                salt,
                iterations,
                digest: fields.sized_hex_array("digest")?,
                data: fields.sized_hex("data", MAX_DATA)?,
            };
            fields.finish()?;
            return Ok(value);
        }

        let mut fields = FieldReader::new(input, "", ':')?;
        let value = Self {
            digest: fields.hex_array("digest")?,
            salt: fields.hex_array::<HASHCAT_SALT>("salt")?.to_vec(),
            iterations: fields.iterations()?,
            data: fields.hex("data", HASHCAT_MAX_DATA)?,
        };
        if value.data.is_empty() {
            return Err(fields.error(ParseErrorKind::InvalidLength, "data is empty"));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for OnepasswordCloud {
    fn render_value(&self, opts: &RenderOptions) -> String {
        match opts.tool {
            Tool::John => self.john(),
            _ => format!(
                "{}:{}:{}:{}",
                crate::format::hex(self.digest),
                crate::format::hex(&self.salt),
                self.iterations,
                crate::format::hex(&self.data)
            ),
        }
    }
}
