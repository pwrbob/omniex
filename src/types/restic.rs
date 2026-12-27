//! restic repository keys, rendered as
//! `$restic$scrypt*<n>*<r>*<p>*<salt>*<nonce><ciphertext><mac>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Password-encrypted key of a restic repository.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "restic",
    slug = "restic",
    hashcat = [],
    john = ["restic"],
)]
pub struct Restic {
    /// scrypt CPU/memory cost (a power of 2)
    #[field(role = iterations, encoding = decimal)]
    pub n: u32,

    /// scrypt block size
    #[field(role = other, encoding = decimal)]
    pub r: u32,

    /// scrypt parallelization
    #[field(role = other, encoding = decimal)]
    pub p: u32,

    /// 64-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 64],

    /// 16-byte nonce
    #[field(role = iv, encoding = hex)]
    pub nonce: [u8; 16],

    /// Encrypted master key (128 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: [u8; 128],

    /// Poly1305-AES MAC of the ciphertext
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 16],
}

const TAG: &str = "$restic$scrypt*";

impl Parse for Restic {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let n: u32 = fields.decimal("scrypt cost")?;
        if n < 2 || !n.is_power_of_two() {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "scrypt cost must be a power of 2 above 1",
            ));
        }
        let r = fields.decimal("scrypt block size")?;
        let p = fields.decimal("scrypt parallelization")?;
        if r == 0 || p == 0 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "scrypt parameters must be at least 1",
            ));
        }
        let mut value = Self {
            n,
            r,
            p,
            salt: fields.hex_array("salt")?,
            nonce: [0; 16],
            ciphertext: [0; 128],
            mac: [0; 16],
        };
        let data: [u8; 160] = fields.hex_array("key data")?;
        value.nonce.copy_from_slice(&data[..16]);
        value.ciphertext.copy_from_slice(&data[16..144]);
        value.mac.copy_from_slice(&data[144..]);
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Restic {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}*{}{}{}",
            self.n,
            self.r,
            self.p,
            crate::format::hex(self.salt),
            crate::format::hex(self.nonce),
            crate::format::hex(self.ciphertext),
            crate::format::hex(self.mac)
        )
    }
}
