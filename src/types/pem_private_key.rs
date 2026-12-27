//! PKCS#8 private keys encrypted with PBES2, rendered as
//! `$PEM$<prf>$<cipher>$<salt>$<iterations>$<iv>$<length>$<data>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// PKCS#8 private key encrypted with PBES2.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "PKCS#8 Private Keys",
    slug = "pem-private-key",
    hashcat = [24410, 24420],
    john = ["PEM"],
    modes_fn = pem_private_key_modes,
)]
pub struct PemPrivateKey {
    /// PBKDF2 digest: 1 (HMAC-SHA1) or 2 (HMAC-SHA256)
    #[field(role = other, encoding = decimal)]
    pub prf: u8,

    /// Cipher: 1 (3DES-CBC), 2, 3 or 4 (AES-CBC with 128, 192 or 256 bits)
    #[field(role = other, encoding = decimal)]
    pub cipher: u8,

    /// Salt (8 to 32 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// IV (8 bytes for 3DES, 16 for AES)
    #[field(role = iv, encoding = hex)]
    pub iv: Vec<u8>,

    /// Encrypted private key (whole cipher blocks)
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,
}

const TAG: &str = "$PEM$";
pub const PRF_SHA1: u8 = 1;
pub const PRF_SHA256: u8 = 2;
pub const CIPHER_3DES: u8 = 1;
const CIPHER_AES256: u8 = 4;
const MIN_SALT: usize = 8;
const MAX_SALT: usize = 32;
const MIN_DATA: usize = 32;
const MAX_DATA: usize = 32_768;
const HASHCAT_MAX_ITERATIONS: u32 = 99_999_999;
const JOHN_SALT: usize = 8;
const JOHN_MAX_DATA: usize = 4096;

pub fn pem_private_key_modes(value: &PemPrivateKey) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        modes.push(match value.prf {
            PRF_SHA1 => Mode::Hashcat(24410),
            _ => Mode::Hashcat(24420),
        });
    }
    if value.prf == PRF_SHA1
        && value.salt.len() == JOHN_SALT
        && value.data.len() <= JOHN_MAX_DATA
        && value.iterations <= i32::MAX as u32
    {
        modes.extend(PemPrivateKey::DESCRIPTOR.john_modes());
    }
    modes
}

impl PemPrivateKey {
    /// Reports why the values do not make up a key, if they do not.
    pub fn check(&self) -> Result<(), &'static str> {
        if !matches!(self.prf, PRF_SHA1 | PRF_SHA256) {
            return Err("PBKDF2 digest must be 1 (HMAC-SHA1) or 2 (HMAC-SHA256)");
        }
        let block = match self.cipher {
            CIPHER_3DES => 8,
            2..=CIPHER_AES256 => 16,
            _ => return Err("cipher must be 1 to 4"),
        };
        if !(MIN_SALT..=MAX_SALT).contains(&self.salt.len()) {
            return Err("salt must be 8 to 32 bytes");
        }
        if self.iv.len() != block {
            return Err("IV length does not suit the cipher");
        }
        if !(MIN_DATA..=MAX_DATA).contains(&self.data.len())
            || !self.data.len().is_multiple_of(block)
        {
            return Err("encrypted key must be whole blocks, 32 to 32768 bytes");
        }
        Ok(())
    }
}

impl Parse for PemPrivateKey {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let prf = fields.decimal("PBKDF2 digest")?;
        let mut cipher = fields.text("cipher")?;
        // John's pem2john names the parameters of keys John does not load.
        if prf == PRF_SHA256 && cipher == "pbkdf2" {
            fields.expect("sha256", "PBKDF2 digest name")?;
            fields.text("cipher name")?;
            cipher = fields.text("cipher")?;
        }
        let value = Self {
            prf,
            cipher: crate::parse::decimal(cipher, fields.offset(), "cipher")?,
            salt: fields.hex("salt", MAX_SALT)?,
            iterations: fields.iterations()?,
            iv: fields.hex("IV", 16)?,
            data: fields.sized_hex("encrypted key", MAX_DATA)?,
        };
        value
            .check()
            .map_err(|reason| fields.error(ParseErrorKind::InvalidLength, reason))?;
        fields.finish()?;
        Ok(value)
    }
}

impl Render for PemPrivateKey {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}${}${}",
            self.prf,
            self.cipher,
            crate::format::hex(&self.salt),
            self.iterations,
            crate::format::hex(&self.iv),
            self.data.len(),
            crate::format::hex(&self.data)
        )
    }
}
