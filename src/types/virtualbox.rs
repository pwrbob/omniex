//! VirtualBox disk encryption keys, rendered as
//! `$vbox$0$<iterations>$<salt>$<key words>$<key>$<iterations>$<salt>$<digest>`
//! for hashcat and as a `$vdi$<cipher>$sha256$` line for John.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Encrypted disk key of a VirtualBox machine (PBKDF2-HMAC-SHA256, AES-XTS).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "VirtualBox",
    slug = "virtualbox",
    hashcat = [27500, 27600],
    john = ["vdi"],
    modes_fn = virtualbox_modes,
)]
pub struct Virtualbox {
    /// Iteration count of the password key
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt of the password key
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// Encrypted disk key (32 bytes for AES-128-XTS, 64 for AES-256-XTS)
    #[field(role = ciphertext, encoding = hex)]
    pub encrypted_key: Vec<u8>,

    /// Iteration count of the digest
    #[field(role = iterations, encoding = decimal)]
    pub second_iterations: u32,

    /// Salt of the digest
    #[field(role = salt, encoding = hex)]
    pub second_salt: [u8; 32],

    /// Digest of the disk key
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],
}

const HASHCAT_TAG: &str = "$vbox$0$";
const JOHN_TAG: &str = "$vdi$";
const AES128_KEY: usize = 32;
const AES256_KEY: usize = 64;

fn virtualbox_modes(value: &Virtualbox) -> Vec<Mode> {
    let mut modes = vec![match value.encrypted_key.len() {
        AES128_KEY => Mode::Hashcat(27500),
        _ => Mode::Hashcat(27600),
    }];
    modes.extend(Virtualbox::DESCRIPTOR.john_modes());
    modes
}

impl Parse for Virtualbox {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.starts_with(JOHN_TAG) {
            let mut fields = FieldReader::new(input, JOHN_TAG, '$')?;
            let key_len = match fields.text("cipher")? {
                "aes-xts128" => AES128_KEY,
                "aes-xts256" => AES256_KEY,
                _ => {
                    return Err(fields.error(
                        ParseErrorKind::InvalidCharacter,
                        "cipher must be `aes-xts128` or `aes-xts256`",
                    ));
                }
            };
            fields.expect("sha256", "PBKDF2 digest")?;
            let iterations = fields.iterations()?;
            let second_iterations = fields.iterations()?;
            fields.expect(&key_len.to_string(), "key length")?;
            fields.expect("32", "salt length")?;
            let value = Self {
                iterations,
                salt: fields.hex_array("salt")?,
                second_iterations,
                second_salt: fields.hex_array("second salt")?,
                encrypted_key: fields.hex_of_length("encrypted key", key_len, key_len)?,
                digest: fields.hex_array("digest")?,
            };
            fields.finish()?;
            return Ok(value);
        }

        let mut fields = FieldReader::new(input, HASHCAT_TAG, '$')?;
        let iterations = fields.iterations()?;
        let salt = fields.hex_array("salt")?;
        let key_len = match fields.decimal::<u32>("key size")? {
            8 => AES128_KEY,
            16 => AES256_KEY,
            _ => {
                return Err(fields.error(
                    ParseErrorKind::InvalidLength,
                    "key size must be 8 or 16 words",
                ));
            }
        };
        let value = Self {
            iterations,
            salt,
            encrypted_key: fields.hex_of_length("encrypted key", key_len, key_len)?,
            second_iterations: fields.iterations()?,
            second_salt: fields.hex_array("second salt")?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Virtualbox {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let key_len = self.encrypted_key.len();
        let salt = crate::format::hex(self.salt);
        let key = crate::format::hex(&self.encrypted_key);
        let second_salt = crate::format::hex(self.second_salt);
        let digest = crate::format::hex(self.digest);
        let (iterations, second_iterations) = (self.iterations, self.second_iterations);
        match opts.tool {
            Tool::John => format!(
                "{JOHN_TAG}aes-xts{}$sha256${iterations}${second_iterations}${key_len}$32${salt}${second_salt}${key}${digest}",
                key_len * 4
            ),
            _ => format!(
                "{HASHCAT_TAG}{iterations}${salt}${}${key}${second_iterations}${second_salt}${digest}",
                key_len / 4
            ),
        }
    }
}
