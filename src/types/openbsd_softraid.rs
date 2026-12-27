//! OpenBSD softraid crypto volumes, rendered as
//! `$openbsd-softraid$<iterations>$<salt>$<keys>$<checksum>$<kdf>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// OpenBSD softraid crypto volume.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "OpenBSD softraid",
    slug = "openbsd-softraid",
    hashcat = [38800, 38810],
    john = ["OpenBSD-SoftRAID"],
    modes_fn = openbsd_softraid_modes,
)]
pub struct OpenbsdSoftraid {
    /// Iteration count or bcrypt-pbkdf rounds
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 128-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 128],

    /// Encrypted disk keys (2048 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub masked_keys: Vec<u8>,

    /// HMAC-SHA1 of the disk keys
    #[field(role = digest, encoding = hex)]
    pub checksum: [u8; 20],

    /// Key derivation: 1 (PBKDF2-HMAC-SHA1) or 3 (bcrypt-pbkdf)
    #[field(role = other, encoding = decimal)]
    pub kdf: u8,
}

const TAG: &str = "$openbsd-softraid$";
const KEYS_LEN: usize = 2048;
const KDF_PBKDF2: u8 = 1;
const KDF_BCRYPT: u8 = 3;

fn openbsd_softraid_modes(value: &OpenbsdSoftraid) -> Vec<Mode> {
    let mut modes = vec![match value.kdf {
        KDF_PBKDF2 => Mode::Hashcat(38800),
        _ => Mode::Hashcat(38810),
    }];
    modes.extend(OpenbsdSoftraid::DESCRIPTOR.john_modes());
    modes
}

impl Parse for OpenbsdSoftraid {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let value = Self {
            iterations: fields.iterations()?,
            salt: fields.hex_array("salt")?,
            masked_keys: fields.hex_of_length("masked keys", KEYS_LEN, KEYS_LEN)?,
            checksum: fields.hex_array("checksum")?,
            // Lines from before OpenBSD 6.1 do not name the key derivation.
            kdf: if fields.is_done() {
                KDF_PBKDF2
            } else {
                fields.decimal("key derivation")?
            },
        };
        if !matches!(value.kdf, KDF_PBKDF2 | KDF_BCRYPT) {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "key derivation must be 1 (PBKDF2) or 3 (bcrypt-pbkdf)",
            ));
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for OpenbsdSoftraid {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}${}",
            self.iterations,
            crate::format::hex(self.salt),
            crate::format::hex(&self.masked_keys),
            crate::format::hex(self.checksum),
            self.kdf
        )
    }
}
