//! Signal for Android passphrases, rendered as
//! `$signal$1$<iterations>$<salt>$<MAC salt>$<secret and MAC>$<MAC>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Passphrase-encrypted master secret of Signal for Android.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Signal",
    slug = "signal",
    hashcat = [],
    john = ["Signal"],
)]
pub struct Signal {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 16-byte encryption salt
    #[field(role = salt, encoding = hex)]
    pub encryption_salt: [u8; 16],

    /// 16-byte MAC salt
    #[field(role = salt, encoding = hex)]
    pub mac_salt: [u8; 16],

    /// Encrypted master secret (at most 108 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub master_secret: Vec<u8>,

    /// HMAC-SHA1 of the master secret
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 20],
}

const TAG: &str = "$signal$1$";
const MAX_SECRET: usize = 128;

impl Signal {
    /// Splits a stored master secret, which ends with its MAC.
    pub(crate) fn split_secret(secret: &[u8]) -> Option<(Vec<u8>, [u8; 20])> {
        let (secret, mac) = secret.split_last_chunk()?;
        (secret.len() + mac.len() <= MAX_SECRET).then(|| (secret.to_vec(), *mac))
    }
}

impl Parse for Signal {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let iterations = fields.iterations()?;
        let encryption_salt = fields.hex_array("encryption salt")?;
        let mac_salt = fields.hex_array("MAC salt")?;
        let secret = fields.hex("master secret", MAX_SECRET)?;
        let mac: [u8; 20] = fields.hex_array("MAC")?;
        let master_secret = secret.strip_suffix(&mac).ok_or_else(|| {
            fields.error(
                ParseErrorKind::InvalidCharacter,
                "the master secret must end with the MAC",
            )
        })?;
        let value = Self {
            iterations,
            encryption_salt,
            mac_salt,
            master_secret: master_secret.to_vec(),
            mac,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Signal {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mac = crate::format::hex(self.mac);
        format!(
            "{TAG}{}${}${}${}{mac}${mac}",
            self.iterations,
            crate::format::hex(self.encryption_salt),
            crate::format::hex(self.mac_salt),
            crate::format::hex(&self.master_secret)
        )
    }
}
