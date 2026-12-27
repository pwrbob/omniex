//! Java keystores (JKS), rendered as
//! `$keystore$<target>$<length>$<data>$<digest>$<key count>$<key length>$<key>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Password of a Java keystore, or of one key in it.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Java KeyStore (JKS)",
    slug = "keystore",
    hashcat = [],
    john = ["keystore"],
)]
pub struct Keystore {
    /// Attacked password: 0 (keystore) or 1 (private key)
    #[field(role = other, encoding = decimal)]
    pub target: u8,

    /// Keystore without its digest
    #[field(role = salt, encoding = hex)]
    pub data: Vec<u8>,

    /// SHA1 of the password and keystore
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],

    /// Encrypted private key (required for target 1)
    #[field(role = ciphertext, encoding = hex)]
    pub key: Option<Vec<u8>>,
}

const TAG: &str = "$keystore$";
pub(crate) const TARGET_STORE: u8 = 0;
pub(crate) const TARGET_KEY: u8 = 1;
/// John's limit on the keystore and on the key.
pub(crate) const MAX_DATA: usize = 819_200;

impl Parse for Keystore {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let target = fields.decimal_max("target", 1)? as u8;
        let data = fields.sized_hex("keystore", MAX_DATA)?;
        let digest = fields.hex_array("digest")?;
        let keys = fields.decimal_max("key count", 1)?;
        if keys == 0 && target == TARGET_KEY {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "a private key target needs a key",
            ));
        }
        let key = if keys == 1 {
            Some(fields.sized_hex("key", MAX_DATA)?)
        } else {
            fields.expect("0", "key length")?;
            // John also accepts the line without its empty last field.
            if !fields.is_done() {
                fields.expect("", "key")?;
            }
            None
        };
        fields.finish()?;
        Ok(Self {
            target,
            data,
            digest,
            key,
        })
    }
}

impl Render for Keystore {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let key = self.key.as_deref().unwrap_or_default();
        format!(
            "{TAG}{}${}${}${}${}${}${}",
            self.target,
            self.data.len(),
            crate::format::hex(&self.data),
            crate::format::hex(self.digest),
            u8::from(self.key.is_some()),
            key.len(),
            crate::format::hex(key)
        )
    }
}
