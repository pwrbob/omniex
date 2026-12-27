//! BlackBerry Enterprise Server 10 hashes, rendered as `$bbes10$<digest>$<salt>`.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// BlackBerry Enterprise Server 10 hash (iterated SHA512).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Blackberry-ES10",
    slug = "blackberry-es10",
    hashcat = [],
    john = ["Blackberry-ES10"],
)]
pub struct BlackberryEs10 {
    /// 64-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],

    /// Salt (at most 64 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,
}

const TAG: &str = "$bbes10$";
const MAX_SALT: usize = 64;

impl Parse for BlackberryEs10 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let digest = fields.hex_array("digest")?;
        let salt = fields.text("salt")?;
        if salt.is_empty() || salt.len() > MAX_SALT {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("salt must be 1 to {MAX_SALT} bytes"),
            ));
        }
        let value = Self {
            digest,
            salt: salt.to_owned(),
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for BlackberryEs10 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(self.digest).to_uppercase(),
            self.salt
        )
    }
}
