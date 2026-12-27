//! MySQL `$A$` hashes, rendered as `$mysql$A$<cost>*<salt>*<digest>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// MySQL `caching_sha2_password` hash (sha256crypt).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "MySQL $A$ (sha256crypt)",
    slug = "mysql-a",
    hashcat = [7401],
)]
pub struct MysqlA {
    /// Iteration count in thousands
    #[field(role = iterations, encoding = decimal)]
    pub cost: u16,

    /// 20-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 20],

    /// 43-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const TAG: &str = "$mysql$A$";
const DIGEST_LEN: usize = 43;

impl Parse for MysqlA {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let text = fields.text("cost")?;
        if !matches!(text.len(), 3 | 4) {
            return Err(fields.error(ParseErrorKind::InvalidLength, "cost must be 3 or 4 digits"));
        }
        let cost = parse::decimal(text, fields.offset(), "cost")?;
        if cost == 0 {
            return Err(fields.error(ParseErrorKind::InvalidLength, "cost must be at least 1"));
        }
        let salt = fields.hex_array("salt")?;
        let digest: [u8; DIGEST_LEN] = fields.hex_array("digest")?;
        let digest = String::from_utf8_lossy(&digest).into_owned();
        parse::check_crypt64(&digest, fields.offset(), DIGEST_LEN, "digest")?;
        fields.finish()?;
        Ok(Self { cost, salt, digest })
    }
}

impl Render for MysqlA {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{:03}*{}*{}",
            self.cost,
            crate::format::hex(self.salt).to_uppercase(),
            crate::format::hex(&self.digest).to_uppercase()
        )
    }
}
