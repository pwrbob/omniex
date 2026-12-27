//! gost-yescrypt hashes, rendered as `$gy$<parameters>$<salt>$<digest>`.

use crate::parse;
use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// gost-yescrypt hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "gost-yescrypt",
    slug = "gost-yescrypt",
    hashcat = [36200],
)]
pub struct GostYescrypt {
    /// Encoded cost parameters (e.g. `j9T`)
    #[field(role = iterations, encoding = ascii)]
    pub parameters: String,

    /// Encoded salt (at most 86 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 43-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const TAG: &str = "$gy$";
const MAX_SALT: usize = 86;
const DIGEST_LEN: usize = 43;

impl Parse for GostYescrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let parameters = fields.text("parameters")?;
        if parameters.is_empty() {
            return Err(fields.error(ParseErrorKind::InvalidLength, "missing cost parameters"));
        }
        parse::check_crypt64(parameters, fields.offset(), parameters.len(), "parameters")?;
        let salt = fields.text("salt")?;
        parse::check_text_length(salt, fields.offset(), MAX_SALT, "salt")?;
        parse::check_crypt64(salt, fields.offset(), salt.len(), "salt")?;
        let digest = fields.text("digest")?;
        parse::check_crypt64(digest, fields.offset(), DIGEST_LEN, "digest")?;
        fields.finish()?;
        Ok(Self {
            parameters: parameters.to_owned(),
            salt: salt.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

impl Render for GostYescrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}${}${}", self.parameters, self.salt, self.digest)
    }
}
