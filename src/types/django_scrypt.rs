//! django-scrypt hashes, rendered as
//! `scrypt$<salt>$<log2 N>$<r>$<p>$64$<digest>`.

use crate::parse;
use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// django-scrypt hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "django-scrypt",
    slug = "django-scrypt",
    hashcat = [],
    john = ["django-scrypt"],
)]
pub struct DjangoScrypt {
    /// Salt (at most 32 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// Binary logarithm of the CPU/memory cost
    #[field(role = iterations, encoding = decimal)]
    pub log_n: u8,

    /// Block size parameter
    #[field(role = other, encoding = decimal)]
    pub r: u32,

    /// Parallelization parameter
    #[field(role = other, encoding = decimal)]
    pub p: u32,

    /// 64-byte digest
    #[field(role = digest, encoding = base64)]
    pub digest: [u8; 64],
}

const TAG: &str = "scrypt$";
const MAX_SALT: usize = 32;

impl Parse for DjangoScrypt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let salt = fields.text("salt")?;
        parse::check_text_length(salt, fields.offset(), MAX_SALT, "salt")?;
        let log_n = fields.decimal_max("cost", 30)?;
        let r = fields.decimal("block size")?;
        let p = fields.decimal("parallelization")?;
        if log_n == 0 || r == 0 || p == 0 {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "scrypt parameters must be at least 1",
            ));
        }
        fields.expect("64", "digest length")?;
        let digest = fields.text("digest")?;
        let value = Self {
            salt: salt.to_owned(),
            log_n: log_n as u8,
            r,
            p,
            digest: parse::decode_base64_field(digest, fields.offset(), "digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for DjangoScrypt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}$64${}",
            self.salt,
            self.log_n,
            self.r,
            self.p,
            crate::format::base64(self.digest)
        )
    }
}
