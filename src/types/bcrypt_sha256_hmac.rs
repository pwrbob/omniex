//! passlib bcrypt-sha256 hashes, rendered as
//! `$bcrypt-sha256$v=2,t=2b,r=<cost>$<salt>$<digest>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// bcrypt of an HMAC-SHA256 of the password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "bcrypt(HMAC-SHA256)",
    slug = "bcrypt-sha256-hmac",
    hashcat = [30601],
)]
pub struct BcryptSha256Hmac {
    /// Cost parameter (1 to 31)
    #[field(role = iterations, encoding = decimal)]
    pub cost: u8,

    /// 22-character salt
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 31-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const TAG: &str = "$bcrypt-sha256$v=2,t=2b,r=";
const MAX_COST: u32 = 31;
const SALT_LEN: usize = 22;
const DIGEST_LEN: usize = 31;

impl Parse for BcryptSha256Hmac {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let cost = fields.decimal_max("cost", MAX_COST)? as u8;
        if cost == 0 {
            return Err(fields.error(ParseErrorKind::InvalidLength, "cost must be at least 1"));
        }
        let salt = fields.text("salt")?;
        parse::check_crypt64(salt, fields.offset(), SALT_LEN, "salt")?;
        let digest = fields.text("digest")?;
        parse::check_crypt64(digest, fields.offset(), DIGEST_LEN, "digest")?;
        fields.finish()?;
        Ok(Self {
            cost,
            salt: salt.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

impl Render for BcryptSha256Hmac {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}${}${}", self.cost, self.salt, self.digest)
    }
}
