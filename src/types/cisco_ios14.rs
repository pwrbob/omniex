//! Cisco IOS type 14 hashes, rendered as `$14$<md5crypt salt>$<scrypt salt>$<digest>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Cisco IOS type 14 hash (md5crypt and scrypt).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Cisco-IOS $14$",
    slug = "cisco-ios14",
    hashcat = [38200],
)]
pub struct CiscoIos14 {
    /// md5crypt salt (at most 6 characters)
    #[field(role = salt, encoding = ascii)]
    pub md5crypt_salt: String,

    /// 14-character scrypt salt
    #[field(role = salt, encoding = ascii)]
    pub scrypt_salt: String,

    /// 43-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const TAG: &str = "$14$";
const MAX_MD5CRYPT_SALT: usize = 6;
const SCRYPT_SALT_LEN: usize = 14;
const DIGEST_LEN: usize = 43;

impl Parse for CiscoIos14 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let md5crypt_salt = fields.text("md5crypt salt")?;
        parse::check_text_length(
            md5crypt_salt,
            fields.offset(),
            MAX_MD5CRYPT_SALT,
            "md5crypt salt",
        )?;
        let scrypt_salt = fields.text("scrypt salt")?;
        if scrypt_salt.len() != SCRYPT_SALT_LEN {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("scrypt salt must be {SCRYPT_SALT_LEN} characters"),
            ));
        }
        let digest = fields.text("digest")?;
        parse::check_crypt64(digest, fields.offset(), DIGEST_LEN, "digest")?;
        fields.finish()?;
        Ok(Self {
            md5crypt_salt: md5crypt_salt.to_owned(),
            scrypt_salt: scrypt_salt.to_owned(),
            digest: digest.to_owned(),
        })
    }
}

impl Render for CiscoIos14 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}",
            self.md5crypt_salt, self.scrypt_salt, self.digest
        )
    }
}
