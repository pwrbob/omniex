//! TeamSpeak 3 channel passwords, rendered as `$teamspeak$3$<digest>$<salt>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// TeamSpeak 3 channel password hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Teamspeak 3 (channel hash)",
    slug = "teamspeak3",
    hashcat = [28300],
)]
pub struct Teamspeak3 {
    /// 20-byte SHA1 digest
    #[field(role = digest, encoding = base64)]
    pub digest: [u8; 20],

    /// Base64 salt (152 characters, hashed as text)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,
}

const TAG: &str = "$teamspeak$3$";
const SALT_LEN: usize = 152;

impl Parse for Teamspeak3 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let digest = fields.text("digest")?;
        let digest = parse::decode_base64_field(digest, fields.offset(), "digest")?;
        let salt = fields.text("salt")?;
        parse::decode_base64(salt, fields.offset())?;
        if salt.len() != SALT_LEN {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!("salt must be {SALT_LEN} characters"),
            ));
        }
        fields.finish()?;
        Ok(Self {
            digest,
            salt: salt.to_owned(),
        })
    }
}

impl Render for Teamspeak3 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}${}", crate::format::base64(self.digest), self.salt)
    }
}
