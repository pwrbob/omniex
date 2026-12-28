//! MongoDB MONGODB-CR hashes, rendered as `$mongodb$0$<user>$<digest>` for the
//! stored password hash and `$mongodb$1$<user>$<salt>$<digest>` for a sniffed
//! login.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// MongoDB MONGODB-CR hashes, used before SCRAM.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "MongoDB legacy",
    slug = "mongodb-legacy",
    hashcat = [],
    john = ["MongoDB"]
)]
pub struct MongodbJohn {
    /// User name (at most 127 bytes)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// 8-byte server nonce (network logins only)
    #[field(role = salt, encoding = hex)]
    pub salt: Option<[u8; 8]>,

    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$mongodb$";
const MAX_USERNAME: usize = 127;

impl Parse for MongodbJohn {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let kind: u32 = fields.decimal("MongoDB hash type")?;
        if kind > 1 {
            return Err(fields.error(
                ParseErrorKind::Unsupported,
                "the MongoDB hash type must be 0 or 1",
            ));
        }
        let username = fields.text("user name")?;
        parse::check_text_length(username, fields.offset(), MAX_USERNAME, "user name")?;
        let value = Self {
            username: username.to_owned(),
            salt: (kind == 1).then(|| fields.hex_array("salt")).transpose()?,
            digest: fields.hex_array("digest")?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for MongodbJohn {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        match self.salt {
            None => format!("{TAG}0${}${digest}", self.username),
            Some(salt) => format!(
                "{TAG}1${}${}${digest}",
                self.username,
                crate::format::hex(salt)
            ),
        }
    }
}
