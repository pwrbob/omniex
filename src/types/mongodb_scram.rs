//! MongoDB SCRAM-SHA-1 credentials, rendered as
//! `$mongodb-scram$*0*<user>*<iterations>*<salt>*<server key>` for hashcat and
//! `$scram$<user>$<iterations>$<salt>$<stored key>` for John.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// MongoDB SCRAM-SHA-1 credential.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "MongoDB SCRAM-SHA-1",
    slug = "mongodb-scram",
    hashcat = [24100],
    john = ["SCRAM-PBKDF2-SHA1-MongoDB"],
    modes_fn = mongodb_scram_modes,
)]
pub struct MongodbScram {
    /// User name
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 16-byte salt
    #[field(role = salt, encoding = base64)]
    pub salt: [u8; 16],

    /// StoredKey, the hashed client key (unknown in hashcat's form)
    #[field(role = digest, encoding = base64)]
    pub stored_key: Option<[u8; 20]>,

    /// ServerKey (unknown in John's form)
    #[field(role = digest, encoding = base64)]
    pub server_key: Option<[u8; 20]>,
}

const HASHCAT_TAG: &str = "$mongodb-scram$*0*";
const JOHN_TAG: &str = "$scram$";

const HASHCAT_MAX_USERNAME: usize = 57;
const HASHCAT_MAX_ITERATIONS: u32 = 9_999_999;
const JOHN_MAX_USERNAME: usize = 127;
const JOHN_MAX_ITERATIONS: u32 = i32::MAX as u32;

fn mongodb_scram_modes(value: &MongodbScram) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.server_key.is_some()
        && value.username.len() <= HASHCAT_MAX_USERNAME
        && value.iterations <= HASHCAT_MAX_ITERATIONS
    {
        modes.push(Mode::Hashcat(24100));
    }
    if value.stored_key.is_some()
        && value.username.len() <= JOHN_MAX_USERNAME
        && !value
            .username
            .contains(|c: char| matches!(c, '$' | ':') || c.is_control())
        && value.iterations <= JOHN_MAX_ITERATIONS
    {
        modes.extend(MongodbScram::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for MongodbScram {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(rest) = input.strip_prefix(JOHN_TAG) {
            let base = JOHN_TAG.len();
            let fields = parse::split_fields(rest, '$', 4)?;
            return Ok(Self {
                username: fields[0].0.to_owned(),
                iterations: parse::iterations(fields[1].0, base + fields[1].1)?,
                salt: parse::decode_base64_field(fields[2].0, base + fields[2].1, "salt")?,
                stored_key: Some(parse::decode_base64_field(
                    fields[3].0,
                    base + fields[3].1,
                    "stored key",
                )?),
                server_key: None,
            });
        }

        let rest = parse::strip_prefix(input, HASHCAT_TAG, 0)?;
        let base = HASHCAT_TAG.len();
        let fields = parse::split_fields(rest, '*', 4)?;
        Ok(Self {
            username: parse_username(fields[0].0, base + fields[0].1)?,
            iterations: parse::iterations(fields[1].0, base + fields[1].1)?,
            salt: parse::decode_base64_field(fields[2].0, base + fields[2].1, "salt")?,
            stored_key: None,
            server_key: Some(parse::decode_base64_field(
                fields[3].0,
                base + fields[3].1,
                "server key",
            )?),
        })
    }
}

impl Render for MongodbScram {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let salt = crate::format::base64(self.salt);
        match opts.tool {
            Tool::John => format!(
                "{JOHN_TAG}{}${}${salt}${}",
                self.username,
                self.iterations,
                crate::format::base64(self.stored_key.unwrap_or_default())
            ),
            _ => format!(
                "{HASHCAT_TAG}{}*{}*{salt}*{}",
                crate::format::base64(&self.username),
                self.iterations,
                crate::format::base64(self.server_key.unwrap_or_default())
            ),
        }
    }
}

/// Decodes the base64 user name of a `$mongodb-scram$` line. MongoDB user
/// names are BSON strings, which are UTF-8.
pub(super) fn parse_username(text: &str, base: usize) -> Result<String, ParseError> {
    if text.is_empty() {
        return Ok(String::new());
    }
    String::from_utf8(parse::decode_base64(text, base)?).map_err(|_| {
        parse::error(
            ParseErrorKind::InvalidCharacter,
            base,
            "user name must be UTF-8",
        )
    })
}
