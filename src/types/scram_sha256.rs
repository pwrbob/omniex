//! SCRAM-SHA-256 verifiers of PostgreSQL and MongoDB, rendered for hashcat as
//! `SCRAM-SHA-256$<iterations>:<salt>$<stored key>:<server key>` or
//! `$mongodb-scram$*1*<user>*<iterations>*<salt>*<server key>`, and for John as
//! `$scram-pbkdf2-sha256$<iterations>$<salt>$<server key>`.

use super::mongodb_scram::parse_username;
use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// SCRAM-SHA-256 verifier.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SCRAM-SHA-256 (PostgreSQL, MongoDB)",
    slug = "scram-sha256",
    hashcat = [40053, 40055],
    john = ["SCRAM-PBKDF2-SHA256"],
    modes_fn = scram_sha256_modes,
)]
pub struct ScramSha256 {
    /// MongoDB user name (not part of the key derivation)
    #[field(role = username, encoding = ascii)]
    pub username: Option<String>,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 64 bytes)
    #[field(role = salt, encoding = base64)]
    pub salt: Vec<u8>,

    /// StoredKey, the hashed client key (PostgreSQL only)
    #[field(role = other, encoding = base64)]
    pub stored_key: Option<[u8; 32]>,

    /// ServerKey
    #[field(role = digest, encoding = base64)]
    pub server_key: [u8; 32],
}

const POSTGRES_TAG: &str = "SCRAM-SHA-256$";
const MONGODB_TAG: &str = "$mongodb-scram$*1*";
const JOHN_TAG: &str = "$scram-pbkdf2-sha256$";

const MAX_SALT: usize = 64;
const MONGODB_SALT: usize = 28;
const HASHCAT_MAX_USERNAME: usize = 64;
const HASHCAT_MAX_ITERATIONS: u32 = 9_999_999;
const JOHN_MAX_SALT: usize = 28;
const JOHN_MAX_ITERATIONS: u32 = i32::MAX as u32;

fn scram_sha256_modes(value: &ScramSha256) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        if value.stored_key.is_some() {
            modes.push(Mode::Hashcat(40055));
        } else if value.salt.len() == MONGODB_SALT
            && value.username.as_deref().unwrap_or_default().len() <= HASHCAT_MAX_USERNAME
        {
            modes.push(Mode::Hashcat(40053));
        }
    }
    // John loads only salts whose base64 text ends in two padding characters.
    if value.salt.len() % 3 == 1
        && value.salt.len() <= JOHN_MAX_SALT
        && value.iterations <= JOHN_MAX_ITERATIONS
    {
        modes.extend(ScramSha256::DESCRIPTOR.john_modes());
    }
    modes
}

fn parse_salt(text: &str, base: usize) -> Result<Vec<u8>, ParseError> {
    let salt = parse::decode_base64(text, base)?;
    if salt.len() > MAX_SALT {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            base,
            format!("salt must be at most {MAX_SALT} bytes"),
        ));
    }
    Ok(salt)
}

impl Parse for ScramSha256 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(rest) = input.strip_prefix(MONGODB_TAG) {
            let base = MONGODB_TAG.len();
            let fields = parse::split_fields(rest, '*', 4)?;
            return Ok(Self {
                username: Some(parse_username(fields[0].0, base + fields[0].1)?),
                iterations: parse::iterations(fields[1].0, base + fields[1].1)?,
                salt: parse_salt(fields[2].0, base + fields[2].1)?,
                stored_key: None,
                server_key: parse::decode_base64_field(
                    fields[3].0,
                    base + fields[3].1,
                    "server key",
                )?,
            });
        }
        if let Some(rest) = input.strip_prefix(JOHN_TAG) {
            let base = JOHN_TAG.len();
            let fields = parse::split_fields(rest, '$', 3)?;
            return Ok(Self {
                username: None,
                iterations: parse::iterations(fields[0].0, base + fields[0].1)?,
                salt: parse_salt(fields[1].0, base + fields[1].1)?,
                stored_key: None,
                server_key: parse::decode_base64_field(
                    fields[2].0,
                    base + fields[2].1,
                    "server key",
                )?,
            });
        }

        let rest = parse::strip_prefix(input, POSTGRES_TAG, 0)?;
        let base = POSTGRES_TAG.len();
        let (parameters, keys, keys_offset) = parse::split_once(rest, '$', base)?;
        let (iterations, salt, salt_offset) = parse::split_once(parameters, ':', base)?;
        let (stored_key, server_key, server_key_offset) =
            parse::split_once(keys, ':', keys_offset)?;
        Ok(Self {
            username: None,
            iterations: parse::iterations(iterations, base)?,
            salt: parse_salt(salt, salt_offset)?,
            stored_key: Some(parse::decode_base64_field(
                stored_key,
                keys_offset,
                "stored key",
            )?),
            server_key: parse::decode_base64_field(server_key, server_key_offset, "server key")?,
        })
    }
}

impl Render for ScramSha256 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let iterations = self.iterations;
        let salt = crate::format::base64(&self.salt);
        let server_key = crate::format::base64(self.server_key);
        match (opts.tool, self.stored_key) {
            (Tool::John, _) => format!("{JOHN_TAG}{iterations}${salt}${server_key}"),
            (_, Some(stored_key)) => format!(
                "{POSTGRES_TAG}{iterations}:{salt}${}:{server_key}",
                crate::format::base64(stored_key)
            ),
            (_, None) => format!(
                "{MONGODB_TAG}{}*{iterations}*{salt}*{server_key}",
                crate::format::base64(self.username.as_deref().unwrap_or_default())
            ),
        }
    }
}
