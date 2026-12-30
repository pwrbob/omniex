//! Bitwarden master password hashes, rendered as `$bitwarden$<version>*<iterations>*<kdf>*<salt>*<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Bitwarden master password hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Bitwarden master password hash",
    slug = "bitwarden-master-hash",
    hashcat = [23400],
)]
pub struct BitwardenMasterHash {
    /// Format version
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Iteration count of the hash sent to the server
    #[field(role = iterations, encoding = decimal)]
    pub server_iterations: u32,

    /// Salt
    #[field(role = salt, encoding = base64)]
    pub salt: Vec<u8>,

    /// Digest
    #[field(role = digest, encoding = base64)]
    pub digest: Vec<u8>,
}

fn iterations((text, offset): (&str, usize), name: &str) -> Result<u32, ParseError> {
    match parse::decimal(text, offset, name)? {
        0 => Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            offset,
            format!("{name} must be positive"),
        )),
        count => Ok(count),
    }
}

impl Parse for BitwardenMasterHash {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$bitwarden$", 0)?;
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '*', 5)?;
        Ok(Self {
            version: parse::decimal(fields[0].0, fields[0].1, "Bitwarden version")?,
            iterations: iterations(fields[1], "Bitwarden iteration count")?,
            server_iterations: iterations(fields[2], "Bitwarden server iteration count")?,
            salt: parse::decode_base64(fields[3].0, fields[3].1)?,
            digest: parse::decode_base64(fields[4].0, fields[4].1)?,
        })
    }
}

impl Render for BitwardenMasterHash {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$bitwarden${}*{}*{}*{}*{}",
            self.version,
            self.iterations,
            self.server_iterations,
            crate::format::base64(&self.salt),
            crate::format::base64(&self.digest)
        )
    }
}
