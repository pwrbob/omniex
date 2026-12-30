//! Apple Secure Notes, rendered as `$ASN$*<version>*<iterations>*<salt>*<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Apple Secure Notes hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Apple Secure Notes",
    slug = "apple-secure-notes",
    hashcat = [16200], john = ["notes"],
    modes_fn = apple_secure_notes_modes,
)]
pub struct AppleSecureNotes {
    /// Format version
    #[field(role = other, encoding = decimal)]
    pub version: u32,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 16-byte salt, as hexadecimal digits
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 24-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 24],
}

const HASHCAT_MAX_ITERATIONS: u32 = 999_999;

pub fn apple_secure_notes_modes(value: &AppleSecureNotes) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        modes.push(crate::Mode::Hashcat(16200));
    }
    modes.extend(AppleSecureNotes::DESCRIPTOR.john_modes());
    modes
}

impl Parse for AppleSecureNotes {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$ASN$*", 0)?;
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '*', 4)?;
        Ok(Self {
            version: parse::decimal(fields[0].0, fields[0].1, "Apple Secure Notes version")?,
            iterations: parse::iterations(fields[1].0, fields[1].1)?,
            salt: crate::format::hex(parse::decode_hex_field::<16>(
                fields[2].0,
                fields[2].1,
                "salt",
            )?),
            digest: parse::decode_hex_field::<24>(fields[3].0, fields[3].1, "digest")?,
        })
    }
}

impl Render for AppleSecureNotes {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$ASN$*{}*{}*{}*{}",
            self.version,
            self.iterations,
            self.salt,
            crate::format::hex(self.digest)
        )
    }
}
