//! FileVault 2 hashes, rendered as
//! `$fvde$<primary key>$16$<salt>$<iterations>$<wrapped key>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Apple FileVault 2 hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "FileVault 2", slug = "filevault2", hashcat = [16700], john = ["FVDE"])]
pub struct FileVault2 {
    /// Core Data key (`1`)
    #[field(role = other, encoding = decimal)]
    pub primary_key: u32,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 24-byte wrapped key
    #[field(role = ciphertext, encoding = hex)]
    pub wrapped_key: [u8; 24],
}

impl Parse for FileVault2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$fvde$", 0)?;
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '$', 5)?;
        let primary_key = parse::decimal::<u32>(fields[0].0, fields[0].1, "FileVault primary key")?;
        if parse::decimal::<u32>(fields[1].0, fields[1].1, "FileVault salt length")? != 16 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                fields[1].1,
                "FileVault salts are 16 bytes",
            ));
        }
        let iterations =
            parse::decimal::<u32>(fields[3].0, fields[3].1, "FileVault iteration count")?;
        Ok(Self {
            primary_key,
            salt: parse::decode_hex_field::<16>(fields[2].0, fields[2].1, "salt")?,
            iterations,
            wrapped_key: parse::decode_hex_field::<24>(fields[4].0, fields[4].1, "wrapped key")?,
        })
    }
}

impl Render for FileVault2 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$fvde${}$16${}${}${}",
            self.primary_key,
            crate::format::hex(self.salt),
            self.iterations,
            crate::format::hex(self.wrapped_key)
        )
    }
}
