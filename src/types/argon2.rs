//! Argon2 hashes, rendered as
//! `$argon2<variant>$v=<version>$m=<memory>,t=<iterations>,p=<parallelism>$<salt>$<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Argon2 hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Argon2",
    slug = "argon2",
    hashcat = [34000, 70000],
    john = ["Argon2"],
    modes_fn = argon2_modes,
)]
pub struct Argon2 {
    /// Variant name (`argon2d`, `argon2i` or `argon2id`)
    #[field(role = other, encoding = ascii)]
    pub variant: String,

    /// Argon2 format version
    #[field(role = other, encoding = decimal)]
    pub version: u32,

    /// Memory usage in KiB
    #[field(role = other, encoding = decimal)]
    pub memory: u32,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Parallelism
    #[field(role = other, encoding = decimal)]
    pub parallelism: u32,

    /// Salt
    #[field(role = salt, encoding = base64)]
    pub salt: Vec<u8>,

    /// Digest
    #[field(role = digest, encoding = base64)]
    pub digest: Vec<u8>,
}

/// hashcat 70000 reads Argon2id only.
fn argon2_modes(value: &Argon2) -> Vec<crate::Mode> {
    let mut modes = vec![crate::Mode::Hashcat(34000)];
    if value.variant == "argon2id" {
        modes.push(crate::Mode::Hashcat(70000));
    }
    modes.extend(Argon2::DESCRIPTOR.john_modes());
    modes
}

impl Parse for Argon2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$", 0)?;
        let (variant, rest, rest_offset) = parse::split_once(rest, '$', 1)?;
        if !matches!(variant, "argon2d" | "argon2i" | "argon2id") {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                1,
                "expected an Argon2 variant",
            ));
        }
        let fields = parse::split_fields_at(rest, input.len() - rest.len(), '$', 4)?;
        let version = fields[0].0.strip_prefix("v=").ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                rest_offset,
                "expected an Argon2 version",
            )
        })?;
        let version = parse::decimal::<u32>(version, rest_offset + "v=".len(), "Argon2 version")?;
        let params = parse::split_fields_at(fields[1].0, fields[1].1, ',', 3)?;
        let parameter = |index: usize, prefix: &str, name: &str| -> Result<u32, ParseError> {
            let (text, offset) = params[index];
            let value = parse::strip_prefix(text, prefix, offset)?;
            parse::decimal(value, offset + prefix.len(), name)
        };
        Ok(Self {
            variant: variant.to_owned(),
            version,
            memory: parameter(0, "m=", "Argon2 memory cost")?,
            iterations: parameter(1, "t=", "Argon2 iteration count")?,
            parallelism: parameter(2, "p=", "Argon2 parallelism")?,
            salt: parse::decode_base64(fields[2].0, fields[2].1)?,
            digest: parse::decode_base64(fields[3].0, fields[3].1)?,
        })
    }
}

impl Render for Argon2 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "${}$v={}$m={},t={},p={}${}${}",
            self.variant,
            self.version,
            self.memory,
            self.iterations,
            self.parallelism,
            crate::format::base64_no_pad(&self.salt),
            crate::format::base64_no_pad(&self.digest)
        )
    }
}
