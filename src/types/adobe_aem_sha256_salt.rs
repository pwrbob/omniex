//! Adobe AEM (SSPR, SHA-256 with Salt), rendered as `$sspr$3$<iterations>$<salt>$<digest>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Adobe AEM (SSPR, SHA-256 with Salt) hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Adobe AEM (SSPR, SHA-256 with Salt)",
    slug = "adobe-aem-sha256-salt",
    hashcat = [40061],
    john = ["sspr"],
    modes_fn = adobe_aem_sha256_salt_modes,
)]
pub struct AdobeAemSha256Salt {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 32-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],
}

fn adobe_aem_sha256_salt_modes(value: &AdobeAemSha256Salt) -> Vec<Mode> {
    super::sspr::modes(
        AdobeAemSha256Salt::DESCRIPTOR.john_modes(),
        (40061, 1_000, 16),
        value.iterations,
        &value.salt,
    )
}

impl Parse for AdobeAemSha256Salt {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$sspr$3$", 0)?;
        let fields = parse::split_fields(rest, '$', 3)?;
        let iterations = fields[0].0.parse::<u32>().map_err(|_| {
            parse::error(
                ParseErrorKind::InvalidCharacter,
                8,
                "invalid SSPR iteration count",
            )
        })?;
        Ok(Self {
            iterations,
            salt: fields[1].0.to_owned(),
            digest: parse::decode_hex_field::<32>(fields[2].0, fields[2].1, "digest")?,
        })
    }
}

impl Render for AdobeAemSha256Salt {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$sspr$3${}${}${}",
            self.iterations,
            self.salt,
            crate::format::hex(self.digest)
        )
    }
}
