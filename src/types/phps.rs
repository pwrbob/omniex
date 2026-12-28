//! PHPS, rendered as `$PHPS$<salt>$<digest>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// PHPS password hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "PHPS",
    slug = "phps",
    hashcat = [2612],
    john = ["PHPS", "PHPS2"],
    modes_fn = phps_modes,
)]
pub struct Phps {
    /// Salt
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// 16-byte MD5 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$PHPS$";
const MAX_SALT: usize = 256;
const JOHN_SALT: usize = 3;

fn phps_modes(value: &Phps) -> Vec<Mode> {
    let mut modes = vec![Mode::Hashcat(2612)];
    if value.salt.len() == JOHN_SALT {
        modes.extend(Phps::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Phps {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (salt, salt_offset, digest, digest_offset) =
            if let Some(line) = parse::dynamic_line(input, 6)? {
                (line.salt, line.salt_offset, line.digest, line.digest_offset)
            } else {
                let rest = parse::strip_prefix(input, TAG, 0)?;
                let (salt, digest, offset) = parse::split_once(rest, '$', TAG.len())?;
                (
                    parse::decode_hex(salt, TAG.len())?,
                    TAG.len(),
                    digest,
                    offset,
                )
            };
        if salt.is_empty() || salt.len() > MAX_SALT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                salt_offset,
                "PHPS salt must be 1 to 256 bytes",
            ));
        }

        Ok(Self {
            salt,
            digest: parse::decode_hex_field::<16>(digest, digest_offset, "digest")?,
        })
    }
}

impl Render for Phps {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}",
            crate::format::hex(&self.salt),
            crate::format::hex(self.digest)
        )
    }
}
