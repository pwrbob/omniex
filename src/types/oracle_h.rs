//! Oracle 7 to 10g hashes (the `H:` type), rendered as `<digest>:<user>` for
//! hashcat and `O$<user>#<digest>` for John.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Oracle 7 to 10g DES hash, salted with the user name.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Oracle H",
    slug = "oracle-h",
    hashcat = [3100],
    john = ["oracle"],
    modes_fn = oracle_h_modes,
)]
pub struct OracleH {
    /// 8-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 8],

    /// User name (at most 30 characters)
    #[field(role = salt, encoding = ascii)]
    pub username: String,
}

const JOHN_TAG: &str = "O$";
const MAX_USERNAME: usize = 30;

fn oracle_h_modes(value: &OracleH) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.username.len() <= MAX_USERNAME {
        modes.push(Mode::Hashcat(3100));
    }
    if !value.username.contains(':') {
        modes.extend(OracleH::DESCRIPTOR.john_modes());
    }
    modes
}

fn username(text: &str, base: usize) -> Result<String, ParseError> {
    if !(1..=MAX_USERNAME).contains(&text.encode_utf16().count()) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            base,
            format!("user name must be 1 to {MAX_USERNAME} characters"),
        ));
    }
    Ok(text.to_owned())
}

impl Parse for OracleH {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(rest) = input.strip_prefix(JOHN_TAG) {
            let (name, digest) = rest.rsplit_once('#').ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidCharacter,
                    input.len(),
                    "expected `#`",
                )
            })?;
            return Ok(Self {
                digest: parse::decode_hex_field(digest, input.len() - digest.len(), "digest")?,
                username: username(name, JOHN_TAG.len())?,
            });
        }

        let (digest, name, name_offset) = parse::split_once(input, ':', 0)?;
        Ok(Self {
            digest: parse::decode_hex_field(digest, 0, "digest")?,
            username: username(name, name_offset)?,
        })
    }
}

impl Render for OracleH {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        match opts.tool {
            Tool::John => format!("{JOHN_TAG}{}#{}", self.username, digest.to_uppercase()),
            _ => format!("{digest}:{}", self.username),
        }
    }
}
