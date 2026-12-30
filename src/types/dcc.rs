//! Domain Cached Credentials (version 1), rendered as `<digest>:<user>` for
//! hashcat and `<user>:<digest>` for John. John's `M$<user>#<digest>` is read
//! too.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Domain Cached Credentials.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Domain Cached Credentials",
    slug = "dcc",
    hashcat = [1100, 31500],
    john = ["mscash"],
    modes_fn = dcc_modes,
)]
pub struct Dcc {
    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],

    /// User name
    #[field(role = username, encoding = ascii)]
    pub username: String,
}

const JOHN_TAG: &str = "M$";
const HASHCAT_MAX_USERNAME: usize = 256;
/// John counts UTF-16 units.
const JOHN_MAX_USERNAME: usize = 19;

pub fn dcc_modes(value: &Dcc) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.username.chars().count() <= HASHCAT_MAX_USERNAME {
        modes.extend([Mode::Hashcat(1100), Mode::Hashcat(31500)]);
    }
    if (1..=JOHN_MAX_USERNAME).contains(&value.username.encode_utf16().count()) {
        modes.push(Mode::John("mscash"));
    }
    modes
}

impl Parse for Dcc {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let tagged = input
            .strip_prefix(JOHN_TAG)
            .and_then(|rest| rest.rsplit_once('#'))
            .filter(|(username, digest)| digest.len() == 32 && !username.contains(':'));
        if let Some((username, digest)) = tagged {
            return Ok(Self {
                digest: parse::decode_hex_field(
                    digest,
                    JOHN_TAG.len() + username.len() + 1,
                    "digest",
                )?,
                username: username.to_owned(),
            });
        }
        let (first, second, second_offset) = parse::split_once(input, ':', 0)?;
        if let Some(offset) = second.find(':') {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                second_offset + offset,
                "username must not contain `:`",
            ));
        }
        // hashcat puts the digest first and John the user name.
        let error = match parse::decode_hex_field(first, 0, "digest") {
            Ok(digest) => {
                return Ok(Self {
                    digest,
                    username: second.to_owned(),
                });
            }
            Err(error) => error,
        };
        match parse::decode_hex_field(second, second_offset, "digest") {
            Ok(digest) if !first.is_empty() => Ok(Self {
                digest,
                username: first.to_owned(),
            }),
            _ => Err(error),
        }
    }
}

impl Render for Dcc {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        match opts.tool {
            Tool::Hashcat => format!("{digest}:{}", self.username),
            Tool::John => format!("{}:{digest}", self.username),
        }
    }
}
