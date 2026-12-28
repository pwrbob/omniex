//! Domain Cached Credentials 2, rendered as `$DCC2$<iterations>#<username>#<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// MS Cache 2 (Domain Cached Credentials 2) hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Domain Cached Credentials 2",
    slug = "dcc2",
    hashcat = [2100, 31600],
    modes_fn = dcc2_modes,
    john = ["mscash2"],
)]
pub struct Dcc2 {
    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// User name
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$DCC2$";
/// The count both tools use for a line without one.
const DEFAULT_ITERATIONS: u32 = 10240;
const HASHCAT_MAX_ITERATIONS: u32 = 999_999;
const HASHCAT_MAX_USERNAME: usize = 256;
const JOHN_MAX_ITERATIONS: u32 = 0xffff;
const JOHN_MAX_USERNAME: usize = 128;

pub fn dcc2_modes(value: &Dcc2) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS && value.username.len() <= HASHCAT_MAX_USERNAME {
        modes.extend([crate::Mode::Hashcat(2100), crate::Mode::Hashcat(31600)]);
    }
    if value.iterations <= JOHN_MAX_ITERATIONS
        && value.username.encode_utf16().count() <= JOHN_MAX_USERNAME
    {
        modes.push(crate::Mode::John("mscash2"));
    }
    modes
}

impl Parse for Dcc2 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }

        let rest = parse::strip_prefix(input, TAG, 0)?;
        let Some((account, digest)) = rest.rsplit_once('#') else {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                input.len(),
                "expected `#` before the DCC2 digest",
            ));
        };
        let (iterations, username) = match account.split_once('#') {
            Some((iterations, username)) => (
                parse::decimal(iterations, TAG.len(), "DCC2 iteration count")?,
                username,
            ),
            None => (DEFAULT_ITERATIONS, account),
        };

        Ok(Self {
            iterations,
            username: username.to_owned(),
            digest: parse::decode_hex_field::<16>(digest, TAG.len() + account.len() + 1, "digest")?,
        })
    }
}

impl Render for Dcc2 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$DCC2${}#{}#{}",
            self.iterations,
            self.username,
            crate::format::hex(self.digest)
        )
    }
}
