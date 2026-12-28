//! Cisco IOS type 4 hashes, rendered as 43 characters of crypt(3) base64.
//! John writes them after `$cisco4$`.

use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};

use crate::parse;
use crate::{
    HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Cisco IOS type 4 hash (unsalted SHA256).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Cisco-IOS type 4",
    slug = "cisco-ios4",
    hashcat = [5700],
    john = ["Raw-SHA256"],
)]
pub struct CiscoIos4 {
    /// 32-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],
}

const JOHN_TAG: &str = "$cisco4$";
const LEN: usize = 43;
const CRYPT64: GeneralPurpose = GeneralPurpose::new(&alphabet::CRYPT, NO_PAD);

impl Parse for CiscoIos4 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (digest, base) = parse::strip_tag(input, &[JOHN_TAG]);
        parse::check_crypt64(digest, base, LEN, "Cisco type 4 hash")?;
        let digest = CRYPT64
            .decode(digest)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidBase64,
                    base + LEN - 1,
                    "invalid last character",
                )
            })?;
        Ok(Self { digest })
    }
}

impl Render for CiscoIos4 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = CRYPT64.encode(self.digest);
        match opts.tool {
            Tool::Hashcat => digest,
            Tool::John => format!("{JOHN_TAG}{digest}"),
        }
    }
}
