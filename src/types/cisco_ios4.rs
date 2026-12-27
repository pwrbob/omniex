//! Cisco IOS type 4 hashes, rendered as 43 characters of crypt(3) base64.

use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Cisco IOS type 4 hash (unsalted SHA256).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Cisco-IOS type 4",
    slug = "cisco-ios4",
    hashcat = [5700],
)]
pub struct CiscoIos4 {
    /// 32-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],
}

const LEN: usize = 43;
const CRYPT64: GeneralPurpose = GeneralPurpose::new(&alphabet::CRYPT, NO_PAD);

impl Parse for CiscoIos4 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        parse::check_crypt64(input, 0, LEN, "Cisco type 4 hash")?;
        let digest = CRYPT64
            .decode(input)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidBase64,
                    LEN - 1,
                    "invalid last character",
                )
            })?;
        Ok(Self { digest })
    }
}

impl Render for CiscoIos4 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        CRYPT64.encode(self.digest)
    }
}
