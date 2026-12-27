//! TOTP codes, rendered as one to four `<code>:<timestamp>` pairs.

use crate::parse::FieldReader;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Codes of one TOTP (HMAC-SHA1) secret, at different times.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "TOTP (HMAC-SHA1)", slug = "totp", hashcat = [18100])]
pub struct Totp {
    /// 6-digit code
    #[field(role = digest, encoding = decimal)]
    pub code: u32,

    /// Unix time of the code
    #[field(role = salt, encoding = decimal)]
    pub timestamp: u64,

    /// Second code (optional)
    #[field(role = digest, encoding = decimal)]
    pub code2: Option<u32>,

    /// Unix time of the second code
    #[field(role = salt, encoding = decimal)]
    pub timestamp2: Option<u64>,

    /// Third code (optional)
    #[field(role = digest, encoding = decimal)]
    pub code3: Option<u32>,

    /// Unix time of the third code
    #[field(role = salt, encoding = decimal)]
    pub timestamp3: Option<u64>,

    /// Fourth code (optional)
    #[field(role = digest, encoding = decimal)]
    pub code4: Option<u32>,

    /// Unix time of the fourth code
    #[field(role = salt, encoding = decimal)]
    pub timestamp4: Option<u64>,
}

const MAX_PAIRS: usize = 4;
const CODE_DIGITS: usize = 6;
/// Seconds a code is valid for.
const STEP: u64 = 30;

impl Totp {
    fn pairs(&self) -> impl Iterator<Item = (u32, u64)> {
        [
            Some(self.code).zip(Some(self.timestamp)),
            self.code2.zip(self.timestamp2),
            self.code3.zip(self.timestamp3),
            self.code4.zip(self.timestamp4),
        ]
        .into_iter()
        .flatten()
    }
}

impl Parse for Totp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, "", ':')?;
        let mut pairs: Vec<(u32, u64)> = Vec::with_capacity(MAX_PAIRS);
        while !fields.is_done() && pairs.len() < MAX_PAIRS {
            let text = fields.text("code")?;
            if text.len() != CODE_DIGITS {
                return Err(fields.error(
                    ParseErrorKind::InvalidLength,
                    format!("a code must be {CODE_DIGITS} digits"),
                ));
            }
            let code = crate::parse::decimal(text, fields.offset(), "code")?;
            let timestamp: u64 = fields.decimal("timestamp")?;
            if pairs
                .iter()
                .any(|(_, other)| other / STEP == timestamp / STEP)
            {
                return Err(fields.error(
                    ParseErrorKind::InvalidCharacter,
                    "two codes are of the same 30-second step",
                ));
            }
            pairs.push((code, timestamp));
        }
        fields.finish()?;
        let pair = |index: usize| pairs.get(index).copied().unzip();
        let (code2, timestamp2) = pair(1);
        let (code3, timestamp3) = pair(2);
        let (code4, timestamp4) = pair(3);
        Ok(Self {
            code: pairs[0].0,
            timestamp: pairs[0].1,
            code2,
            timestamp2,
            code3,
            timestamp3,
            code4,
            timestamp4,
        })
    }
}

impl Render for Totp {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        self.pairs()
            .map(|(code, timestamp)| format!("{code:06}:{timestamp}"))
            .collect::<Vec<_>>()
            .join(":")
    }
}
