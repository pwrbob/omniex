//! Cisco PIX MD5 hashes, rendered as 16 characters of crypt(3) base64.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Cisco PIX hash (unsalted MD5, truncated).
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Cisco-PIX MD5",
    slug = "cisco-pix",
    hashcat = [2400],
    john = ["pix-md5"],
)]
pub struct CiscoPix {
    /// 16-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const LEN: usize = 16;

impl Parse for CiscoPix {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (digest, base) = parse::strip_tag(input, &["$dynamic_19$"]);
        parse::check_crypt64(digest, base, LEN, "digest")?;
        Ok(Self {
            digest: digest.to_owned(),
        })
    }
}

impl Render for CiscoPix {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        self.digest.clone()
    }
}
