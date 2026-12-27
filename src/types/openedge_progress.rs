//! OpenEdge Progress `ENCODE` values, rendered as 16 letters.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// OpenEdge Progress `ENCODE` hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "OpenEdge Progress Encode",
    slug = "openedge-progress",
    hashcat = [26200],
)]
pub struct OpenedgeProgress {
    /// 16-letter digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const LEN: usize = 16;

impl Parse for OpenedgeProgress {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if input.len() != LEN || !input.bytes().all(|byte| byte.is_ascii_alphabetic()) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                input.len(),
                format!("an OpenEdge Progress hash is {LEN} letters"),
            ));
        }
        Ok(Self {
            digest: input.to_owned(),
        })
    }
}

impl Render for OpenedgeProgress {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        self.digest.clone()
    }
}
