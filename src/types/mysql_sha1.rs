//! MySQL 4.1+ native password hashes, rendered as `*<digest>` for John and as
//! the bare digest for hashcat.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions, Tool};

/// MySQL 4.1+ native password hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "MySQL 4.1+", slug = "mysql-sha1", hashcat = [300], john = ["mysql-sha1"])]
pub struct MysqlSha1 {
    /// 20-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],
}

impl Parse for MysqlSha1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (rest, offset) = parse::strip_tag(input, &["*"]);
        Ok(Self {
            digest: parse::decode_hex_field::<20>(rest, offset, "digest")?,
        })
    }
}

impl Render for MysqlSha1 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        match opts.tool {
            Tool::Hashcat => digest,
            Tool::John => format!("*{}", digest.to_uppercase()),
        }
    }
}
