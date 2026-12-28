//! QNX SHA2-256, rendered as `@s[,<rounds>]@<digest>@<salt>`.

use super::qnx_md5::{self, QnxLine};
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// QNX SHA2-256 shadow hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "QNX SHA2-256",
    slug = "qnx-sha256",
    hashcat = [19100],
    john = ["qnx"],
    modes_fn = qnx_sha256_modes,
)]
pub struct QnxSha256 {
    /// Round count (default 1000)
    #[field(role = iterations, encoding = decimal)]
    pub rounds: Option<u32>,

    /// 32-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],

    /// Salt (at most 32 hexadecimal digits)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,
}

fn qnx_sha256_modes(value: &QnxSha256) -> Vec<Mode> {
    qnx_md5::modes(19100, value.rounds, &value.salt)
}

impl Parse for QnxSha256 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let QnxLine {
            rounds,
            digest,
            salt,
        } = qnx_md5::parse_line(input, 's')?;
        Ok(Self {
            rounds,
            digest,
            salt,
        })
    }
}

impl Render for QnxSha256 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        qnx_md5::render_line('s', self.rounds, &self.digest, &self.salt)
    }
}
