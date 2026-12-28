//! QNX SHA2-512, rendered as `@S[,<rounds>]@<digest>@<salt>`.

use super::qnx_md5::{self, QnxLine};
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// QNX SHA2-512 shadow hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "QNX SHA2-512",
    slug = "qnx-sha512",
    hashcat = [19200],
    john = ["qnx"],
    modes_fn = qnx_sha512_modes,
)]
pub struct QnxSha512 {
    /// Round count (default 1000)
    #[field(role = iterations, encoding = decimal)]
    pub rounds: Option<u32>,

    /// 64-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 64],

    /// Salt (at most 32 hexadecimal digits)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,
}

fn qnx_sha512_modes(value: &QnxSha512) -> Vec<Mode> {
    qnx_md5::modes(19200, value.rounds, &value.salt)
}

impl Parse for QnxSha512 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let QnxLine {
            rounds,
            digest,
            salt,
        } = qnx_md5::parse_line(input, 'S')?;
        Ok(Self {
            rounds,
            digest,
            salt,
        })
    }
}

impl Render for QnxSha512 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        qnx_md5::render_line('S', self.rounds, &self.digest, &self.salt)
    }
}
