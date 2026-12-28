//! GOST R 34.11-94, rendered as a bare 64-digit hexadecimal digest, or with
//! John's `$gost$` or `$gost-cp$` tag when the S-box is known.

use crate::parse;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions, Tool};

/// S-box set of GOST R 34.11-94.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GostSbox {
    /// The test parameters of the standard.
    Test,
    /// CryptoPro parameters.
    CryptoPro,
}

impl AsRef<[u8]> for GostSbox {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Test => b"test",
            Self::CryptoPro => b"cryptopro",
        }
    }
}

/// A single GOST R 34.11-94 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, HashType)]
#[hash(
    name = "GOST R 34.11-94",
    slug = "gost",
    hashcat = [6900, 40088],
    john = ["gost"],
    modes_fn = gost_modes,
)]
pub struct Gost {
    /// S-box set (known only from John's tag)
    #[field(role = other, encoding = ascii)]
    pub sbox: Option<GostSbox>,

    /// 32-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],
}

const TAG: &str = "$gost$";
const CRYPTOPRO_TAG: &str = "$gost-cp$";

fn gost_modes(value: &Gost) -> Vec<Mode> {
    let hashcat: &[u32] = match value.sbox {
        None => &[6900, 40088],
        Some(GostSbox::Test) => &[6900],
        Some(GostSbox::CryptoPro) => &[40088],
    };
    hashcat
        .iter()
        .copied()
        .map(Mode::Hashcat)
        .chain(Gost::DESCRIPTOR.john_modes())
        .collect()
}

impl Parse for Gost {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let sbox = if input.starts_with(TAG) {
            Some(GostSbox::Test)
        } else if input.starts_with(CRYPTOPRO_TAG) {
            Some(GostSbox::CryptoPro)
        } else {
            None
        };
        Ok(Self {
            sbox,
            digest: parse::tagged_digest(input, &[TAG, CRYPTOPRO_TAG])?,
        })
    }
}

impl Render for Gost {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let tag = match (opts.tool, self.sbox) {
            (Tool::Hashcat, _) | (Tool::John, None) => "",
            (Tool::John, Some(GostSbox::Test)) => TAG,
            (Tool::John, Some(GostSbox::CryptoPro)) => CRYPTOPRO_TAG,
        };
        format!("{tag}{}", crate::format::hex(self.digest))
    }
}
