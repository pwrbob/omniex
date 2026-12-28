//! S/Key hashes, rendered as `[<hash function> ]<iteration> <seed>  <digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Hash function of an S/Key chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkeyHash {
    /// MD4, the default.
    Md4,
    /// MD5.
    Md5,
    /// SHA-1.
    Sha1,
    /// RIPEMD-160.
    Ripemd160,
}

impl SkeyHash {
    fn name(self) -> &'static str {
        match self {
            Self::Md4 => "md4",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Ripemd160 => "rmd160",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        [Self::Md4, Self::Md5, Self::Sha1, Self::Ripemd160]
            .into_iter()
            .find(|hash| hash.name() == name)
    }
}

impl AsRef<[u8]> for SkeyHash {
    fn as_ref(&self) -> &[u8] {
        self.name().as_bytes()
    }
}

/// S/Key hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(name = "S/Key", slug = "skey", hashcat = [], john = ["skey"])]
pub struct Skey {
    /// Hash function (default md4)
    #[field(role = other, encoding = ascii)]
    pub hash: SkeyHash,

    /// Iteration number
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Seed value (at most 32 characters)
    #[field(role = salt, encoding = ascii)]
    pub seed: String,

    /// 8-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 8],
}

const MAX_SEED: usize = 32;

impl Parse for Skey {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let mut fields = input.split_whitespace();
        let offset = |field: &str| field.as_ptr().addr() - input.as_ptr().addr();
        let mut next = |field: &str| {
            fields.next().ok_or_else(|| {
                parse::error(
                    ParseErrorKind::InvalidLength,
                    input.len(),
                    format!("missing S/Key {field}"),
                )
            })
        };
        let mut iterations = next("iteration")?;
        let mut hash = SkeyHash::Md4;
        if iterations.starts_with(|first: char| first.is_ascii_alphabetic()) {
            hash = SkeyHash::from_name(iterations).ok_or_else(|| {
                parse::error(
                    ParseErrorKind::Unsupported,
                    offset(iterations),
                    "the S/Key hash function must be md4, md5, sha1 or rmd160",
                )
            })?;
            iterations = next("iteration")?;
        }
        let seed = next("seed")?;
        let digest = next("digest")?;
        if next("end").is_ok() {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                input.len(),
                "unexpected field after the S/Key digest",
            ));
        }
        parse::check_text_length(seed, offset(seed), MAX_SEED, "S/Key seed")?;
        Ok(Self {
            hash,
            iterations: parse::decimal(iterations, offset(iterations), "S/Key iteration")?,
            seed: seed.to_owned(),
            digest: parse::decode_hex_field::<8>(digest, offset(digest), "digest")?,
        })
    }
}

impl Render for Skey {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let hash = match self.hash {
            SkeyHash::Md4 => String::new(),
            hash => format!("{} ", hash.name()),
        };
        format!(
            "{hash}{:04} {}  {}",
            self.iterations,
            self.seed,
            crate::format::hex(self.digest)
        )
    }
}
