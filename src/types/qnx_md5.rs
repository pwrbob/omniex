//! QNX MD5, rendered as `@m[,<rounds>]@<digest>@<salt>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// QNX MD5 shadow hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "QNX MD5",
    slug = "qnx-md5",
    hashcat = [19000],
    john = ["qnx"],
    modes_fn = qnx_md5_modes,
)]
pub struct QnxMd5 {
    /// Round count (default 1000)
    #[field(role = iterations, encoding = decimal)]
    pub rounds: Option<u32>,

    /// 16-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],

    /// Salt (at most 32 hexadecimal digits)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,
}

const MAX_SALT: usize = 32;
const HASHCAT_MAX_ROUNDS: u32 = 999_999;

/// Fields of a QNX shadow hash, which differ only in the digest size.
pub(crate) struct QnxLine<const N: usize> {
    pub rounds: Option<u32>,
    pub digest: [u8; N],
    pub salt: String,
}

/// Parses `@<kind>[,<rounds>]@<digest>@<salt>`. The salt is hashed as text, so
/// it stays text.
pub(crate) fn parse_line<const N: usize>(
    input: &str,
    kind: char,
) -> Result<QnxLine<N>, ParseError> {
    if input.is_empty() {
        return Err(parse::empty());
    }
    let rest = parse::strip_prefix(input, &format!("@{kind}"), 0)?;
    let (rounds, rest, digest_offset) = parse::split_once(rest, '@', 2)?;
    let rounds = if rounds.is_empty() {
        None
    } else {
        Some(parse::iterations(parse::strip_prefix(rounds, ",", 2)?, 3)?)
    };
    let (digest, salt, salt_offset) = parse::split_once(rest, '@', digest_offset)?;
    if salt.is_empty()
        || salt.len() > MAX_SALT
        || !salt.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(parse::error(
            ParseErrorKind::InvalidCharacter,
            salt_offset,
            "QNX salt must be 1 to 32 hexadecimal digits",
        ));
    }
    Ok(QnxLine {
        rounds,
        digest: parse::decode_hex_field(digest, digest_offset, "digest")?,
        salt: salt.to_owned(),
    })
}

pub(crate) fn render_line(kind: char, rounds: Option<u32>, digest: &[u8], salt: &str) -> String {
    let rounds = rounds
        .map(|rounds| format!(",{rounds}"))
        .unwrap_or_default();
    format!("@{kind}{rounds}@{}@{salt}", crate::format::hex(digest))
}

/// hashcat reads salts of 8 or 16 characters, John lowercase ones.
pub(crate) fn modes(hashcat: u32, rounds: Option<u32>, salt: &str) -> Vec<Mode> {
    let mut modes = Vec::new();
    if matches!(salt.len(), 8 | 16) && rounds.is_none_or(|rounds| rounds <= HASHCAT_MAX_ROUNDS) {
        modes.push(Mode::Hashcat(hashcat));
    }
    if !salt.bytes().any(|byte| byte.is_ascii_uppercase()) {
        modes.push(Mode::John("qnx"));
    }
    modes
}

fn qnx_md5_modes(value: &QnxMd5) -> Vec<Mode> {
    modes(19000, value.rounds, &value.salt)
}

impl Parse for QnxMd5 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let QnxLine {
            rounds,
            digest,
            salt,
        } = parse_line(input, 'm')?;
        Ok(Self {
            rounds,
            digest,
            salt,
        })
    }
}

impl Render for QnxMd5 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        render_line('m', self.rounds, &self.digest, &self.salt)
    }
}
