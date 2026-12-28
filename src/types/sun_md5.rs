//! SunMD5, rendered as `$md5,rounds=<n>$<salt>$$<digest>`. The whole text
//! before the digest is hashed, so each variation of it is kept.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// SunMD5 password hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SunMD5",
    slug = "sunmd5",
    hashcat = [3300],
    john = ["SunMD5"],
    modes_fn = sunmd5_modes,
)]
pub struct SunMd5 {
    /// Prefix (`$md5,` or `$md5$`)
    #[field(role = other, encoding = ascii)]
    pub prefix: String,

    /// Extra round count (if given)
    #[field(role = iterations, encoding = decimal)]
    pub rounds: Option<u32>,

    /// Salt (at most 16 characters)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// Whether a `$` ends the hashed salt (`$$` before the digest)
    #[field(role = other, encoding = raw)]
    pub closed_salt: bool,

    /// 22-character digest
    #[field(role = digest, encoding = ascii)]
    pub digest: String,
}

const PREFIX: &str = "$md5$";
const COMMA_PREFIX: &str = "$md5,";
const MAX_SALT: usize = 16;
/// hashcat reads at most 7 digits of rounds and John 6.
const HASHCAT_MAX_ROUNDS: u32 = 9_999_999;
const JOHN_MAX_ROUNDS: u32 = 999_999;
/// The shortest hashed text hashcat reads, prefix included.
const HASHCAT_MIN_SALT: usize = 6;

fn sunmd5_modes(value: &SunMd5) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.hashed_salt().len() >= HASHCAT_MIN_SALT {
        modes.push(Mode::Hashcat(3300));
    }
    if value.rounds.is_none_or(|rounds| rounds <= JOHN_MAX_ROUNDS) {
        modes.push(Mode::John("SunMD5"));
    }
    modes
}

impl SunMd5 {
    fn hashed_salt(&self) -> String {
        let rounds = match self.rounds {
            Some(rounds) => format!("rounds={rounds}$"),
            None => String::new(),
        };
        let end = if self.closed_salt { "$" } else { "" };
        format!("{}{rounds}{}{end}", self.prefix, self.salt)
    }
}

impl Parse for SunMd5 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let prefix = if input.starts_with(COMMA_PREFIX) {
            COMMA_PREFIX
        } else {
            PREFIX
        };
        let mut rest = parse::strip_prefix(input, prefix, 0)?;
        let mut base = prefix.len();
        let mut rounds = None;
        if prefix == COMMA_PREFIX || rest.starts_with("rounds=") {
            let after = parse::strip_prefix(rest, "rounds=", base)?;
            let count_offset = base + "rounds=".len();
            let count;
            (count, rest, base) = parse::split_once(after, '$', count_offset)?;
            let value: u32 = parse::decimal(count, count_offset, "SunMD5 round count")?;
            if value > HASHCAT_MAX_ROUNDS || (count.starts_with('0') && count != "0") {
                return Err(parse::error(
                    ParseErrorKind::InvalidLength,
                    count_offset,
                    "the SunMD5 round count has at most 7 digits and no leading zero",
                ));
            }
            rounds = Some(value);
        }
        let (salt, digest, digest_offset) = parse::split_once(rest, '$', base)?;
        parse::check_text_length(salt, base, MAX_SALT, "SunMD5 salt")?;
        parse::check_crypt64(salt, base, salt.len(), "SunMD5 salt")?;
        let (digest, closed) = parse::strip_tag(digest, &["$"]);
        parse::check_crypt64(digest, digest_offset + closed, 22, "SunMD5 digest")?;

        Ok(Self {
            prefix: prefix.to_owned(),
            rounds,
            salt: salt.to_owned(),
            closed_salt: closed > 0,
            digest: digest.to_owned(),
        })
    }
}

impl Render for SunMd5 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{}${}", self.hashed_salt(), self.digest)
    }
}
