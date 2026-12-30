//! IPMI 2.0 RAKP HMACs, rendered for John as `$rakp$<session>$<digest>` and for
//! hashcat as `<session>:<digest>` (SHA1) or `<digest>:<session>` (MD5).

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// IPMI 2.0 RAKP message 2 HMAC over the session data.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "IPMI2 RAKP",
    slug = "rakp",
    hashcat = [7300, 7350],
    john = ["RAKP-MD5", "RAKP-SHA1", "RAKP-SHA256"],
    modes_fn = rakp_modes,
)]
pub struct Rakp {
    /// Session IDs, random numbers, GUID, privilege and user
    #[field(role = salt, encoding = hex)]
    pub session: Vec<u8>,

    /// HMAC (16 bytes for MD5, 20 for SHA1, 32 for SHA256)
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,
}

const TAG: &str = "$rakp$";
const JOHN_SESSION: std::ops::RangeInclusive<usize> = 56..=119;
const HASHCAT_SHA1_SESSION: std::ops::RangeInclusive<usize> = 32..=256;
const HASHCAT_MD5_SESSION: std::ops::RangeInclusive<usize> = 58..=74;
const MD5_DIGITS: usize = 32;
const SHA1_DIGITS: usize = 40;

fn rakp_modes(value: &Rakp) -> Vec<Mode> {
    let length = value.session.len();
    let mut modes = Vec::new();
    let john = match value.digest.len() {
        16 => {
            if HASHCAT_MD5_SESSION.contains(&length) {
                modes.push(Mode::Hashcat(7350));
            }
            "RAKP-MD5"
        }
        20 => {
            if HASHCAT_SHA1_SESSION.contains(&length) {
                modes.push(Mode::Hashcat(7300));
            }
            "RAKP-SHA1"
        }
        32 => "RAKP-SHA256",
        _ => return modes,
    };
    if JOHN_SESSION.contains(&length) {
        modes.push(Mode::John(john));
    }
    modes
}

/// Reads hashcat's two forms, which the length of the digest tells apart.
fn parse_hashcat(input: &str) -> Result<Rakp, ParseError> {
    let (first, second, second_offset) = parse::split_once(input, ':', 0)?;
    let (digest, digest_offset, session, session_offset, allowed) = if second.len() == SHA1_DIGITS {
        (second, second_offset, first, 0, HASHCAT_SHA1_SESSION)
    } else if first.len() == MD5_DIGITS {
        (first, 0, second, second_offset, HASHCAT_MD5_SESSION)
    } else {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            0,
            "expected `<session>:<SHA1 digest>` or `<MD5 digest>:<session>`",
        ));
    };
    let session = parse::decode_hex(session, session_offset)?;
    if !allowed.contains(&session.len()) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            session_offset,
            format!(
                "the session data must be {} to {} bytes",
                allowed.start(),
                allowed.end()
            ),
        ));
    }
    Ok(Rakp {
        session,
        digest: parse::decode_hex(digest, digest_offset)?,
    })
}

impl Parse for Rakp {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if !input.starts_with(TAG) {
            return parse_hashcat(input);
        }
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let session = fields.hex("session data", *JOHN_SESSION.end())?;
        if session.len() < *JOHN_SESSION.start() {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                format!(
                    "session data must be at least {} bytes",
                    JOHN_SESSION.start()
                ),
            ));
        }
        let digest = fields.hex("digest", 32)?;
        if !matches!(digest.len(), 16 | 20 | 32) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "digest must be 16, 20 or 32 bytes",
            ));
        }
        fields.finish()?;
        Ok(Self { session, digest })
    }
}

impl Render for Rakp {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let session = crate::format::hex(&self.session);
        let digest = crate::format::hex(&self.digest);
        match (opts.tool, self.digest.len()) {
            (Tool::Hashcat, 16) => format!("{digest}:{session}"),
            (Tool::Hashcat, 20) => format!("{session}:{digest}"),
            _ => format!("{TAG}{session}${digest}"),
        }
    }
}
