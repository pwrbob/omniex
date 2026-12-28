//! LastPass, rendered for hashcat as `<digest>:<iterations>:<username>:<iv>`
//! and for John as `$lp$<username>[$<iterations>]$<digest>` or, for a digest
//! that encrypts the username, `$lastpass$<username>$<iterations>$<digest>`.

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Text encrypted with the PBKDF2-HMAC-SHA256 key of a LastPass master
/// password.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "LastPass",
    slug = "lastpass",
    hashcat = [6800],
    john = ["lp", "LastPass"],
    modes_fn = lastpass_modes,
)]
pub struct Lastpass {
    /// AES-256 ciphertext; the tools compare its first 16 bytes
    #[field(role = digest, encoding = hex)]
    pub digest: Vec<u8>,

    /// Iteration count (500 when John's line leaves it out)
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Account username, usually the e-mail address
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Initialization vector of an encrypted username
    #[field(role = iv, encoding = hex)]
    pub iv: Option<[u8; 16]>,

    /// What the digest encrypts, which hashcat's line does not say
    #[field(role = other, encoding = ascii)]
    pub plaintext: Option<LastpassPlaintext>,
}

/// The text that a LastPass digest encrypts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastpassPlaintext {
    /// The constant `lastpass rocks`, in ECB mode, stored on disk.
    Verifier,
    /// The username, in CBC mode, stored in a vault or sent at login.
    Username,
}

impl AsRef<[u8]> for LastpassPlaintext {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Verifier => b"lastpass rocks",
            Self::Username => b"username",
        }
    }
}

const VERIFIER_TAG: &str = "$lp$";
const USERNAME_TAG: &str = "$lastpass$";
const BLOCK: usize = 16;
/// John's `lp` uses this count when the line has none.
const DEFAULT_ITERATIONS: u32 = 500;
/// John's `lp` takes a second field this long or longer for the digest.
const JOHN_DIGEST_FIELD: usize = 24;
/// Longest username of hashcat and of John's `lp`.
const MAX_USERNAME: usize = 32;
/// Length of the shortest e-mail address, such as `a@b.cd`.
const MIN_EMAIL: usize = 6;
/// Longest username of John's `LastPass`.
const JOHN_MAX_USERNAME: usize = 128;
/// John's `LastPass` takes 50 base64 characters, so two whole AES blocks.
const JOHN_MAX_DIGEST: usize = 2 * BLOCK;
/// hashcat reads six digits.
const HASHCAT_MAX_ITERATIONS: u32 = 999_999;

/// Selects the tools that can attack the value. John needs to know what the
/// digest encrypts, and always uses a zero initialization vector.
pub fn lastpass_modes(value: &Lastpass) -> Vec<Mode> {
    let mut modes = Vec::new();
    let length = value.username.len();
    if value.username.contains(':') {
        return modes;
    }
    // hashcat also decrypts the digest and compares it with the first 16 bytes
    // of the username, so a very short username matches wrong passwords.
    let shortest = match value.plaintext {
        Some(LastpassPlaintext::Verifier) => MIN_EMAIL,
        _ => 1,
    };
    if (shortest..=MAX_USERNAME).contains(&length)
        && (1..=HASHCAT_MAX_ITERATIONS).contains(&value.iterations)
    {
        modes.push(Mode::Hashcat(6800));
    }
    if value.username.contains('$') || i32::try_from(value.iterations).is_err() {
        return modes;
    }
    match value.plaintext {
        Some(LastpassPlaintext::Verifier) if length <= MAX_USERNAME => {
            modes.push(Mode::John("lp"));
        }
        Some(LastpassPlaintext::Username)
            if length <= JOHN_MAX_USERNAME && value.iv.unwrap_or_default() == [0; 16] =>
        {
            modes.push(Mode::John("LastPass"));
        }
        _ => {}
    }
    modes
}

fn username(fields: &mut FieldReader, max: usize) -> Result<String, ParseError> {
    let name = fields.text("username")?;
    parse::check_text_length(name, fields.offset(), max, "username")?;
    Ok(name.to_owned())
}

fn check_blocks(fields: &FieldReader, digest: &[u8]) -> Result<(), ParseError> {
    if matches!(digest.len(), BLOCK | JOHN_MAX_DIGEST) {
        return Ok(());
    }
    Err(fields.error(
        ParseErrorKind::InvalidLength,
        "digest must be one or two AES blocks",
    ))
}

fn parse_verifier(input: &str) -> Result<Lastpass, ParseError> {
    let mut fields = FieldReader::new(input, VERIFIER_TAG, '$')?;
    let username = username(&mut fields, MAX_USERNAME)?;
    let mut text = fields.text("digest")?;
    let mut iterations = DEFAULT_ITERATIONS;
    if text.len() < JOHN_DIGEST_FIELD {
        iterations = parse::iterations(text, fields.offset())?;
        text = fields.text("digest")?;
    }
    let digest = parse::decode_hex_field::<BLOCK>(text, fields.offset(), "digest")?;
    fields.finish()?;
    Ok(Lastpass {
        digest: digest.to_vec(),
        iterations,
        username,
        iv: None,
        plaintext: Some(LastpassPlaintext::Verifier),
    })
}

fn parse_username(input: &str) -> Result<Lastpass, ParseError> {
    let mut fields = FieldReader::new(input, USERNAME_TAG, '$')?;
    let username = username(&mut fields, JOHN_MAX_USERNAME)?;
    let iterations = fields.iterations()?;
    let digest = parse::decode_base64(fields.text("digest")?, fields.offset())?;
    check_blocks(&fields, &digest)?;
    fields.finish()?;
    Ok(Lastpass {
        digest,
        iterations,
        username,
        iv: Some([0; 16]),
        plaintext: Some(LastpassPlaintext::Username),
    })
}

fn parse_hashcat(input: &str) -> Result<Lastpass, ParseError> {
    let mut fields = FieldReader::new(input, "", ':')?;
    let digest = fields.hex("digest", JOHN_MAX_DIGEST)?;
    check_blocks(&fields, &digest)?;
    let iterations = fields.iterations()?;
    if iterations > HASHCAT_MAX_ITERATIONS {
        return Err(fields.error(
            ParseErrorKind::InvalidLength,
            format!("iteration count must be at most {HASHCAT_MAX_ITERATIONS}"),
        ));
    }
    let username = username(&mut fields, MAX_USERNAME)?;
    let iv = fields.hex_array("initialization vector")?;
    fields.finish()?;
    Ok(Lastpass {
        digest,
        iterations,
        username,
        iv: Some(iv),
        plaintext: None,
    })
}

impl Parse for Lastpass {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.starts_with(VERIFIER_TAG) {
            parse_verifier(input)
        } else if input.starts_with(USERNAME_TAG) {
            parse_username(input)
        } else {
            parse_hashcat(input)
        }
    }
}

impl Render for Lastpass {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let Self {
            digest,
            iterations,
            username,
            ..
        } = self;
        let block = &digest[..digest.len().min(BLOCK)];
        match self.plaintext {
            Some(LastpassPlaintext::Verifier) if opts.tool == Tool::John => {
                let digest = crate::format::hex(block);
                if *iterations == DEFAULT_ITERATIONS {
                    format!("{VERIFIER_TAG}{username}${digest}")
                } else {
                    format!("{VERIFIER_TAG}{username}${iterations}${digest}")
                }
            }
            Some(LastpassPlaintext::Username) if opts.tool == Tool::John => format!(
                "{USERNAME_TAG}{username}${iterations}${}",
                crate::format::base64(&digest[..digest.len().min(JOHN_MAX_DIGEST)])
            ),
            // The verifier has no initialization vector, and hashcat checks it
            // without reading the field.
            _ => format!(
                "{}:{iterations}:{username}:{}",
                crate::format::hex(block),
                crate::format::hex(self.iv.unwrap_or_default())
            ),
        }
    }
}
