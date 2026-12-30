//! Windows DPAPI master key hashes, rendered as
//! `$DPAPImk$*<version>*<context>*<SID>*<cipher>*<hash>*<rounds>*<salt>*<contents length>*<contents>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Windows DPAPI master key hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "DPAPI masterkey",
    slug = "dpapi",
    hashcat = [15300, 15310, 15900, 15910], john = ["DPAPImk"],
    modes_fn = dpapi_modes,
)]
pub struct Dpapi {
    /// Master key format version
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Credential history context
    #[field(role = other, encoding = decimal)]
    pub context: u8,

    /// Account SID
    #[field(role = username, encoding = ascii)]
    pub sid: String,

    /// Cipher algorithm name
    #[field(role = other, encoding = ascii)]
    pub cipher: String,

    /// Hash algorithm name
    #[field(role = other, encoding = ascii)]
    pub hash: String,

    /// Key derivation round count
    #[field(role = iterations, encoding = decimal)]
    pub rounds: u32,

    /// 16-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 16],

    /// Blob length (hex digits)
    #[field(role = other, encoding = decimal)]
    pub contents_size: u32,

    /// Encrypted master key blob
    #[field(role = ciphertext, encoding = hex)]
    pub contents: Vec<u8>,
}

/// Contents sizes the reference loaders take, in hexadecimal digits: hashcat
/// one for each version, John a range.
const HASHCAT_CONTENTS: [(u8, u32); 2] = [(1, 208), (2, 288)];
const JOHN_CONTENTS: std::ops::RangeInclusive<u32> = 128..=1024;
const HASHCAT_SID: std::ops::RangeInclusive<usize> = 10..=60;
const HASHCAT_MAX_ROUNDS: u32 = 999_999;

pub fn dpapi_modes(value: &Dpapi) -> Vec<crate::Mode> {
    let mode = match (value.version, value.context) {
        (1, 1 | 2) => 15300,
        (1, 3) => 15310,
        (2, 1 | 2) => 15900,
        (2, 3) => 15910,
        _ => return Vec::new(),
    };
    let mut modes = Vec::new();
    if HASHCAT_CONTENTS.contains(&(value.version, value.contents_size))
        && HASHCAT_SID.contains(&value.sid.len())
        && value.rounds <= HASHCAT_MAX_ROUNDS
    {
        modes.push(crate::Mode::Hashcat(mode));
    }
    if JOHN_CONTENTS.contains(&value.contents_size) {
        modes.push(crate::Mode::John("DPAPImk"));
    }
    modes
}

impl Parse for Dpapi {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let mut fields = FieldReader::new(input, "$DPAPImk$", '*')?;
        let version = fields.decimal("version")?;
        if !matches!(version, 1 | 2) {
            return Err(fields.error(ParseErrorKind::Unsupported, "the version must be 1 or 2"));
        }
        let context = fields.decimal("context")?;
        if !matches!(context, 1..=3) {
            return Err(fields.error(ParseErrorKind::Unsupported, "the context must be 1 to 3"));
        }
        let sid = fields.text("SID")?;
        if sid.is_empty() {
            return Err(fields.error(ParseErrorKind::InvalidLength, "the SID must not be empty"));
        }
        let cipher = fields.text("cipher")?;
        if !matches!(cipher, "des3" | "aes256") {
            return Err(fields.error(
                ParseErrorKind::Unsupported,
                "the cipher must be des3 or aes256",
            ));
        }
        let hash = fields.text("hash algorithm")?;
        if !matches!(hash, "sha1" | "sha512") {
            return Err(fields.error(
                ParseErrorKind::Unsupported,
                "the hash algorithm must be sha1 or sha512",
            ));
        }
        let rounds = fields.iterations()?;
        let salt = fields.hex_array("salt")?;
        let contents_size = fields.decimal("contents size")?;
        if !JOHN_CONTENTS.contains(&contents_size) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "the contents must be 128 to 1024 digits",
            ));
        }
        let contents = fields.hex("contents", *JOHN_CONTENTS.end() as usize / 2)?;
        if contents.len() * 2 != contents_size as usize {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "DPAPI contents length does not match its header",
            ));
        }
        let value = Self {
            version,
            context,
            sid: sid.to_owned(),
            cipher: cipher.to_owned(),
            hash: hash.to_owned(),
            rounds,
            salt,
            contents_size,
            contents,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Dpapi {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "$DPAPImk${}*{}*{}*{}*{}*{}*{}*{}*{}",
            self.version,
            self.context,
            self.sid,
            self.cipher,
            self.hash,
            self.rounds,
            crate::format::hex(self.salt),
            self.contents_size,
            crate::format::hex(&self.contents)
        )
    }
}
