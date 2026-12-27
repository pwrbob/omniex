//! Files encrypted with `openssl enc`, rendered as
//! `$openssl$<cipher>$<digest>$<salt length>$<salt>$<last blocks>$1$0`, or with
//! `$0$<length>$<data>$0` at the end when the last blocks are not the whole file.

use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// File encrypted with `openssl enc`.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "OpenSSL enc",
    slug = "openssl-enc",
    hashcat = [],
    john = ["openssl-enc"],
)]
pub struct OpensslEnc {
    /// Cipher: 0 (AES-256-CBC) or 1 (AES-128-CBC)
    #[field(role = other, encoding = decimal)]
    pub cipher: u8,

    /// Key derivation digest: 0 (MD5), 1 (SHA1) or 2 (SHA256)
    #[field(role = other, encoding = decimal)]
    pub digest: u8,

    /// Salt (1 to 16 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Last ciphertext blocks (at most 32 bytes)
    #[field(role = ciphertext, encoding = hex)]
    pub last_blocks: Vec<u8>,

    /// Start of the ciphertext, if longer than the last blocks
    #[field(role = ciphertext, encoding = hex)]
    pub data: Option<Vec<u8>>,

    /// Plaintext the file is known to contain (optional)
    #[field(role = other, encoding = ascii)]
    pub known_plaintext: Option<String>,

    /// Least percentage of ASCII in the plaintext (optional)
    #[field(role = other, encoding = decimal)]
    pub ascii_percent: Option<u32>,
}

const TAG: &str = "$openssl$";
const MAX_SALT: usize = 16;
const MAX_LAST_BLOCKS: usize = 32;
/// Longest data whose length has the three digits John reads.
const MAX_DATA: usize = 999;
const MAX_KNOWN_PLAINTEXT: usize = 255;

const CHECK_PADDING: u32 = 0;
const CHECK_PLAINTEXT: u32 = 1;

fn not_empty(bytes: Vec<u8>, fields: &FieldReader, name: &str) -> Result<Vec<u8>, ParseError> {
    if bytes.is_empty() {
        return Err(fields.error(ParseErrorKind::InvalidLength, format!("{name} is empty")));
    }
    Ok(bytes)
}

impl Parse for OpensslEnc {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let cipher = fields.decimal_max("cipher", 1)? as u8;
        let digest = fields.decimal_max("digest", 2)? as u8;
        let salt = fields.sized_hex("salt", MAX_SALT)?;
        let salt = not_empty(salt, &fields, "salt")?;
        let last_blocks = fields.hex("last blocks", MAX_LAST_BLOCKS)?;
        let last_blocks = not_empty(last_blocks, &fields, "last blocks")?;
        let data = if fields.decimal_max("inlined flag", 1)? == 1 {
            None
        } else {
            let data = fields.sized_hex("data", MAX_DATA)?;
            Some(not_empty(data, &fields, "data")?)
        };
        let mut known_plaintext = None;
        let mut ascii_percent = None;
        match fields.decimal_max("plaintext check", 2)? {
            CHECK_PADDING => {}
            CHECK_PLAINTEXT => {
                let text = fields.remainder("known plaintext")?;
                parse::check_text_length(
                    text,
                    fields.offset(),
                    MAX_KNOWN_PLAINTEXT,
                    "known plaintext",
                )?;
                known_plaintext = Some(text.to_owned());
            }
            _ => ascii_percent = Some(fields.decimal_max("ASCII percentage", 100)?),
        }
        fields.finish()?;
        Ok(Self {
            cipher,
            digest,
            salt,
            last_blocks,
            data,
            known_plaintext,
            ascii_percent,
        })
    }
}

impl Render for OpensslEnc {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let data = match &self.data {
            None => "1".to_owned(),
            Some(data) => format!("0${}${}", data.len(), crate::format::hex(data)),
        };
        let check = match (&self.known_plaintext, self.ascii_percent) {
            (Some(text), _) => format!("1${text}"),
            (None, Some(percent)) => format!("2${percent}"),
            (None, None) => "0".to_owned(),
        };
        format!(
            "{TAG}{}${}${}${}${}${data}${check}",
            self.cipher,
            self.digest,
            self.salt.len(),
            crate::format::hex(&self.salt),
            crate::format::hex(&self.last_blocks)
        )
    }
}
