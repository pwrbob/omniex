//! Cisco-ASA MD5, rendered as `<crypt>:<salt>` for hashcat and
//! `$dynamic_20$<crypt>$<salt>` for John, whose `<user>:<crypt>` form loads only
//! the first line of a file.

use crate::parse;
use crate::{
    HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Cisco-ASA MD5 password hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Cisco-ASA MD5",
    slug = "cisco-asa",
    hashcat = [2410],
    john = ["asa-md5"],
)]
pub struct CiscoAsa {
    /// 16-character crypt string
    #[field(role = digest, encoding = ascii)]
    pub crypt: String,

    /// Salt (first 4 characters of the user name)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,
}

const DYNAMIC: u32 = 20;
const LEN: usize = 16;
const MAX_SALT: usize = 4;

impl Parse for CiscoAsa {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }

        let (crypt, salt) = if let Some(line) = parse::dynamic_line(input, DYNAMIC)? {
            parse::check_crypt64(line.digest, line.digest_offset, LEN, "Cisco-ASA digest")?;
            (line.digest.to_owned(), line.salt_text()?)
        } else {
            let (first, second, second_offset) = parse::split_once(input, ':', 0)?;
            let is_crypt = |value: &str| parse::check_crypt64(value, 0, LEN, "digest").is_ok();
            let (crypt, salt) = if !is_crypt(first) && is_crypt(second) {
                (second, first)
            } else {
                parse::check_crypt64(first, 0, LEN, "Cisco-ASA digest")?;
                if second.contains(':') {
                    return Err(parse::error(
                        ParseErrorKind::InvalidCharacter,
                        second_offset,
                        "expected two fields",
                    ));
                }
                (first, second)
            };
            (crypt.to_owned(), salt.to_owned())
        };
        if salt.is_empty() || salt.len() > MAX_SALT || salt.contains(':') {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                0,
                "Cisco-ASA salt must be 1 to 4 bytes without `:`",
            ));
        }
        let decimal = salt.bytes().all(|byte| byte.is_ascii_digit());
        if !decimal && crypt.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                0,
                "16 hexadecimal digits are not taken for a Cisco-ASA digest",
            ));
        }

        Ok(Self { crypt, salt })
    }
}

impl Render for CiscoAsa {
    fn render_value(&self, opts: &RenderOptions) -> String {
        if opts.tool == Tool::John {
            return crate::format::dynamic_line(DYNAMIC, &self.crypt, self.salt.as_bytes());
        }
        format!("{}:{}", self.crypt, self.salt)
    }
}
