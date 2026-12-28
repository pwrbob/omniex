//! MediaWiki B type, rendered as `$B$<salt>$<digest>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// MediaWiki B-type password hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "MediaWiki B",
    slug = "mediawiki-b",
    hashcat = [3711],
    john = ["MediaWiki"],
    modes_fn = mediawiki_b_modes,
)]
pub struct MediaWikiB {
    /// Salt (usually hexadecimal digits)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 16-byte MD5 digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 16],
}

const TAG: &str = "$B$";
const MAX_SALT: usize = 256;
const JOHN_MAX_SALT: usize = 22;

fn mediawiki_b_modes(value: &MediaWikiB) -> Vec<Mode> {
    let mut modes = vec![Mode::Hashcat(3711)];
    if value.salt.len() <= JOHN_MAX_SALT {
        modes.extend(MediaWikiB::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for MediaWikiB {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (salt, salt_offset, digest, digest_offset) =
            if let Some(line) = parse::dynamic_line(input, 9)? {
                let mut salt = line.salt_text()?;
                if salt.pop() != Some('-') {
                    return Err(parse::error(
                        ParseErrorKind::InvalidCharacter,
                        input.len(),
                        "a MediaWiki salt ends with `-` in this form",
                    ));
                }
                (salt, line.salt_offset, line.digest, line.digest_offset)
            } else {
                let rest = parse::strip_prefix(input, TAG, 0)?;
                let (salt, digest, offset) = parse::split_once(rest, '$', TAG.len())?;
                (salt.to_owned(), TAG.len(), digest, offset)
            };
        parse::check_text_length(&salt, salt_offset, MAX_SALT, "MediaWiki salt")?;
        if salt.is_empty() || salt.contains(['$', ':']) {
            return Err(parse::error(
                ParseErrorKind::InvalidCharacter,
                salt_offset,
                "a MediaWiki salt is not empty and holds no `$` or `:`",
            ));
        }

        Ok(Self {
            salt,
            digest: parse::decode_hex_field::<16>(digest, digest_offset, "digest")?,
        })
    }
}

impl Render for MediaWikiB {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{TAG}{}${}", self.salt, crate::format::hex(self.digest))
    }
}
