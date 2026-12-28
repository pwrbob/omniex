//! AS/400 salted SHA1, rendered as `$as400$ssha1$*<user>*<digest>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// AS/400 salted SHA1 hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "AS/400 SSHA1",
    slug = "as400-ssha1",
    hashcat = [35200],
    john = ["as400-ssha1"],
    modes_fn = as400_ssha1_modes,
)]
pub struct As400Ssha1 {
    /// AS/400 user name
    #[field(role = salt, encoding = ascii)]
    pub user: String,

    /// 20-byte digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 20],
}

/// Hashcat ends the user name at the first `*`, so only John can take a user
/// name that contains one.
pub fn as400_ssha1_modes(value: &As400Ssha1) -> Vec<crate::Mode> {
    let hashcat = !value.user.contains('*');

    As400Ssha1::DESCRIPTOR
        .all_modes
        .iter()
        .copied()
        .filter(|mode| hashcat || matches!(mode, crate::Mode::John(_)))
        .collect()
}

/// The hashed salt is the user name in UTF-16BE, padded with spaces.
fn user_from_salt(salt: &[u8]) -> Option<String> {
    if salt.len() != 20 {
        return None;
    }
    let (units, _) = salt.as_chunks::<2>();
    let user = String::from_utf16(
        &units
            .iter()
            .map(|&unit| u16::from_be_bytes(unit))
            .collect::<Vec<_>>(),
    )
    .ok()?;
    let user = user.trim_end_matches(' ');
    (matches!(user.len(), 1..=10) && !user.contains('$')).then(|| user.to_owned())
}

impl Parse for As400Ssha1 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(line) = parse::dynamic_line(input, 1590)? {
            return Ok(Self {
                user: user_from_salt(&line.salt).ok_or_else(|| {
                    parse::error(
                        ParseErrorKind::InvalidCharacter,
                        line.salt_offset,
                        "the salt must be an AS/400 user name in UTF-16BE, padded to 10 characters",
                    )
                })?,
                digest: parse::decode_hex_field(line.digest, line.digest_offset, "digest")?,
            });
        }
        if let Some(rest) = input.strip_prefix("$as400ssha1$") {
            let (digest, user, user_offset) = parse::split_once(rest, '$', 12)?;
            if user.is_empty() || user.len() > 10 {
                return Err(parse::error(
                    ParseErrorKind::InvalidLength,
                    user_offset,
                    "AS/400 user names are between 1 and 10 characters",
                ));
            }
            return Ok(Self {
                user: user.to_owned(),
                digest: parse::decode_hex_field::<20>(digest, 12, "digest")?,
            });
        }
        let rest = parse::strip_prefix(input, "$as400$ssha1$*", 0)?;
        let fields = parse::split_fields(rest, '*', 2)?;
        if fields[0].0.is_empty() || fields[0].0.len() > 10 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                fields[0].1,
                "AS/400 user names are between 1 and 10 characters",
            ));
        }
        Ok(Self {
            user: fields[0].0.to_owned(),
            digest: parse::decode_hex_field::<20>(fields[1].0, fields[1].1, "digest")?,
        })
    }
}

impl Render for As400Ssha1 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        if opts.tool == crate::Tool::John {
            return format!(
                "$as400ssha1${}${}",
                crate::format::hex(self.digest).to_uppercase(),
                self.user
            );
        }
        format!(
            "$as400$ssha1$*{}*{}",
            self.user,
            crate::format::hex(self.digest).to_uppercase()
        )
    }
}
