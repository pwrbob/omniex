//! Shared parsing for the Kerberos 5 database key types.
//!
//! hashcat writes `$krb5db$<etype>$<user>$<realm>$<key>` and John writes
//! `$krb<etype>$<realm><user>$<key>`. Both derive the key from the realm
//! followed by the username, so that string is the salt. John's form does not
//! say where the realm ends, so the username is known only from hashcat's.

use crate::parse;
use crate::{ParseError, ParseErrorKind};

/// John's limit on the tag and salt together.
const JOHN_MAX_SALT: usize = 128;

/// A parsed key line, borrowed from the input.
pub(crate) struct KeyLine<'a> {
    /// The etype from hashcat's form.
    pub etype: Option<&'a str>,
    pub salt: String,
    pub username: Option<String>,
    pub key: &'a str,
    pub key_offset: usize,
}

/// hashcat's `$krb5db$<etype>$<user>$<realm>$<key>`, with `prefix` ending
/// after the etype's `$`, or `$krb5db$` when the etype is a field.
pub(crate) fn parse_hashcat<'a>(input: &'a str, prefix: &str) -> Result<KeyLine<'a>, ParseError> {
    let rest = parse::strip_prefix(input, prefix, 0)?;
    let base = prefix.len();
    let with_etype = prefix == "$krb5db$";
    let fields = parse::split_fields(rest, '$', 3 + usize::from(with_etype))?;
    let fields = &fields[..];
    let (etype, fields) = if with_etype {
        (Some(fields[0].0), &fields[1..])
    } else {
        (None, fields)
    };
    let (username, realm, (key, key_offset)) = (fields[0].0, fields[1].0, fields[2]);
    Ok(KeyLine {
        etype,
        salt: format!("{realm}{username}"),
        username: Some(username.to_owned()),
        key,
        key_offset: base + key_offset,
    })
}

/// John's `<tag><salt>$<key>`; the tag is optional when `bare` is set.
pub(crate) fn parse_john<'a>(
    input: &'a str,
    tag: &str,
    bare: bool,
) -> Result<KeyLine<'a>, ParseError> {
    let base = if bare && !input.starts_with(tag) {
        0
    } else {
        parse::strip_prefix(input, tag, 0)?;
        tag.len()
    };
    let rest = &input[base..];
    let (salt, key, key_offset) = parse::split_once(rest, '$', base)?;
    if salt.is_empty() {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            base,
            "missing Kerberos salt",
        ));
    }
    if !john_fits(tag, salt) {
        return Err(parse::error(
            ParseErrorKind::InvalidLength,
            base,
            format!(
                "John reads at most {} bytes of Kerberos salt",
                JOHN_MAX_SALT - tag.len()
            ),
        ));
    }
    Ok(KeyLine {
        etype: None,
        salt: salt.to_owned(),
        username: None,
        key,
        key_offset,
    })
}

/// Whether John's form with `tag` can carry `salt`.
pub(crate) fn john_fits(tag: &str, salt: &str) -> bool {
    !salt.is_empty() && !salt.contains('$') && tag.len() + salt.len() <= JOHN_MAX_SALT
}

/// The realm: the salt without the username at its end.
pub(crate) fn realm<'a>(salt: &'a str, username: &str) -> Option<&'a str> {
    salt.strip_suffix(username)
}
