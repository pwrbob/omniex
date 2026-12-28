//! Shared parsing for the Kerberos 5 database key types.
//!
//! hashcat reads `$krb5db$<etype>$<user>$<realm>$<key>`, with an optional
//! `*<spn>*` field before the key, and John reads `$krb<etype>$<salt>$<key>`. The key is derived from the salt, which is
//! the realm in upper case followed by the username; hashcat upper-cases the
//! realm itself. John's form does not say where the realm ends, so the
//! username and realm are known only from hashcat's. The SPN takes no part in
//! the key.

use crate::parse::{self, FieldReader};
use crate::{ParseError, ParseErrorKind};

/// John's limit on the tag and salt together.
const JOHN_MAX_SALT: usize = 128;

/// The account a key belongs to, as one of the two tools records it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Account<'a> {
    pub username: Option<&'a str>,
    pub realm: Option<&'a str>,
    pub salt: Option<&'a str>,
}

impl<'a> Account<'a> {
    /// The recorded salt, or the upper-case realm followed by the username.
    pub fn salt(&self) -> Option<String> {
        match (self.salt, self.username, self.realm) {
            (Some(salt), _, _) => Some(salt.to_owned()),
            (None, Some(username), Some(realm)) => {
                Some(format!("{}{username}", realm.to_ascii_uppercase()))
            }
            _ => None,
        }
    }

    /// The username and realm, when hashcat's tokenizer reads them back:
    /// each `1..=max_field` bytes, together at most `max_total`, and without
    /// the `$` that separates them or the `*` that starts an SPN.
    pub fn hashcat_fields(&self, max_field: usize, max_total: usize) -> Option<(&'a str, &'a str)> {
        let (username, realm) = (self.username?, self.realm?);
        let fits =
            |field: &str| (1..=max_field).contains(&field.len()) && !field.contains(['$', '*']);
        (fits(username) && fits(realm) && username.len() + realm.len() <= max_total)
            .then_some((username, realm))
    }

    /// Whether John's form with `tag` can carry the salt.
    pub fn john_fits(&self, tag: &str) -> bool {
        self.salt().is_some_and(|salt| {
            !salt.is_empty() && !salt.contains('$') && tag.len() + salt.len() <= JOHN_MAX_SALT
        })
    }

    /// John's `<tag><salt>$<key>`.
    pub fn render_john(&self, tag: &str, key: &[u8]) -> String {
        format!(
            "{tag}{}${}",
            self.salt().unwrap_or_default(),
            crate::format::hex(key)
        )
    }
}

/// hashcat's `*<spn>*$`, or nothing without an SPN.
pub(crate) fn render_spn(spn: Option<&str>) -> String {
    spn.map_or_else(String::new, |spn| format!("*{spn}*$"))
}

/// A parsed key line, borrowed from the input.
pub(crate) struct KeyLine<'a> {
    /// The etype from hashcat's form.
    pub etype: Option<&'a str>,
    pub username: Option<String>,
    pub realm: Option<String>,
    pub spn: Option<String>,
    pub salt: Option<String>,
    pub key: &'a str,
    pub key_offset: usize,
}

/// hashcat's `$krb5db$<etype>$<user>$<realm>$[*<spn>*$]<key>`, with the etype
/// as the first field. The SPN ends at the next `*` and may contain `$`.
pub(crate) fn parse_hashcat(input: &str) -> Result<KeyLine<'_>, ParseError> {
    let mut fields = FieldReader::new(input, "$krb5db$", '$')?;
    let etype = fields.text("encryption type")?;
    let mut name = |field: &str| {
        let text = fields.text(field)?;
        if text.is_empty() {
            return Err(fields.error(ParseErrorKind::InvalidLength, format!("missing {field}")));
        }
        Ok(text.to_owned())
    };
    let username = name("Kerberos username")?;
    let realm = name("Kerberos realm")?;
    let rest = fields.remainder("key")?;
    let mut key = rest;
    let mut spn = None;
    if let Some(text) = rest.strip_prefix('*') {
        let (name, after) = text
            .split_once("*$")
            .filter(|(name, _)| !name.contains('*'))
            .ok_or_else(|| {
                fields.error(
                    ParseErrorKind::InvalidCharacter,
                    "expected `*<spn>*$` before the key",
                )
            })?;
        spn = Some(name.to_owned());
        key = after;
    }
    Ok(KeyLine {
        etype: Some(etype),
        username: Some(username),
        realm: Some(realm),
        spn,
        salt: None,
        key,
        key_offset: input.len() - key.len(),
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
    if tag.len() + salt.len() > JOHN_MAX_SALT {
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
        username: None,
        realm: None,
        spn: None,
        salt: Some(salt.to_owned()),
        key,
        key_offset,
    })
}

/// The etype of hashcat's form, which must be one of `allowed`.
pub(crate) fn parse_etype(text: &str, allowed: &[u8], message: &str) -> Result<u8, ParseError> {
    parse::decimal::<u8>(text, 8, "encryption type")
        .ok()
        .filter(|etype| allowed.contains(etype) && text == etype.to_string())
        .ok_or_else(|| parse::error(ParseErrorKind::InvalidCharacter, 8, message.to_owned()))
}
