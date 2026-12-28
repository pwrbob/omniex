//! Kerberos 5, etype 17/18, DB, rendered as
//! `$krb5db$<etype>$<user>$<realm>$[*<spn>*$]<key>`, or for John as
//! `$krb<etype>$<salt>$<key>`. John also reads the etype 18 form without its
//! tag.

use super::krb5db::{self, Account};
use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Kerberos 5, etype 17/18, DB hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 17/18, DB",
    slug = "krb5db-aes",
    hashcat = [28800, 28900],
    john = ["krb5-17", "krb5-18"],
    modes_fn = krb5db_aes_modes,
)]
pub struct Krb5DbAes {
    /// Encryption type: 17 (AES128) or 18 (AES256)
    #[field(role = other, encoding = decimal)]
    pub etype: u8,

    /// Kerberos username (if recorded)
    #[field(role = username, encoding = ascii)]
    pub username: Option<String>,

    /// Kerberos realm (if recorded)
    #[field(role = other, encoding = ascii)]
    pub realm: Option<String>,

    /// Service principal name, which takes no part in the key (if recorded)
    #[field(role = other, encoding = ascii)]
    pub spn: Option<String>,

    /// Key salt, recorded in place of the username and realm
    #[field(role = salt, encoding = ascii)]
    pub salt: Option<String>,

    /// Long-term key: 16 bytes for etype 17, 32 for etype 18
    #[field(role = digest, encoding = hex)]
    pub key: Vec<u8>,
}

/// hashcat's limit on each of the user and realm fields.
const HASHCAT_MAX_FIELD: usize = 512;

impl Krb5DbAes {
    fn account(&self) -> Account<'_> {
        Account {
            username: self.username.as_deref(),
            realm: self.realm.as_deref(),
            salt: self.salt.as_deref(),
        }
    }

    fn john_tag(&self) -> &'static str {
        if self.etype == 17 {
            "$krb17$"
        } else {
            "$krb18$"
        }
    }
}

fn key_len(etype: u8) -> usize {
    if etype == 17 { 16 } else { 32 }
}

/// The etype selects the mode. hashcat needs the username apart from the
/// realm; John takes the salt.
pub fn krb5db_aes_modes(value: &Krb5DbAes) -> Vec<Mode> {
    let mut modes = Vec::new();
    let account = value.account();
    if account
        .hashcat_fields(HASHCAT_MAX_FIELD, 2 * HASHCAT_MAX_FIELD)
        .is_some()
    {
        modes.push(Mode::Hashcat(if value.etype == 17 { 28800 } else { 28900 }));
    }
    if account.john_fits(value.john_tag()) {
        modes.push(Mode::John(if value.etype == 17 {
            "krb5-17"
        } else {
            "krb5-18"
        }));
    }
    modes
}

impl Parse for Krb5DbAes {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let (etype, line) = if input.starts_with("$krb17$") {
            (17, krb5db::parse_john(input, "$krb17$", false)?)
        } else if input.starts_with("$krb5db$") {
            let line = krb5db::parse_hashcat(input)?;
            let etype = krb5db::parse_etype(
                line.etype.unwrap_or_default(),
                &[17, 18],
                "expected etype 17 or 18",
            )?;
            (etype, line)
        } else {
            (18, krb5db::parse_john(input, "$krb18$", true)?)
        };
        let key = parse::decode_hex(line.key, line.key_offset)?;
        if key.len() != key_len(etype) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                line.key_offset,
                format!("etype {etype} key must be {} bytes", key_len(etype)),
            ));
        }
        Ok(Self {
            etype,
            username: line.username,
            realm: line.realm,
            spn: line.spn,
            salt: line.salt,
            key,
        })
    }
}

impl Render for Krb5DbAes {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let account = self.account();
        match account.hashcat_fields(HASHCAT_MAX_FIELD, 2 * HASHCAT_MAX_FIELD) {
            Some((username, realm)) if opts.tool == crate::Tool::Hashcat => format!(
                "$krb5db${}${username}${realm}${}{}",
                self.etype,
                krb5db::render_spn(self.spn.as_deref()),
                crate::format::hex(&self.key)
            ),
            _ => account.render_john(self.john_tag(), &self.key),
        }
    }
}
