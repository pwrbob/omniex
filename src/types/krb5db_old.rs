//! Legacy Kerberos 5 DB hashes, rendered as
//! `$krb5db$<etype>$<user>$<realm>$[*<spn>*$]<key>`, or for John as
//! `$krb3$<salt>$<key>`.

use super::krb5db::{self, Account};
use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Legacy Kerberos 5 database hashes.
///
/// Etypes 1, 2 and 3 share the DES string-to-key, so one key serves all
/// three, and John's `krb5-3` reads it without the etype.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 1/2/3, DB",
    slug = "krb5db-old",
    hashcat = [38400],
    john = ["krb5-3"],
    modes_fn = krb5db_old_modes,
)]
pub struct Krb5DbOld {
    /// Kerberos encryption type (unknown in John's form)
    #[field(role = other, encoding = decimal)]
    pub etype: Option<u8>,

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

    /// 8-byte DES key
    #[field(role = digest, encoding = hex)]
    pub key: [u8; 8],
}

const JOHN_TAG: &str = "$krb3$";
/// hashcat's limit on the user and realm together; each field is shorter by one.
const HASHCAT_MAX_SALT: usize = 128;

impl Krb5DbOld {
    fn account(&self) -> Account<'_> {
        Account {
            username: self.username.as_deref(),
            realm: self.realm.as_deref(),
            salt: self.salt.as_deref(),
        }
    }

    fn hashcat_fields(&self) -> Option<(u8, &str, &str)> {
        let (username, realm) = self
            .account()
            .hashcat_fields(HASHCAT_MAX_SALT - 1, HASHCAT_MAX_SALT)?;
        Some((self.etype?, username, realm))
    }
}

/// hashcat needs the etype and the username apart from the realm; John
/// takes the salt.
pub fn krb5db_old_modes(value: &Krb5DbOld) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.hashcat_fields().is_some() {
        modes.push(crate::Mode::Hashcat(38400));
    }
    if value.account().john_fits(JOHN_TAG) {
        modes.push(crate::Mode::John("krb5-3"));
    }
    modes
}

impl Parse for Krb5DbOld {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let line = if input.starts_with(JOHN_TAG) {
            krb5db::parse_john(input, JOHN_TAG, false)?
        } else {
            krb5db::parse_hashcat(input)?
        };
        let etype = line
            .etype
            .map(|text| {
                krb5db::parse_etype(
                    text,
                    &[1, 2, 3],
                    "legacy Kerberos DB encryption type must be 1, 2, or 3",
                )
            })
            .transpose()?;
        Ok(Self {
            etype,
            username: line.username,
            realm: line.realm,
            spn: line.spn,
            salt: line.salt,
            key: parse::decode_hex_field::<8>(line.key, line.key_offset, "key")?,
        })
    }
}

impl Render for Krb5DbOld {
    fn render_value(&self, opts: &RenderOptions) -> String {
        match self.hashcat_fields() {
            Some((etype, username, realm)) if opts.tool == crate::Tool::Hashcat => format!(
                "$krb5db${etype}${username}${realm}${}{}",
                krb5db::render_spn(self.spn.as_deref()),
                crate::format::hex(self.key)
            ),
            _ => self.account().render_john(JOHN_TAG, &self.key),
        }
    }
}
