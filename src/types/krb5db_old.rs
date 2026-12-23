//! Legacy Kerberos 5 DB hashes, rendered as
//! `$krb5db$<etype>$<user>$<realm>$<digest>`, or for John as
//! `$krb3$<realm><user>$<digest>`.

use super::krb5db;
use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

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

    /// Salt (realm, then username)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// Kerberos username (unknown in John's form)
    #[field(role = username, encoding = ascii)]
    pub username: Option<String>,

    /// 8-byte key digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 8],
}

const HASHCAT_PREFIX: &str = "$krb5db$";
const JOHN_TAG: &str = "$krb3$";

/// hashcat needs the etype and the username apart from the realm; John
/// takes the salt.
pub fn krb5db_old_modes(value: &Krb5DbOld) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if hashcat_fields(value).is_some() {
        modes.push(crate::Mode::Hashcat(38400));
    }
    if krb5db::john_fits(JOHN_TAG, &value.salt) {
        modes.push(crate::Mode::John("krb5-3"));
    }
    modes
}

fn hashcat_fields(value: &Krb5DbOld) -> Option<(u8, &str, &str)> {
    let username = value.username.as_deref()?;
    Some((
        value.etype?,
        username,
        krb5db::realm(&value.salt, username)?,
    ))
}

impl Parse for Krb5DbOld {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let line = if input.starts_with(JOHN_TAG) {
            krb5db::parse_john(input, JOHN_TAG, false)?
        } else {
            krb5db::parse_hashcat(input, HASHCAT_PREFIX)?
        };
        let etype = match line.etype {
            None => None,
            Some(text) => {
                let etype = text.parse::<u8>().map_err(|_| {
                    parse::error(
                        ParseErrorKind::InvalidCharacter,
                        HASHCAT_PREFIX.len(),
                        "invalid Kerberos encryption type",
                    )
                })?;
                if !(1..=3).contains(&etype) {
                    return Err(parse::error(
                        ParseErrorKind::InvalidCharacter,
                        HASHCAT_PREFIX.len(),
                        "legacy Kerberos DB encryption type must be 1, 2, or 3",
                    ));
                }
                Some(etype)
            }
        };
        Ok(Self {
            etype,
            salt: line.salt,
            username: line.username,
            digest: parse::decode_hex_field::<8>(line.key, line.key_offset, "digest")?,
        })
    }
}

impl Render for Krb5DbOld {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        match hashcat_fields(self) {
            Some((etype, username, realm)) if opts.tool == crate::Tool::Hashcat => {
                format!("{HASHCAT_PREFIX}{etype}${username}${realm}${digest}")
            }
            _ => format!("{JOHN_TAG}{}${digest}", self.salt),
        }
    }
}
