//! Kerberos 5, etype 18, DB, rendered as `$krb5db$18$<user>$<realm>$<digest>`,
//! or for John as `$krb18$<realm><user>$<digest>`, whose tag John also reads
//! omitted.

use super::krb5db;
use crate::parse;
use crate::{HashType, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// Kerberos 5, etype 18, DB hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 18, DB",
    slug = "krb5db18",
    hashcat = [28900],
    john = ["krb5-18"],
    modes_fn = krb5db18_modes,
)]
pub struct Krb5Db18 {
    /// Salt (realm, then username)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// Kerberos username (unknown in John's form)
    #[field(role = username, encoding = ascii)]
    pub username: Option<String>,

    /// 32-byte key digest
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],
}

const HASHCAT_PREFIX: &str = "$krb5db$18$";
const JOHN_TAG: &str = "$krb18$";

/// hashcat needs the username apart from the realm; John takes the salt.
pub fn krb5db18_modes(value: &Krb5Db18) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if hashcat_fields(&value.salt, value.username.as_deref()).is_some() {
        modes.push(crate::Mode::Hashcat(28900));
    }
    if krb5db::john_fits(JOHN_TAG, &value.salt) {
        modes.push(crate::Mode::John("krb5-18"));
    }
    modes
}

fn hashcat_fields<'a>(salt: &'a str, username: Option<&'a str>) -> Option<(&'a str, &'a str)> {
    let username = username?;
    Some((username, krb5db::realm(salt, username)?))
}

impl Parse for Krb5Db18 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let line = if input.starts_with(HASHCAT_PREFIX) {
            krb5db::parse_hashcat(input, HASHCAT_PREFIX)?
        } else {
            krb5db::parse_john(input, JOHN_TAG, true)?
        };
        Ok(Self {
            salt: line.salt,
            username: line.username,
            digest: parse::decode_hex_field::<32>(line.key, line.key_offset, "digest")?,
        })
    }
}

impl Render for Krb5Db18 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let digest = crate::format::hex(self.digest);
        match hashcat_fields(&self.salt, self.username.as_deref()) {
            Some((username, realm)) if opts.tool == crate::Tool::Hashcat => {
                format!("{HASHCAT_PREFIX}{username}${realm}${digest}")
            }
            _ => format!("{JOHN_TAG}{}${digest}", self.salt),
        }
    }
}
