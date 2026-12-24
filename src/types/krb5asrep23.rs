//! Kerberos 5, etype 23, AS-REP, rendered as
//! `$krb5asrep$23$<user>@<realm>:<checksum>$<ciphertext>`, or for John, which
//! reads no account, as `$krb5asrep$23$<checksum>$<ciphertext>`.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Kerberos 5, etype 23, AS-REP hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 23, AS-REP",
    slug = "krb5asrep23",
    hashcat = [18200, 35400],
    john = ["krb5asrep"],
    modes_fn = krb5asrep23_modes,
)]
pub struct Krb5AsRep23 {
    /// Kerberos username (unknown in John's form)
    #[field(role = username, encoding = ascii)]
    pub username: Option<String>,

    /// Kerberos realm or domain (if recorded)
    #[field(role = other, encoding = ascii)]
    pub realm: Option<String>,

    /// 16-byte checksum
    #[field(role = digest, encoding = hex)]
    pub checksum: [u8; 16],

    /// Ciphertext
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,
}

const TAG: &str = "$krb5asrep$23$";
/// hashcat reads at least 32 bytes of ciphertext, John at least 40.
const MIN_CIPHERTEXT: usize = 32;
const JOHN_MIN_CIPHERTEXT: usize = 40;

/// hashcat needs the account, which John's form leaves out.
pub fn krb5asrep23_modes(value: &Krb5AsRep23) -> Vec<crate::Mode> {
    let mut modes = Vec::new();
    if value.username.is_some() {
        modes.extend([crate::Mode::Hashcat(18200), crate::Mode::Hashcat(35400)]);
    }
    if value.ciphertext.len() >= JOHN_MIN_CIPHERTEXT {
        modes.push(crate::Mode::John("krb5asrep"));
    }
    modes
}

impl Parse for Krb5AsRep23 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let (username, realm, rest, base) = match rest.rfind(':') {
            Some(colon) => {
                let account = &rest[..colon];
                if account.is_empty() {
                    return Err(parse::error(
                        ParseErrorKind::InvalidLength,
                        TAG.len(),
                        "missing Kerberos account",
                    ));
                }
                let (username, realm) = match account.split_once('@') {
                    Some((username, realm)) => (username, Some(realm.to_owned())),
                    None => (account, None),
                };
                (
                    Some(username.to_owned()),
                    realm,
                    &rest[colon + 1..],
                    TAG.len() + colon + 1,
                )
            }
            None => (None, None, rest, TAG.len()),
        };
        let (checksum, ciphertext, ciphertext_offset) = parse::split_once(rest, '$', base)?;
        let ciphertext = parse::decode_hex(ciphertext, ciphertext_offset)?;
        if ciphertext.len() < MIN_CIPHERTEXT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                ciphertext_offset,
                "Kerberos AS-REP ciphertexts are at least 32 bytes",
            ));
        }
        Ok(Self {
            username,
            realm,
            checksum: parse::decode_hex_field::<16>(checksum, base, "checksum")?,
            ciphertext,
        })
    }
}

impl Render for Krb5AsRep23 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let account = match (&self.username, &self.realm) {
            _ if opts.tool == crate::Tool::John => String::new(),
            (Some(username), Some(realm)) => format!("{username}@{realm}:"),
            (Some(username), None) => format!("{username}:"),
            (None, _) => String::new(),
        };
        format!(
            "{TAG}{account}{}${}",
            crate::format::hex(self.checksum),
            crate::format::hex(&self.ciphertext)
        )
    }
}
