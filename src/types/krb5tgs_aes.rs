//! Kerberos 5, etype 17/18, TGS-REP, rendered as
//! `$krb5tgs$<etype>$<user>$<realm>[$*<spn>*]$<checksum>$<ciphertext>`. John
//! also reads the key salt in place of the account, as
//! `$krb5tgs$<etype>$<salt>$<checksum>$<ciphertext>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Kerberos 5, etype 17/18, TGS-REP hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 17/18, TGS-REP",
    slug = "krb5tgs-aes",
    hashcat = [19600, 19700],
    john = ["krb5tgs-sha1"],
    modes_fn = krb5tgs_aes_modes,
)]
pub struct Krb5TgsAes {
    /// Encryption type: 17 (AES128) or 18 (AES256)
    #[field(role = other, encoding = decimal)]
    pub etype: u8,

    /// Kerberos username (if recorded)
    #[field(role = username, encoding = ascii)]
    pub username: Option<String>,

    /// Kerberos realm (if recorded)
    #[field(role = other, encoding = ascii)]
    pub realm: Option<String>,

    /// Service principal name (if recorded)
    #[field(role = other, encoding = ascii)]
    pub spn: Option<String>,

    /// Key salt, recorded in place of the username and realm
    #[field(role = salt, encoding = ascii)]
    pub salt: Option<String>,

    /// 12-byte HMAC-SHA1 checksum
    #[field(role = digest, encoding = hex)]
    pub checksum: [u8; 12],

    /// Encrypted ticket part, at least 32 bytes
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,
}

const MIN_CIPHERTEXT: usize = 32;
const HASHCAT_MAX_CIPHERTEXT: usize = 20480;
/// hashcat's limit on each of the user and realm fields.
const HASHCAT_MAX_FIELD: usize = 512;
/// John keeps the salt in a 256-byte, NUL-terminated buffer.
const JOHN_MAX_SALT: usize = 255;

impl Krb5TgsAes {
    /// The salt the key is derived with: the recorded salt, or the
    /// upper-case realm followed by the username.
    pub fn effective_salt(&self) -> String {
        match (&self.salt, &self.username, &self.realm) {
            (Some(salt), _, _) => salt.clone(),
            (None, Some(username), Some(realm)) => {
                format!("{}{username}", realm.to_ascii_uppercase())
            }
            _ => String::new(),
        }
    }
}

/// The etype selects the hashcat mode. hashcat needs the account and finds
/// the SPN by its `*`; John counts `$` separators.
pub fn krb5tgs_aes_modes(value: &Krb5TgsAes) -> Vec<Mode> {
    let mut modes = Vec::new();
    let named = |field: &Option<String>| {
        field.as_ref().is_some_and(|field| {
            (1..=HASHCAT_MAX_FIELD).contains(&field.len()) && !field.contains('*')
        })
    };
    if named(&value.username)
        && named(&value.realm)
        && value.spn.as_ref().is_none_or(|spn| !spn.contains('*'))
        && value.ciphertext.len() <= HASHCAT_MAX_CIPHERTEXT
    {
        modes.push(Mode::Hashcat(if value.etype == 17 { 19600 } else { 19700 }));
    }
    if value.spn.as_ref().is_none_or(|spn| !spn.contains('$'))
        && value.realm.as_ref().is_none_or(|realm| realm.is_ascii())
        && value.effective_salt().len() <= JOHN_MAX_SALT
    {
        modes.push(Mode::John("krb5tgs-sha1"));
    }
    modes
}

impl Parse for Krb5TgsAes {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$krb5tgs$", 0)?;
        let etype = match rest.get(..3) {
            Some("17$") => 17,
            Some("18$") => 18,
            _ => {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    9,
                    "expected etype 17 or 18",
                ));
            }
        };
        let base = "$krb5tgs$17$".len();
        let mut fields = rest[3..].rsplitn(3, '$');
        let (Some(data), Some(checksum), Some(account)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                "expected account, checksum, and ciphertext",
            ));
        };
        let data_offset = input.len() - data.len();
        let checksum =
            parse::decode_hex_field::<12>(checksum, data_offset - 1 - checksum.len(), "checksum")?;
        let ciphertext = parse::decode_hex(data, data_offset)?;
        if ciphertext.len() < MIN_CIPHERTEXT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                data_offset,
                "Kerberos ciphertext must be at least 32 bytes",
            ));
        }
        if account.is_empty() {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                "expected the account or salt",
            ));
        }
        let (username, realm, spn, salt) = match account.split_once('$') {
            None => (None, None, None, Some(account.to_owned())),
            Some((username, rest)) => match rest.split_once('$') {
                None => (Some(username.to_owned()), Some(rest.to_owned()), None, None),
                Some((realm, spn)) => {
                    let Some(spn) = spn.strip_prefix('*').and_then(|spn| spn.strip_suffix('*'))
                    else {
                        return Err(parse::error(
                            ParseErrorKind::InvalidCharacter,
                            base + username.len() + realm.len() + 2,
                            "expected the SPN between `*`",
                        ));
                    };
                    (
                        Some(username.to_owned()),
                        Some(realm.to_owned()),
                        Some(spn.to_owned()),
                        None,
                    )
                }
            },
        };
        Ok(Self {
            etype,
            username,
            realm,
            spn,
            salt,
            checksum,
            ciphertext,
        })
    }
}

impl Render for Krb5TgsAes {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let account = match (&self.salt, &self.username, &self.realm, &self.spn) {
            (Some(salt), _, _, _) => salt.clone(),
            (None, Some(username), Some(realm), Some(spn)) => {
                let spn = super::krb5tgs23::spn_for(spn, opts.tool);
                format!("{username}${realm}$*{spn}*")
            }
            (None, Some(username), Some(realm), None) => format!("{username}${realm}"),
            _ => String::new(),
        };
        format!(
            "$krb5tgs${}${account}${}${}",
            self.etype,
            crate::format::hex(self.checksum),
            crate::format::hex(&self.ciphertext)
        )
    }
}
