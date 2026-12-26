//! Kerberos 5, etype 17/18, AS-REQ pre-authentication, rendered as
//! `$krb5pa$<etype>$<user>$<realm>[$<salt>]$<timestamp><checksum>`. John
//! always writes the salt field, empty for the default salt.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Kerberos 5, etype 17/18, AS-REQ pre-authentication hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 17/18, AS-REQ Pre-Auth",
    slug = "krb5pa-aes",
    hashcat = [19800, 19900],
    john = ["krb5pa-sha1"],
    modes_fn = krb5pa_aes_modes,
)]
pub struct Krb5PaAes {
    /// Encryption type: 17 (AES128) or 18 (AES256)
    #[field(role = other, encoding = decimal)]
    pub etype: u8,

    /// Kerberos username
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Kerberos realm
    #[field(role = other, encoding = ascii)]
    pub realm: String,

    /// Key salt, if not the default upper-case realm followed by the username
    #[field(role = salt, encoding = ascii)]
    pub salt: Option<String>,

    /// Encrypted timestamp, 40 to 44 bytes
    #[field(role = ciphertext, encoding = hex)]
    pub timestamp: Vec<u8>,

    /// 12-byte HMAC-SHA1 checksum
    #[field(role = digest, encoding = hex)]
    pub checksum: [u8; 12],
}

/// hashcat reads 52 to 56 bytes of timestamp and checksum; John only 56.
const MIN_TIMESTAMP: usize = 40;
const MAX_TIMESTAMP: usize = 44;
/// hashcat's limit on each of the user, realm and salt fields.
const HASHCAT_MAX_FIELD: usize = 512;
const JOHN_MAX_NAME: usize = 64;
const JOHN_MAX_SALT: usize = 128;

impl Krb5PaAes {
    /// The salt the key is derived with: the explicit salt, or the
    /// upper-case realm followed by the username.
    pub fn effective_salt(&self) -> String {
        match &self.salt {
            Some(salt) => salt.clone(),
            None => format!("{}{}", self.realm.to_ascii_uppercase(), self.username),
        }
    }

    /// The salt field John is given. John reads an empty field as the realm
    /// followed by the username without changing the realm's case.
    fn john_salt(&self) -> String {
        match &self.salt {
            None if self.realm == self.realm.to_ascii_uppercase() => String::new(),
            _ => self.effective_salt(),
        }
    }

    fn data(&self) -> String {
        format!(
            "{}{}",
            crate::format::hex(&self.timestamp),
            crate::format::hex(self.checksum)
        )
    }
}

/// The etype selects the hashcat mode; John takes 44-byte timestamps.
pub fn krb5pa_aes_modes(value: &Krb5PaAes) -> Vec<Mode> {
    let mut modes = Vec::new();
    let named = |field: &str| (1..=HASHCAT_MAX_FIELD).contains(&field.len());
    if named(&value.username)
        && named(&value.realm)
        && value
            .salt
            .as_ref()
            .is_none_or(|salt| salt.len() <= HASHCAT_MAX_FIELD)
    {
        modes.push(Mode::Hashcat(if value.etype == 17 { 19800 } else { 19900 }));
    }
    if value.timestamp.len() == MAX_TIMESTAMP
        && value.username.len() <= JOHN_MAX_NAME
        && value.realm.len() <= JOHN_MAX_NAME
        && value.effective_salt().len() <= JOHN_MAX_SALT
    {
        modes.push(Mode::John("krb5pa-sha1"));
    }
    modes
}

impl Parse for Krb5PaAes {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$krb5pa$", 0)?;
        let etype = match rest.get(..3) {
            Some("17$") => 17,
            Some("18$") => 18,
            _ => {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    8,
                    "expected etype 17 or 18",
                ));
            }
        };
        let base = "$krb5pa$17$".len();
        let fields: Vec<&str> = rest[3..].split('$').collect();
        let (username, realm, salt, data) = match fields.as_slice() {
            [username, realm, data] => (*username, *realm, "", *data),
            [username, realm, salt, data] => (*username, *realm, *salt, *data),
            _ => {
                return Err(parse::error(
                    ParseErrorKind::InvalidLength,
                    base,
                    "expected user, realm, optional salt, and ciphertext",
                ));
            }
        };
        let data_offset = input.len() - data.len();
        let data = parse::decode_hex(data, data_offset)?;
        if !(MIN_TIMESTAMP + 12..=MAX_TIMESTAMP + 12).contains(&data.len()) {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                data_offset,
                "Kerberos timestamp and checksum must be 52 to 56 bytes",
            ));
        }
        let (timestamp, checksum) = data.split_at(data.len() - 12);
        Ok(Self {
            etype,
            username: username.to_owned(),
            realm: realm.to_owned(),
            salt: (!salt.is_empty()).then(|| salt.to_owned()),
            timestamp: timestamp.to_vec(),
            checksum: checksum.try_into().expect("12 bytes"),
        })
    }
}

impl Render for Krb5PaAes {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let prefix = format!("$krb5pa${}${}${}", self.etype, self.username, self.realm);
        match (&self.salt, opts.tool) {
            (_, Tool::John) => format!("{prefix}${}${}", self.john_salt(), self.data()),
            (Some(salt), Tool::Hashcat) => format!("{prefix}${salt}${}", self.data()),
            (None, Tool::Hashcat) => format!("{prefix}${}", self.data()),
        }
    }
}
