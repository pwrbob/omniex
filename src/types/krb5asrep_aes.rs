//! Kerberos 5, etype 17/18, AS-REP, rendered for hashcat as
//! `$krb5asrep$<etype>$<user>$<realm>$<checksum>$<ciphertext>` and, when the
//! salt is recorded or for John, as
//! `$krb5asrep$<etype>$<salt>$<ciphertext>$<checksum>`.

use crate::parse;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// Kerberos 5, etype 17/18, AS-REP hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 17/18, AS-REP",
    slug = "krb5asrep-aes",
    hashcat = [32100, 32200],
    john = ["krb5asrep", "krb5asrep-aes-opencl"],
    modes_fn = krb5asrep_aes_modes,
)]
pub struct Krb5AsrepAes {
    /// Encryption type: 17 (AES128) or 18 (AES256)
    #[field(role = other, encoding = decimal)]
    pub etype: u8,

    /// Kerberos username (if recorded)
    #[field(role = username, encoding = ascii)]
    pub username: Option<String>,

    /// Kerberos realm (if recorded)
    #[field(role = other, encoding = ascii)]
    pub realm: Option<String>,

    /// Key salt, if not the upper-case realm followed by the username
    #[field(role = salt, encoding = ascii)]
    pub salt: Option<String>,

    /// 12-byte HMAC-SHA1 checksum
    #[field(role = digest, encoding = hex)]
    pub checksum: [u8; 12],

    /// Encrypted reply part, at least 32 bytes
    #[field(role = ciphertext, encoding = hex)]
    pub ciphertext: Vec<u8>,
}

const MIN_CIPHERTEXT: usize = 32;
const HASHCAT_MAX_CIPHERTEXT: usize = 20480;
/// hashcat's limit on each of the user, realm and salt fields.
const HASHCAT_MAX_FIELD: usize = 512;
const JOHN_MIN_CIPHERTEXT: usize = 40;
const JOHN_MAX_CIPHERTEXT: usize = 4092;
/// John keeps the salt in a 256-byte, NUL-terminated buffer.
const JOHN_MAX_SALT: usize = 255;

impl Krb5AsrepAes {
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

    /// The user and realm hashcat derives the salt from, when no salt is
    /// recorded.
    fn account(&self) -> Option<(&str, &str)> {
        match (&self.salt, &self.username, &self.realm) {
            (None, Some(username), Some(realm)) => Some((username, realm)),
            _ => None,
        }
    }
}

/// The etype selects the hashcat mode. Both tools split the line on `$`;
/// John reads 40 to 4092 bytes of ciphertext.
pub fn krb5asrep_aes_modes(value: &Krb5AsrepAes) -> Vec<Mode> {
    let mut modes = Vec::new();
    let field =
        |field: &str| (1..=HASHCAT_MAX_FIELD).contains(&field.len()) && !field.contains('$');
    let hashcat_salt = match value.account() {
        Some((username, realm)) => field(username) && field(realm),
        None => field(&value.effective_salt()),
    };
    if hashcat_salt && value.ciphertext.len() <= HASHCAT_MAX_CIPHERTEXT {
        modes.push(Mode::Hashcat(if value.etype == 17 { 32100 } else { 32200 }));
    }
    let salt = value.effective_salt();
    if (1..=JOHN_MAX_SALT).contains(&salt.len())
        && !salt.contains('$')
        && value.realm.as_ref().is_none_or(|realm| realm.is_ascii())
        && (JOHN_MIN_CIPHERTEXT..=JOHN_MAX_CIPHERTEXT).contains(&value.ciphertext.len())
    {
        modes.extend(Krb5AsrepAes::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Krb5AsrepAes {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        let rest = parse::strip_prefix(input, "$krb5asrep$", 0)?;
        let etype = match rest.get(..3) {
            Some("17$") => 17,
            Some("18$") => 18,
            _ => {
                return Err(parse::error(
                    ParseErrorKind::InvalidCharacter,
                    11,
                    "Kerberos AS-REP encryption types are 17 or 18",
                ));
            }
        };
        let base = "$krb5asrep$17$".len();
        let rest = &rest[3..];
        let value = if rest.split('$').count() == 3 {
            let fields = parse::split_fields(rest, '$', 3)?;
            if fields[0].0.is_empty() {
                return Err(parse::error(
                    ParseErrorKind::InvalidLength,
                    base,
                    "missing Kerberos salt",
                ));
            }
            Self {
                etype,
                username: None,
                realm: None,
                salt: Some(fields[0].0.to_owned()),
                checksum: parse::decode_hex_field::<12>(
                    fields[2].0,
                    base + fields[2].1,
                    "checksum",
                )?,
                ciphertext: parse::decode_hex(fields[1].0, base + fields[1].1)?,
            }
        } else {
            let fields = parse::split_fields(rest, '$', 4)?;
            Self {
                etype,
                username: Some(fields[0].0.to_owned()),
                realm: Some(fields[1].0.to_owned()),
                salt: None,
                checksum: parse::decode_hex_field::<12>(
                    fields[2].0,
                    base + fields[2].1,
                    "checksum",
                )?,
                ciphertext: parse::decode_hex(fields[3].0, base + fields[3].1)?,
            }
        };
        if value.ciphertext.len() < MIN_CIPHERTEXT {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                base,
                "Kerberos ciphertext must be at least 32 bytes",
            ));
        }
        Ok(value)
    }
}

impl Render for Krb5AsrepAes {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let checksum = crate::format::hex(self.checksum);
        let ciphertext = crate::format::hex(&self.ciphertext);
        match (self.account(), opts.tool) {
            (Some((username, realm)), Tool::Hashcat) => format!(
                "$krb5asrep${}${username}${realm}${checksum}${ciphertext}",
                self.etype
            ),
            _ => format!(
                "$krb5asrep${}${}${ciphertext}${checksum}",
                self.etype,
                self.effective_salt()
            ),
        }
    }
}
