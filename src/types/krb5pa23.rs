//! Kerberos 5, etype 23, AS-REQ pre-authentication hashes, rendered as
//! `$krb5pa$23$<user>$<realm>$<salt>$<timestamp><checksum>`. John's older
//! `$mskrb5$<user>$<realm>$<checksum>$<timestamp>` is read too.

use crate::parse;
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// Kerberos 5, etype 23, AS-REQ pre-authentication hashes.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Kerberos 5, etype 23, AS-REQ Pre-Auth",
    slug = "krb5pa23",
    hashcat = [7500],
    john = ["krb5pa-md5"]
)]
pub struct Krb5pa23 {
    /// Kerberos username (at most 64 bytes)
    #[field(role = username, encoding = ascii)]
    pub username: String,

    /// Kerberos realm (at most 64 bytes)
    #[field(role = other, encoding = ascii)]
    pub realm: String,

    /// Pre-authentication salt (at most 128 bytes; RC4 keys ignore it)
    #[field(role = salt, encoding = ascii)]
    pub salt: String,

    /// 36-byte encrypted timestamp
    #[field(role = ciphertext, encoding = hex)]
    pub timestamp: [u8; 36],

    /// 16-byte HMAC-MD5 checksum
    #[field(role = digest, encoding = hex)]
    pub checksum: [u8; 16],
}

const TAG: &str = "$krb5pa$23$";
const MSKRB5_TAG: &str = "$mskrb5$";
/// Both tools' limits on the user, realm and salt fields.
const MAX_NAME: usize = 64;
const MAX_SALT: usize = 128;

fn check_name(value: &str, offset: usize, max: usize, field: &str) -> Result<(), ParseError> {
    parse::check_text_length(value, offset, max, field)
}

fn parse_mskrb5(rest: &str) -> Result<Krb5pa23, ParseError> {
    let base = MSKRB5_TAG.len();
    let fields = parse::split_fields(rest, '$', 4)?;
    check_name(fields[0].0, base + fields[0].1, MAX_NAME, "username")?;
    check_name(fields[1].0, base + fields[1].1, MAX_NAME, "realm")?;
    Ok(Krb5pa23 {
        username: fields[0].0.to_owned(),
        realm: fields[1].0.to_owned(),
        salt: String::new(),
        checksum: parse::decode_hex_field::<16>(fields[2].0, base + fields[2].1, "checksum")?,
        timestamp: parse::decode_hex_field::<36>(fields[3].0, base + fields[3].1, "timestamp")?,
    })
}

impl Parse for Krb5pa23 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        if input.is_empty() {
            return Err(parse::empty());
        }
        if let Some(rest) = input.strip_prefix(MSKRB5_TAG) {
            return parse_mskrb5(rest);
        }
        let rest = parse::strip_prefix(input, TAG, 0)?;
        let base = TAG.len();
        let fields = parse::split_fields(rest, '$', 4)?;
        check_name(fields[0].0, base + fields[0].1, MAX_NAME, "username")?;
        check_name(fields[1].0, base + fields[1].1, MAX_NAME, "realm")?;
        check_name(fields[2].0, base + fields[2].1, MAX_SALT, "salt")?;
        let (tail, tail_offset) = (fields[3].0, base + fields[3].1);
        if tail.len() != 104 {
            return Err(parse::error(
                ParseErrorKind::InvalidLength,
                tail_offset,
                "Kerberos timestamp and checksum must be 72 and 32 hex digits",
            ));
        }
        let (timestamp, checksum) = tail.split_at_checked(72).ok_or_else(|| {
            parse::error(
                ParseErrorKind::InvalidHex,
                tail_offset,
                "invalid hexadecimal digit",
            )
        })?;
        Ok(Self {
            username: fields[0].0.to_owned(),
            realm: fields[1].0.to_owned(),
            salt: fields[2].0.to_owned(),
            timestamp: parse::decode_hex_field::<36>(timestamp, tail_offset, "timestamp")?,
            checksum: parse::decode_hex_field::<16>(checksum, tail_offset + 72, "checksum")?,
        })
    }
}

impl Render for Krb5pa23 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}${}${}${}{}",
            self.username,
            self.realm,
            self.salt,
            crate::format::hex(self.timestamp),
            crate::format::hex(self.checksum)
        )
    }
}
