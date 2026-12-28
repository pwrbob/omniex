//! PDF encryption dictionaries, rendered as a `$pdf$` field sequence.

use crate::parse::{self, FieldReader};
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Password-protected PDF document.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "PDF",
    slug = "pdf",
    hashcat = [10400, 10410, 10420, 10500, 10510, 10600, 10700, 25400],
    john = ["PDF"],
    modes_fn = pdf_modes,
)]
pub struct Pdf {
    /// Encryption version (V)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// Security handler revision (R)
    #[field(role = other, encoding = decimal)]
    pub revision: u8,

    /// Key length in bits
    #[field(role = other, encoding = decimal)]
    pub key_length: u32,

    /// Permission flags (P)
    #[field(role = other, encoding = decimal)]
    pub permissions: i32,

    /// Whether metadata is encrypted (0 or 1)
    #[field(role = other, encoding = decimal)]
    pub encrypt_metadata: u8,

    /// First document ID (at most 128 bytes)
    #[field(role = salt, encoding = hex)]
    pub document_id: Vec<u8>,

    /// User password check value (U)
    #[field(role = digest, encoding = hex)]
    pub user_key: Vec<u8>,

    /// Owner password check value (O)
    #[field(role = salt, encoding = hex)]
    pub owner_key: Vec<u8>,

    /// File key for the owner (OE, version 5 only)
    #[field(role = ciphertext, encoding = hex)]
    pub owner_encryption: Option<Vec<u8>>,

    /// File key for the user (UE, version 5 only)
    #[field(role = ciphertext, encoding = hex)]
    pub user_encryption: Option<Vec<u8>>,

    /// Recovered 40-bit RC4 key (optional)
    #[field(role = key, encoding = hex)]
    pub rc4_key: Option<[u8; 5]>,

    /// Known user password, to attack the owner password (at most 32 bytes)
    #[field(role = other, encoding = ascii)]
    pub user_password: Option<String>,
}

const TAG: &str = "$pdf$";
const MAX_ID: usize = 128;
const MAX_KEY: usize = 128;
const HASHCAT_MIN_USER_KEY: usize = 40;
const MAX_USER_PASSWORD: usize = 32;
/// Longest permissions hashcat 25400 reads, in characters.
const HASHCAT_MAX_OWNER_PERMISSIONS: usize = 6;
/// Fields up to the owner key.
const COMMON_FIELDS: usize = 11;

/// Normalizes a permission value, which PDF writers store as a signed or as
/// an unsigned 32-bit number.
pub(crate) fn signed_permissions(value: i64) -> Option<i32> {
    i32::try_from(value)
        .ok()
        .or_else(|| u32::try_from(value).ok().map(|value| value as i32))
}

pub fn pdf_modes(value: &Pdf) -> Vec<Mode> {
    let id = value.document_id.len();
    let keys = value.user_key.len() == 32 && value.owner_key.len() == 32;
    let owner = matches!(id, 16 | 32)
        && value.permissions.to_string().len() <= HASHCAT_MAX_OWNER_PERMISSIONS;
    let hashcat: &[u32] = match (value.version, value.revision, value.key_length) {
        (1 | 2, 2, 40) if keys && id == 16 => match value.rc4_key {
            Some(_) => &[10420],
            None => &[10400, 10410],
        },
        _ if value.rc4_key.is_some() => &[],
        (1 | 2, 3, 40) | (4, 4, 40)
            if keys && matches!(id, 16 | 32) && value.user_password.is_none() =>
        {
            &[10510]
        }
        (2, 3, 128) | (4, 4, 128) if keys && value.user_password.is_some() => {
            if owner {
                &[25400]
            } else {
                &[]
            }
        }
        (2, 3, 128) | (4, 4, 128) if keys && owner => &[10500, 25400],
        (2, 3, 128) | (4, 4, 128) if keys && matches!(id, 0 | 16 | 32) => &[10500],
        (5, 5, 256) if value.user_key.len() >= HASHCAT_MIN_USER_KEY => &[10600],
        (5, 6, 256) if value.user_key.len() >= HASHCAT_MIN_USER_KEY => &[10700],
        _ => &[],
    };
    let mut modes: Vec<Mode> = hashcat.iter().copied().map(Mode::Hashcat).collect();
    if value.rc4_key.is_none() {
        modes.extend(Pdf::DESCRIPTOR.john_modes());
    }
    modes
}

/// Splits off the user password that may follow the owner key of revisions 3
/// and 4. It may itself contain separators.
fn split_user_password(input: &str) -> (&str, Option<&str>) {
    let revision = input.split('*').nth(1);
    match input.match_indices('*').nth(COMMON_FIELDS - 1) {
        Some((end, _)) if matches!(revision, Some("3" | "4")) => {
            (&input[..end], Some(&input[end + 1..]))
        }
        _ => (input, None),
    }
}

impl Parse for Pdf {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let (input, user_password) = split_user_password(input);
        if let Some(password) = user_password {
            let base = input.len() + 1;
            parse::check_text_length(password, base, MAX_USER_PASSWORD, "user password")?;
        }
        let (line, rc4_key) = match input.rsplit_once(':') {
            Some((line, key)) => (
                line,
                Some(parse::decode_hex_field(key, line.len() + 1, "RC4 key")?),
            ),
            None => (input, None),
        };
        let mut fields = FieldReader::new(line, TAG, '*')?;
        let version = fields.decimal("version")?;
        let revision = fields.decimal("revision")?;
        let key_length = fields.decimal_max("key length", 256)?;
        if key_length < 40 || !key_length.is_multiple_of(4) {
            return Err(fields.error(
                ParseErrorKind::InvalidLength,
                "key length must be 40 to 256 bits in whole 4-bit steps",
            ));
        }
        let permissions = fields
            .text("permissions")?
            .parse()
            .ok()
            .and_then(signed_permissions)
            .ok_or_else(|| fields.error(ParseErrorKind::InvalidCharacter, "invalid permissions"))?;
        let encrypt_metadata = fields.decimal_max("metadata flag", 1)? as u8;
        let mut value = Self {
            version,
            revision,
            key_length,
            permissions,
            encrypt_metadata,
            document_id: fields.sized_hex("document ID", MAX_ID)?,
            user_key: fields.sized_hex("user key", MAX_KEY)?,
            owner_key: fields.sized_hex("owner key", MAX_KEY)?,
            owner_encryption: None,
            user_encryption: None,
            rc4_key,
            user_password: user_password.map(str::to_owned),
        };
        if !fields.is_done() {
            value.user_encryption = Some(fields.sized_hex("user file key", MAX_KEY)?);
            value.owner_encryption = Some(fields.sized_hex("owner file key", MAX_KEY)?);
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Pdf {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let sized = |bytes: &[u8]| format!("*{}*{}", bytes.len(), crate::format::hex(bytes));
        let mut line = format!(
            "{TAG}{}*{}*{}*{}*{}{}{}{}",
            self.version,
            self.revision,
            self.key_length,
            self.permissions,
            self.encrypt_metadata,
            sized(&self.document_id),
            sized(&self.user_key),
            sized(&self.owner_key)
        );
        if let (Some(owner), Some(user)) = (&self.owner_encryption, &self.user_encryption) {
            line.push_str(&sized(user));
            line.push_str(&sized(owner));
        }
        if let Some(key) = self.rc4_key {
            line.push(':');
            line.push_str(&crate::format::hex(key));
        }
        if let Some(password) = &self.user_password {
            line.push('*');
            line.push_str(password);
        }
        line
    }
}

#[cfg(test)]
mod permissions_tests {
    use super::signed_permissions;

    #[test]
    fn permissions_are_canonicalized_to_signed_int32() {
        assert_eq!(signed_permissions(-4), Some(-4));
        assert_eq!(signed_permissions(4_294_967_292), Some(-4));
        assert_eq!(signed_permissions(0), Some(0));
        assert_eq!(signed_permissions(4_294_967_296), None);
        assert_eq!(signed_permissions(-2_147_483_649), None);
    }
}
