//! iTunes backup key bags, rendered as
//! `$itunes_backup$*<version>*<key>*<iterations>*<salt>*<iterations>*<salt>`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// iTunes backup key bag.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "iTunes backup",
    slug = "itunes-backup",
    hashcat = [14700, 14800],
    john = ["itunes-backup"],
    modes_fn = itunes_modes,
)]
pub struct ItunesBackup {
    /// Wrapped class key
    #[field(role = ciphertext, encoding = hex)]
    pub wrapped_key: [u8; 40],

    /// PBKDF2-HMAC-SHA1 iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// 20-byte salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 20],

    /// PBKDF2-HMAC-SHA256 iterations (iOS 10 and later)
    #[field(role = iterations, encoding = decimal)]
    pub second_iterations: Option<u32>,

    /// Salt of the PBKDF2-HMAC-SHA256 step (iOS 10 and later)
    #[field(role = salt, encoding = hex)]
    pub second_salt: Option<[u8; 20]>,
}

const TAG: &str = "$itunes_backup$*";
const HASHCAT_MAX_ITERATIONS: u32 = 999_999;
const HASHCAT_MAX_SECOND_ITERATIONS: u32 = 999_999_999;

fn itunes_modes(value: &ItunesBackup) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.iterations <= HASHCAT_MAX_ITERATIONS {
        match value.second_iterations {
            None => modes.push(Mode::Hashcat(14700)),
            Some(..=HASHCAT_MAX_SECOND_ITERATIONS) => modes.push(Mode::Hashcat(14800)),
            Some(_) => {}
        }
    }
    modes.extend(ItunesBackup::DESCRIPTOR.john_modes());
    modes
}

impl Parse for ItunesBackup {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let version = fields.decimal::<u8>("version")?;
        if !matches!(version, 9 | 10) {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "iTunes backup versions are 9 or 10",
            ));
        }
        let mut value = Self {
            wrapped_key: fields.hex_array("wrapped key")?,
            iterations: fields.iterations()?,
            salt: fields.hex_array("salt")?,
            second_iterations: None,
            second_salt: None,
        };
        if version == 10 {
            value.second_iterations = Some(fields.iterations()?);
            value.second_salt = Some(fields.hex_array("second salt")?);
        } else {
            fields.expect("", "second iteration count")?;
            fields.expect("", "second salt")?;
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for ItunesBackup {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let wrapped_key = crate::format::hex(self.wrapped_key);
        let salt = crate::format::hex(self.salt);
        let (version, second) = match (self.second_iterations, self.second_salt) {
            (Some(iterations), Some(salt)) => {
                (10, format!("{iterations}*{}", crate::format::hex(salt)))
            }
            _ => (9, "*".to_owned()),
        };
        format!(
            "{TAG}{version}*{wrapped_key}*{}*{salt}*{second}",
            self.iterations
        )
    }
}
