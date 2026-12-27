//! SolarWinds Orion hashes, rendered as `$solarwinds$0$<user>$<digest>` or
//! `$solarwinds$1$<salt>$<digest>`.

use crate::parse::{self, FieldReader};
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// SolarWinds Orion password hash.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "SolarWinds Orion",
    slug = "solarwinds",
    hashcat = [21500, 21501],
    john = ["solarwinds"],
    modes_fn = solarwinds_modes,
)]
pub struct Solarwinds {
    /// User name (version 0 only)
    #[field(role = salt, encoding = ascii)]
    pub username: Option<String>,

    /// 16-byte salt (version 1 only)
    #[field(role = salt, encoding = base64)]
    pub salt: Option<[u8; 16]>,

    /// 64-byte digest
    #[field(role = digest, encoding = base64)]
    pub digest: [u8; 64],
}

const TAG: &str = "$solarwinds$";
const MAX_USERNAME: usize = 256;
const JOHN_MAX_USERNAME: usize = 64;

fn solarwinds_modes(value: &Solarwinds) -> Vec<Mode> {
    let Some(username) = &value.username else {
        return vec![Mode::Hashcat(21501)];
    };
    let mut modes = vec![Mode::Hashcat(21500)];
    if username.len() <= JOHN_MAX_USERNAME {
        modes.extend(Solarwinds::DESCRIPTOR.john_modes());
    }
    modes
}

impl Parse for Solarwinds {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '$')?;
        let version = fields.decimal_max("version", 1)?;
        let text = fields.text("user name or salt")?;
        let (username, salt) = if version == 0 {
            parse::check_text_length(text, fields.offset(), MAX_USERNAME, "user name")?;
            (Some(text.to_owned()), None)
        } else {
            let salt = parse::decode_base64_field(text, fields.offset(), "salt")?;
            (None, Some(salt))
        };
        let digest = fields.text("digest")?;
        let digest = parse::decode_base64_field(digest, fields.offset(), "digest")?;
        fields.finish()?;
        Ok(Self {
            username,
            salt,
            digest,
        })
    }
}

impl Render for Solarwinds {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let digest = crate::format::base64(self.digest);
        match (&self.username, self.salt) {
            (Some(username), _) => format!("{TAG}0${username}${digest}"),
            (None, salt) => format!(
                "{TAG}1${}${digest}",
                crate::format::base64(salt.unwrap_or_default())
            ),
        }
    }
}
