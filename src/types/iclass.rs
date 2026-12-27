//! iClass reader authentications, rendered as
//! `$iclass$<serial>$<challenge>$<MAC>`, followed by `$<challenge>$<MAC>` when
//! a second exchange is known.

use crate::parse::FieldReader;
use crate::{HashType, Mode, Parse, ParseError, ParseOptions, Render, RenderOptions};

/// HID iClass reader authentication, observed once or twice.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "iClass",
    slug = "iclass",
    hashcat = [36900, 36901],
    modes_fn = iclass_modes,
)]
pub struct Iclass {
    /// Attack: 0 (standard key) or 1 (legacy, partial diversified key)
    #[field(role = other, encoding = decimal)]
    pub legacy: u8,

    /// Card serial number, or known part of the key
    #[field(role = salt, encoding = hex)]
    pub serial: [u8; 8],

    /// Card and reader challenge of the first exchange
    #[field(role = salt, encoding = hex)]
    pub challenge: [u8; 12],

    /// MAC of the first exchange
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 4],

    /// Card and reader challenge of the second exchange (if known)
    #[field(role = salt, encoding = hex)]
    pub second_challenge: Option<[u8; 12]>,

    /// MAC of the second exchange (if known)
    #[field(role = digest, encoding = hex)]
    pub second_mac: Option<[u8; 4]>,
}

const TAG: &str = "$iclass$";
const LEGACY_TAG: &str = "$iclass_leg$";

fn iclass_modes(value: &Iclass) -> Vec<Mode> {
    vec![match value.legacy {
        0 => Mode::Hashcat(36900),
        _ => Mode::Hashcat(36901),
    }]
}

impl Parse for Iclass {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let legacy = input.starts_with(LEGACY_TAG);
        let tag = if legacy { LEGACY_TAG } else { TAG };
        let mut fields = FieldReader::new(input, tag, '$')?;
        let mut value = Self {
            legacy: u8::from(legacy),
            serial: fields.hex_array("serial number")?,
            challenge: fields.hex_array("challenge")?,
            mac: fields.hex_array("MAC")?,
            second_challenge: None,
            second_mac: None,
        };
        if !fields.is_done() {
            value.second_challenge = Some(fields.hex_array("second challenge")?);
            value.second_mac = Some(fields.hex_array("second MAC")?);
        }
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Iclass {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let mut line = format!(
            "{}{}${}${}",
            if self.legacy == 0 { TAG } else { LEGACY_TAG },
            crate::format::hex(self.serial),
            crate::format::hex(self.challenge),
            crate::format::hex(self.mac)
        );
        if let (Some(challenge), Some(mac)) = (self.second_challenge, self.second_mac) {
            line.push_str(&format!(
                "${}${}",
                crate::format::hex(challenge),
                crate::format::hex(mac)
            ));
        }
        line
    }
}
