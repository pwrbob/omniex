//! WinZip AES archives, rendered as
//! `$zip2$*0*<strength>*0*<salt>*<verifier>*<length>*<data>*<MAC>*$/zip2$`.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// WinZip AES archive entry.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "WinZip",
    slug = "winzip",
    hashcat = [13600],
    john = ["ZIP"],
    modes_fn = winzip_modes,
)]
pub struct WinZip {
    /// AES strength: 1 (128 bits), 2 (192) or 3 (256)
    #[field(role = other, encoding = decimal)]
    pub strength: u8,

    /// Salt (8, 12 or 16 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Password verification bytes
    #[field(role = other, encoding = hex)]
    pub verifier: [u8; 2],

    /// Encrypted entry
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,

    /// First 10 bytes of the HMAC-SHA1
    #[field(role = digest, encoding = hex)]
    pub mac: [u8; 10],
}

const TAG: &str = "$zip2$*";
const END: &str = "$/zip2$";
const HASHCAT_MAX_DATA: usize = 0x7f_ffff;

fn winzip_modes(value: &WinZip) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.data.len() <= HASHCAT_MAX_DATA {
        modes.push(Mode::Hashcat(13600));
    }
    modes.extend(WinZip::DESCRIPTOR.john_modes());
    modes
}

/// Parses a number of one to eight hexadecimal digits.
fn hex_number(text: &str) -> Option<u32> {
    let digits = (1..=8).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    digits.then(|| u32::from_str_radix(text, 16).ok()).flatten()
}

impl Parse for WinZip {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        fields.expect("0", "type")?;
        let strength: u8 = fields.decimal("AES strength")?;
        let salt_len = match strength {
            1 => 8,
            2 => 12,
            3 => 16,
            _ => {
                return Err(fields.error(
                    ParseErrorKind::InvalidCharacter,
                    "AES strength must be 1, 2 or 3",
                ));
            }
        };
        fields.decimal_max("file magic", 11)?;
        let salt = fields.hex_of_length("salt", salt_len, salt_len)?;
        let verifier = hex_number(fields.text("verifier")?)
            .and_then(|verifier| u16::try_from(verifier).ok())
            .ok_or_else(|| {
                fields.error(ParseErrorKind::InvalidHex, "verifier must be two bytes")
            })?;
        let length = hex_number(fields.text("data length")?)
            .and_then(|length| usize::try_from(length).ok())
            .ok_or_else(|| {
                fields.error(
                    ParseErrorKind::InvalidHex,
                    "data length must be hexadecimal",
                )
            })?;
        let value = Self {
            strength,
            salt,
            verifier: verifier.to_be_bytes(),
            data: fields.hex_of_length("data", length, usize::MAX)?,
            mac: fields.hex_array("MAC")?,
        };
        fields.expect(END, "end marker")?;
        fields.finish()?;
        Ok(value)
    }
}

impl Render for WinZip {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}0*{}*0*{}*{}*{:x}*{}*{}*{END}",
            self.strength,
            crate::format::hex(&self.salt),
            crate::format::hex(self.verifier),
            self.data.len(),
            crate::format::hex(&self.data),
            crate::format::hex(self.mac)
        )
    }
}
