//! Electrum wallets, rendered as `$electrum$<version>*<IV>*<data>` for encrypted
//! seeds and `$electrum$<version>*<ephemeral key>*<data>*<MAC>` for whole files.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// Electrum wallet.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "Electrum Wallet",
    slug = "electrum",
    hashcat = [16600, 21700, 21800],
    john = ["electrum", "electrum-modern-opencl"],
    modes_fn = electrum_modes,
)]
pub struct Electrum {
    /// Version: 1 to 3 (encrypted seed), 4 or 5 (encrypted file)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// 16-byte IV (versions 1 to 3)
    #[field(role = iv, encoding = hex)]
    pub iv: Option<[u8; 16]>,

    /// Ephemeral public key (versions 4 and 5)
    #[field(role = key, encoding = hex)]
    pub ephemeral_key: Option<[u8; 33]>,

    /// First ciphertext block, or up to 16384 bytes of the file
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,

    /// HMAC-SHA256 of the file (versions 4 and 5)
    #[field(role = digest, encoding = hex)]
    pub mac: Option<[u8; 32]>,

    /// Kind of the encrypted master key, such as `xprv` or `yprv` (version 2, if known)
    #[field(role = other, encoding = ascii)]
    pub master_key: Option<String>,
}

const TAG: &str = "$electrum$";
const SEED_BLOCK: usize = 16;
const MAX_DATA: usize = 16_384;
const HASHCAT_MIN_FILE: usize = 64;
const HASHCAT_TRUNCATED_FILE: usize = 1024;

/// The master keys each tool recognizes when it decrypts one.
const HASHCAT_MASTER_KEYS: [&str; 5] = ["xprv", "yprv", "zprv", "Yprv", "Zprv"];
const JOHN_MASTER_KEYS: [&str; 2] = ["xprv", "zprv"];

impl Electrum {
    fn knows_master_key(&self, kinds: &[&str]) -> bool {
        self.master_key
            .as_deref()
            .is_none_or(|kind| kinds.contains(&kind))
    }
}

fn electrum_modes(value: &Electrum) -> Vec<Mode> {
    let length = value.data.len();
    let mut modes = Vec::new();
    match value.version {
        2 if !value.knows_master_key(&HASHCAT_MASTER_KEYS) => return modes,
        1..=3 => modes.push(Mode::Hashcat(16600)),
        4 if length >= HASHCAT_MIN_FILE => modes.push(Mode::Hashcat(21700)),
        5 if length == HASHCAT_TRUNCATED_FILE => modes.push(Mode::Hashcat(21800)),
        _ => {}
    }
    if value.knows_master_key(&JOHN_MASTER_KEYS) {
        modes.push(Mode::John("electrum"));
    }
    if value.version >= 4 {
        modes.push(Mode::John("electrum-modern-opencl"));
    }
    modes
}

impl Parse for Electrum {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let version = fields.decimal("version")?;
        let value = match version {
            1..=3 => Self {
                version,
                iv: Some(fields.hex_array("IV")?),
                ephemeral_key: None,
                data: fields.hex_of_length("data", SEED_BLOCK, SEED_BLOCK)?,
                mac: None,
                master_key: None,
            },
            4 | 5 => {
                let ephemeral_key: [u8; 33] = fields.hex_array("ephemeral key")?;
                if !matches!(ephemeral_key[0], 2 | 3) {
                    return Err(fields.error(
                        ParseErrorKind::InvalidCharacter,
                        "ephemeral key must be a compressed public key",
                    ));
                }
                Self {
                    version,
                    iv: None,
                    ephemeral_key: Some(ephemeral_key),
                    data: fields.hex("data", MAX_DATA)?,
                    mac: Some(fields.hex_array("MAC")?),
                    master_key: None,
                }
            }
            _ => {
                return Err(fields.error(
                    ParseErrorKind::InvalidCharacter,
                    "Electrum versions are 1 to 5",
                ));
            }
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Electrum {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let data = crate::format::hex(&self.data);
        match (self.ephemeral_key, self.mac) {
            (Some(key), Some(mac)) => format!(
                "{TAG}{}*{}*{data}*{}",
                self.version,
                crate::format::hex(key),
                crate::format::hex(mac)
            ),
            _ => format!(
                "{TAG}{}*{}*{data}",
                self.version,
                crate::format::hex(self.iv.unwrap_or_default())
            ),
        }
    }
}
