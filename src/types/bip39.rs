//! BIP39 passphrases, rendered as `<mnemonic>:<target>:<derivation path>`.

use super::bitcoin_address;
use crate::parse::{self, FieldReader};
use crate::{HashType, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions};

/// BIP39 wallet whose mnemonic is known and passphrase is attacked.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "BIP39 Passphrase Recovery",
    slug = "bip39",
    hashcat = [36000],
)]
pub struct Bip39 {
    /// Mnemonic words (at most 1023 bytes)
    #[field(role = salt, encoding = ascii)]
    pub mnemonic: String,

    /// Bitcoin address, or first 16 bytes of the master key (hex)
    #[field(role = digest, encoding = ascii)]
    pub target: String,

    /// Derivation path (e.g. `m/49'/0'/0'/0/{0-9}`)
    #[field(role = other, encoding = ascii)]
    pub path: String,
}

const MAX_MNEMONIC: usize = 1023;
const MAX_PATH: usize = 63;
const MAX_DEPTH: usize = 16;
const MAX_DYNAMIC: usize = 4;
const MAX_LISTED: usize = 256;
const MAX_RANGE: u32 = 4096;
const MASTER_KEY_DIGITS: usize = 32;

fn index(text: &str) -> Option<u32> {
    let text = text.trim();
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
        .filter(|index| *index <= i32::MAX as u32)
}

/// Checks a path of plain, `{a,b}` and `{a-b}` steps, hardened with `'` or `h`.
fn valid_path(path: &str) -> bool {
    let Some(steps) = path.strip_prefix('m') else {
        return false;
    };
    if steps.is_empty() {
        return true;
    }
    let (mut depth, mut dynamic, mut listed) = (0, 0, 0);
    for step in steps.split('/').skip(1) {
        depth += 1;
        let step = step.strip_suffix(['\'', 'h', 'H']).unwrap_or(step);
        let Some(body) = step.strip_prefix('{') else {
            if step.contains(char::is_whitespace) || index(step).is_none() {
                return false;
            }
            continue;
        };
        dynamic += 1;
        let Some(body) = body.strip_suffix('}') else {
            return false;
        };
        let valid = match body.split_once('-') {
            Some((start, end)) => matches!(
                (index(start), index(end)),
                (Some(start), Some(end)) if start <= end && end - start < MAX_RANGE
            ),
            None => {
                listed += body.split(',').count();
                body.split(',').all(|item| index(item).is_some())
            }
        };
        if !valid {
            return false;
        }
    }
    steps.starts_with('/') && depth <= MAX_DEPTH && dynamic <= MAX_DYNAMIC && listed <= MAX_LISTED
}

impl Parse for Bip39 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, "", ':')?;
        let mnemonic = fields.text("mnemonic")?;
        if mnemonic.is_empty() {
            return Err(fields.error(ParseErrorKind::InvalidLength, "missing mnemonic"));
        }
        parse::check_text_length(mnemonic, fields.offset(), MAX_MNEMONIC, "mnemonic")?;
        let target = fields.text("target")?;
        let master_key = target.len() == MASTER_KEY_DIGITS
            && target.bytes().all(|byte| byte.is_ascii_hexdigit());
        if !master_key && bitcoin_address::kind(target, true).is_none() {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "target must be a Bitcoin address or 32 hexadecimal digits",
            ));
        }
        let path = fields.text("derivation path")?;
        parse::check_text_length(path, fields.offset(), MAX_PATH, "derivation path")?;
        if !valid_path(path) {
            return Err(fields.error(ParseErrorKind::InvalidCharacter, "invalid derivation path"));
        }
        fields.finish()?;
        Ok(Self {
            mnemonic: mnemonic.to_owned(),
            target: target.to_owned(),
            path: path.to_owned(),
        })
    }
}

impl Render for Bip39 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!("{}:{}:{}", self.mnemonic, self.target, self.path)
    }
}
