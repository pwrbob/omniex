//! PKCS#12 bundles, rendered as
//! `$pkcs12$<digest>$<iterations>$<salt length>$<salt>$<length>$<data>$<mac>`
//! for hashcat and
//! `$pfxng$<digest>$<mac length>$<iterations>$<salt length>$<salt>$<data>$<mac>`
//! for John.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions, Tool,
};

/// MAC of a PKCS#12 (.pfx, .p12) bundle.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "PKCS#12",
    slug = "pkcs12",
    hashcat = [24430, 24440],
    john = ["pfx"],
    modes_fn = pkcs12_modes,
)]
pub struct Pkcs12 {
    /// Digest: 1 (SHA1), 224, 256, 384 or 512
    #[field(role = other, encoding = decimal)]
    pub digest_id: u16,

    /// Iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// Salt (at most 40 bytes)
    #[field(role = salt, encoding = hex)]
    pub salt: Vec<u8>,

    /// Authenticated data
    #[field(role = ciphertext, encoding = hex)]
    pub data: Vec<u8>,

    /// MAC
    #[field(role = digest, encoding = hex)]
    pub mac: Vec<u8>,
}

const HASHCAT_TAG: &str = "$pkcs12$";
const JOHN_TAG: &str = "$pfxng$";
const MAX_SALT: usize = 40;
const MAX_DATA: usize = 65_536;
const HASHCAT_MIN_SALT: usize = 8;
const HASHCAT_MIN_DATA: usize = 32;
const HASHCAT_MAX_ITERATIONS: u32 = 99_999_999;
const JOHN_MAX_SALT: usize = 20;
const JOHN_MAX_DATA: usize = 8192;

fn mac_length(digest_id: u16) -> Option<usize> {
    Some(match digest_id {
        1 => 20,
        224 => 28,
        256 => 32,
        384 => 48,
        512 => 64,
        _ => return None,
    })
}

pub fn pkcs12_modes(value: &Pkcs12) -> Vec<Mode> {
    let mut modes = Vec::new();
    if value.salt.len() >= HASHCAT_MIN_SALT
        && value.data.len() >= HASHCAT_MIN_DATA
        && value.iterations <= HASHCAT_MAX_ITERATIONS
    {
        match value.digest_id {
            1 => modes.push(Mode::Hashcat(24430)),
            256 => modes.push(Mode::Hashcat(24440)),
            _ => {}
        }
    }
    if value.salt.len() <= JOHN_MAX_SALT
        && value.data.len() <= JOHN_MAX_DATA
        && value.iterations <= i32::MAX as u32
    {
        modes.extend(Pkcs12::DESCRIPTOR.john_modes());
    }
    modes
}

impl Pkcs12 {
    /// Whether the MAC suits the digest and the salt and data fit a line.
    pub fn is_valid(&self) -> bool {
        mac_length(self.digest_id) == Some(self.mac.len())
            && self.iterations > 0
            && self.salt.len() <= MAX_SALT
            && self.data.len() <= MAX_DATA
    }
}

impl Parse for Pkcs12 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let john = input.starts_with(JOHN_TAG);
        let tag = if john { JOHN_TAG } else { HASHCAT_TAG };
        let mut fields = FieldReader::new(input, tag, '$')?;
        let digest_id = fields.decimal("digest")?;
        let mac_length = mac_length(digest_id).ok_or_else(|| {
            fields.error(
                ParseErrorKind::InvalidCharacter,
                "digest must be 1, 224, 256, 384 or 512",
            )
        })?;
        if john {
            fields.expect(&mac_length.to_string(), "MAC length")?;
        }
        let iterations = fields.iterations()?;
        let salt = fields.sized_hex("salt", MAX_SALT)?;
        let data = if john {
            fields.hex("data", MAX_DATA)?
        } else {
            fields.sized_hex("data", MAX_DATA)?
        };
        let mac = fields.hex_of_length("MAC", mac_length, mac_length)?;
        fields.finish()?;
        Ok(Self {
            digest_id,
            iterations,
            salt,
            data,
            mac,
        })
    }
}

impl Render for Pkcs12 {
    fn render_value(&self, opts: &RenderOptions) -> String {
        let salt = format!("{}${}", self.salt.len(), crate::format::hex(&self.salt));
        let data = crate::format::hex(&self.data);
        let mac = crate::format::hex(&self.mac);
        match opts.tool {
            Tool::John => format!(
                "{JOHN_TAG}{}${}${}${salt}${data}${mac}",
                self.digest_id,
                self.mac.len(),
                self.iterations
            ),
            _ => format!(
                "{HASHCAT_TAG}{}${}${salt}${}${data}${mac}",
                self.digest_id,
                self.iterations,
                self.data.len()
            ),
        }
    }
}
