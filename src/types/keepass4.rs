//! KeePass KDBX 4 databases, rendered as a `$keepass$*4*` field sequence.

use super::keepass::{key_file, render_key_file};
use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// KeePass KDBX 4 database.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "KeePass KDBX v4",
    slug = "keepass4",
    hashcat = [34300, 34301],
    john = ["KeePass"],
    modes_fn = keepass4_modes,
)]
pub struct Keepass4 {
    /// KDF iteration count
    #[field(role = iterations, encoding = decimal)]
    pub iterations: u32,

    /// First 4 bytes of the KDF UUID
    #[field(role = other, encoding = hex)]
    pub kdf_id: [u8; 4],

    /// Argon2 memory in bytes (0 for AES-KDF)
    #[field(role = other, encoding = decimal)]
    pub memory: u64,

    /// Argon2 version (0 for AES-KDF)
    #[field(role = other, encoding = decimal)]
    pub kdf_version: u32,

    /// Argon2 parallelism (0 for AES-KDF)
    #[field(role = other, encoding = decimal)]
    pub parallelism: u32,

    /// 32-byte master seed
    #[field(role = salt, encoding = hex)]
    pub master_seed: [u8; 32],

    /// 32-byte KDF salt
    #[field(role = salt, encoding = hex)]
    pub salt: [u8; 32],

    /// Database header
    #[field(role = other, encoding = hex)]
    pub header: Vec<u8>,

    /// HMAC-SHA256 of the header
    #[field(role = digest, encoding = hex)]
    pub digest: [u8; 32],

    /// Key file digest (if one is used)
    #[field(role = key, encoding = hex)]
    pub key_file: Option<[u8; 32]>,
}

const TAG: &str = "$keepass$*4*";
const MAX_HEADER: usize = 65_536;
/// Header sizes hashcat reads.
const HASHCAT_ARGON2_HEADER: usize = 253;
const HASHCAT_AES_HEADER: std::ops::RangeInclusive<usize> = 200..=256;
pub(crate) const KDF_AES: [u8; 4] = [0xc9, 0xd9, 0xf3, 0x9a];
pub(crate) const KDF_ARGON2D: [u8; 4] = [0xef, 0x63, 0x6d, 0xdf];
pub(crate) const KDF_ARGON2ID: [u8; 4] = [0x9e, 0x29, 0x8b, 0x19];

fn keepass4_modes(value: &Keepass4) -> Vec<Mode> {
    let mut modes = Vec::new();
    let length = value.header.len();
    if value.kdf_id == KDF_AES {
        if HASHCAT_AES_HEADER.contains(&length) {
            modes.push(Mode::Hashcat(34301));
        }
    } else if length == HASHCAT_ARGON2_HEADER {
        modes.push(Mode::Hashcat(34300));
    }
    modes.extend(Keepass4::DESCRIPTOR.john_modes());
    modes
}

impl Parse for Keepass4 {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let iterations = fields.iterations()?;
        let kdf_id = fields.hex_array("KDF UUID")?;
        if !matches!(kdf_id, KDF_AES | KDF_ARGON2D | KDF_ARGON2ID) {
            return Err(fields.error(ParseErrorKind::InvalidCharacter, "unknown KDF UUID"));
        }
        let value = Self {
            iterations,
            kdf_id,
            memory: fields.decimal("memory")?,
            kdf_version: fields.decimal("KDF version")?,
            parallelism: fields.decimal("parallelism")?,
            master_seed: fields.hex_array("master seed")?,
            salt: fields.hex_array("KDF salt")?,
            header: fields.hex("header", MAX_HEADER)?,
            digest: fields.hex_array("header HMAC")?,
            key_file: key_file(&mut fields)?,
        };
        fields.finish()?;
        Ok(value)
    }
}

impl Render for Keepass4 {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        format!(
            "{TAG}{}*{}*{}*{}*{}*{}*{}*{}*{}{}",
            self.iterations,
            crate::format::hex(self.kdf_id),
            self.memory,
            self.kdf_version,
            self.parallelism,
            crate::format::hex(self.master_seed),
            crate::format::hex(self.salt),
            crate::format::hex(&self.header),
            crate::format::hex(self.digest),
            render_key_file(self.key_file)
        )
    }
}
