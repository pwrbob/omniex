//! KeePass databases (KDB and KDBX 2 or 3), rendered as a `$keepass$` field sequence.

use crate::parse::FieldReader;
use crate::{
    HashType, Mode, Parse, ParseError, ParseErrorKind, ParseOptions, Render, RenderOptions,
};

/// KeePass 1 or KDBX 2 and 3 database.
#[derive(Debug, Clone, PartialEq, Eq, HashType)]
#[hash(
    name = "KeePass (KDBX v2/v3)",
    slug = "keepass",
    hashcat = [13400, 29700],
    john = ["KeePass"],
    modes_fn = keepass_modes,
)]
pub struct Keepass {
    /// Database version (1 or 2)
    #[field(role = other, encoding = decimal)]
    pub version: u8,

    /// AES key derivation rounds
    #[field(role = iterations, encoding = decimal)]
    pub rounds: u64,

    /// Cipher: 0 (AES), 1 (Twofish) or 2 (ChaCha20)
    #[field(role = other, encoding = decimal)]
    pub algorithm: u8,

    /// Master seed (16 bytes in version 1, 32 in version 2)
    #[field(role = salt, encoding = hex)]
    pub master_seed: Vec<u8>,

    /// 32-byte transform seed
    #[field(role = salt, encoding = hex)]
    pub transform_seed: [u8; 32],

    /// IV (16 bytes, or 12 for ChaCha20)
    #[field(role = iv, encoding = hex)]
    pub iv: Vec<u8>,

    /// SHA256 of the contents (version 1) or expected first bytes (version 2)
    #[field(role = digest, encoding = hex)]
    pub check: [u8; 32],

    /// Encrypted contents (version 1) or their first 32 bytes (version 2)
    #[field(role = ciphertext, encoding = hex)]
    pub contents: Vec<u8>,

    /// Key file digest (if one is used)
    #[field(role = key, encoding = hex)]
    pub key_file: Option<[u8; 32]>,
}

const TAG: &str = "$keepass$*";
/// John's limit on the contents of a version 1 database.
pub(crate) const MAX_CONTENTS: usize = 0x1000_0000;
/// hashcat reads lines shorter than 16 MiB, which leaves this much for the
/// contents next to the other fields.
const HASHCAT_MAX_CONTENTS: usize = 0x7f_ff00;
const HASHCAT_MAX_ROUNDS: u64 = 9_999_999_999;

fn keepass_modes(value: &Keepass) -> Vec<Mode> {
    let mut modes = Vec::new();
    let supported = match value.version {
        1 => {
            // hashcat finds a key file by its position at the end of the line
            // and takes `1*32*<contents>` for one.
            let ambiguous = value.contents.len() == 32 && value.key_file.is_none();
            value.contents.len().is_multiple_of(16)
                && value.contents.len() <= HASHCAT_MAX_CONTENTS
                && !ambiguous
        }
        _ => value.algorithm == 0,
    };
    if supported && value.iv.len() == 16 && value.rounds <= HASHCAT_MAX_ROUNDS {
        modes.push(Mode::Hashcat(13400));
        modes.push(Mode::Hashcat(29700));
    }
    if !matches!((value.version, value.algorithm), (1, 2) | (2, 1)) {
        modes.extend(Keepass::DESCRIPTOR.john_modes());
    }
    modes
}

/// Reads the `1*64*<digest>` that follows when a key file is used.
pub(super) fn key_file(fields: &mut FieldReader) -> Result<Option<[u8; 32]>, ParseError> {
    if fields.is_done() {
        return Ok(None);
    }
    fields.expect("1", "key file flag")?;
    fields.expect("64", "key file digest length")?;
    fields.hex_array("key file digest").map(Some)
}

/// Writes the fields `key_file` reads.
pub(super) fn render_key_file(digest: Option<[u8; 32]>) -> String {
    digest.map_or_else(String::new, |digest| {
        format!("*1*64*{}", crate::format::hex(digest))
    })
}

impl Parse for Keepass {
    fn parse(input: &str, _opts: &ParseOptions) -> Result<Self, ParseError> {
        let mut fields = FieldReader::new(input, TAG, '*')?;
        let version = fields.decimal("version")?;
        if !matches!(version, 1 | 2) {
            return Err(fields.error(
                ParseErrorKind::InvalidCharacter,
                "this type supports KeePass versions 1 and 2",
            ));
        }
        let rounds = fields.decimal("rounds")?;
        let algorithm = fields.decimal("algorithm")?;
        let seed_len = if version == 1 { 16 } else { 32 };
        let master_seed = fields.hex_of_length("master seed", seed_len, seed_len)?;
        let transform_seed = fields.hex_array("transform seed")?;
        let iv = fields.hex("IV", 16)?;
        if !matches!(iv.len(), 12 | 16) {
            return Err(fields.error(ParseErrorKind::InvalidLength, "IV must be 12 or 16 bytes"));
        }
        let check = fields.hex_array("contents check")?;
        let contents = if version == 1 {
            fields.expect("1", "inline flag")?;
            let contents = fields.sized_hex("contents", MAX_CONTENTS)?;
            if contents.is_empty() {
                return Err(fields.error(ParseErrorKind::InvalidLength, "contents are empty"));
            }
            contents
        } else {
            fields.hex_of_length("contents", 32, 32)?
        };
        let key_file = key_file(&mut fields)?;
        fields.finish()?;
        Ok(Self {
            version,
            rounds,
            algorithm,
            master_seed,
            transform_seed,
            iv,
            check,
            contents,
            key_file,
        })
    }
}

impl Render for Keepass {
    fn render_value(&self, _opts: &RenderOptions) -> String {
        let inline = match self.version {
            1 => format!("1*{}*", self.contents.len()),
            _ => String::new(),
        };
        format!(
            "{TAG}{}*{}*{}*{}*{}*{}*{}*{inline}{}{}",
            self.version,
            self.rounds,
            self.algorithm,
            crate::format::hex(&self.master_seed),
            crate::format::hex(self.transform_seed),
            crate::format::hex(&self.iv),
            crate::format::hex(self.check),
            crate::format::hex(&self.contents),
            render_key_file(self.key_file)
        )
    }
}
