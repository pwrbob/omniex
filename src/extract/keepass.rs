//! KeePass KDBX v2 and v3 database extraction.

use sha2::{Digest, Sha256};

use super::{Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe};
use crate::types::KEEPASS_MAX_CONTENTS;
use crate::types::Keepass;
use crate::{HashType, HashValue};

const SIGNATURE_PRIMARY: u32 = 0x9AA2_D903;
const SIGNATURE_SECONDARY: u32 = 0xB54B_FB67;
const SIGNATURE_SECONDARY_PRE: u32 = 0xB54B_FB66;
const SIGNATURE_LEGACY: u32 = 0xB54B_FB65;
const VERSION_4: u32 = 0x0004_0000;

const FIELD_CIPHER: u8 = 2;
const FIELD_MASTER_SEED: u8 = 4;
const FIELD_TRANSFORM_SEED: u8 = 5;
const FIELD_TRANSFORM_ROUNDS: u8 = 6;
const FIELD_IV: u8 = 7;
const FIELD_STREAM_START: u8 = 9;

pub struct KeepassExtractor;

struct Cursor<'a> {
    source: &'a dyn super::ReadAt,
    offset: u64,
    len: u64,
}

impl<'a> Cursor<'a> {
    fn new(source: &'a dyn super::ReadAt) -> Self {
        Self {
            source,
            offset: 0,
            len: source.len(),
        }
    }

    fn bytes(&mut self, count: usize) -> Result<Vec<u8>, ExtractError> {
        let data = self
            .source
            .read_vec(self.offset, count as u64)
            .map_err(|error| ExtractError::Invalid(format!("truncated KeePass header: {error}")))?;
        self.offset += count as u64;
        Ok(data)
    }

    fn u8(&mut self) -> Result<u8, ExtractError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ExtractError> {
        let data = self.bytes(2)?;
        Ok(u16::from_le_bytes([data[0], data[1]]))
    }

    fn u32(&mut self) -> Result<u32, ExtractError> {
        let data = self.bytes(4)?;
        Ok(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
    }

    fn remaining(&self) -> u64 {
        self.len.saturating_sub(self.offset)
    }
}

fn algorithm(cipher: &[u8]) -> Result<u8, ExtractError> {
    match cipher.get(..4) {
        Some([0x31, 0xc1, 0xf2, 0xe6]) => Ok(0),
        Some([0xad, 0x68, 0xf2, 0x9f]) => Err(ExtractError::Unsupported(
            "neither hashcat nor John reads KeePass 2.x databases encrypted with Twofish"
                .to_owned(),
        )),
        Some([0xd6, 0x03, 0x8a, 0x2b]) => Ok(2),
        _ => Err(ExtractError::Unsupported(
            "unsupported KeePass cipher".to_owned(),
        )),
    }
}

fn rounds(data: &[u8]) -> u64 {
    let mut value = 0;
    for (shift, byte) in data.iter().take(8).enumerate() {
        value |= u64::from(*byte) << (8 * shift);
    }
    value
}

fn required(field: Option<Vec<u8>>, name: &str) -> Result<Vec<u8>, ExtractError> {
    field.ok_or_else(|| ExtractError::Invalid(format!("missing KeePass {name}")))
}

fn expect_len(field: &[u8], len: usize, name: &str) -> Result<(), ExtractError> {
    if field.len() == len {
        Ok(())
    } else {
        Err(ExtractError::Invalid(format!(
            "KeePass {name} is {} bytes, expected {len}",
            field.len()
        )))
    }
}

/// Derives the 32-byte key KeePass takes from a key file.
///
/// KeePass 2.x reads an XML key file first; both 1.x and 2.x then use a
/// 32-byte file as the key, a 64-byte file as hex when it decodes, and the
/// SHA-256 of anything else.
pub(super) fn keyfile_key(data: &[u8], xml: bool) -> Result<[u8; 32], ExtractError> {
    if xml && let Some(key) = xml_keyfile_key(data)? {
        return Ok(key);
    }
    if let Ok(key) = <[u8; 32]>::try_from(data) {
        return Ok(key);
    }
    if data.len() == 64
        && data.iter().all(u8::is_ascii_hexdigit)
        && let Ok(key) =
            crate::parse::decode_hex_array::<32>(std::str::from_utf8(data).unwrap_or_default(), 0)
    {
        return Ok(key);
    }
    Ok(Sha256::digest(data).into())
}

fn xml_child<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    node.children().find(|child| child.has_tag_name(name))
}

fn xml_keyfile_key(data: &[u8]) -> Result<Option<[u8; 32]>, ExtractError> {
    let Ok(text) = std::str::from_utf8(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data)) else {
        return Ok(None);
    };
    let Ok(document) = roxmltree::Document::parse(text) else {
        return Ok(None);
    };
    let root = document.root_element();
    if !root.has_tag_name("KeyFile") {
        return Ok(None);
    }
    let broken =
        |reason: &str| ExtractError::Invalid(format!("broken KeePass XML key file: {reason}"));
    let version = xml_child(root, "Meta")
        .and_then(|meta| xml_child(meta, "Version"))
        .and_then(|version| version.text())
        .map(str::trim)
        .ok_or_else(|| broken("missing version"))?;
    let data = xml_child(root, "Key")
        .and_then(|key| xml_child(key, "Data"))
        .ok_or_else(|| broken("missing key data"))?;
    let value: String = data
        .text()
        .unwrap_or_default()
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    let key: [u8; 32] = match version.split('.').next() {
        Some("1") => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(&value)
                .ok()
                .and_then(|key| key.try_into().ok())
                .ok_or_else(|| broken("key data is not 32 bytes of Base64"))?
        }
        Some("2") => {
            let key = crate::parse::decode_hex_array::<32>(&value, 0)
                .map_err(|_| broken("key data is not 32 bytes of hex"))?;
            if let Some(hash) = data.attribute("Hash") {
                let expected = crate::format::hex(&Sha256::digest(key)[..4]);
                if !hash.trim().eq_ignore_ascii_case(&expected) {
                    return Err(broken("key data does not match its hash"));
                }
            }
            key
        }
        _ => return Err(broken("unsupported version")),
    };
    Ok(Some(key))
}

/// Renders the `*1*64*<key>` suffix when a key file accompanies the database.
/// Digest of the key file, if one is attached.
pub(super) fn key_file(artifact: &Artifact, xml: bool) -> Result<Option<[u8; 32]>, ExtractError> {
    let Some(source) = artifact.member("keyfile") else {
        return Ok(None);
    };
    let data = source
        .read_all()
        .map_err(|error| ExtractError::Invalid(format!("cannot read KeePass keyfile: {error}")))?;
    array(&keyfile_key(&data, xml)?, "key file digest").map(Some)
}

pub(super) fn array(bytes: &[u8], name: &str) -> Result<[u8; 32], ExtractError> {
    bytes
        .try_into()
        .map_err(|_| ExtractError::Invalid(format!("KeePass {name} is not 32 bytes")))
}

fn parse_kdb(cursor: &mut Cursor<'_>, artifact: &Artifact) -> Result<Keepass, ExtractError> {
    let flags = cursor.u32()?;
    let version = cursor.u32()?;
    if version & 0xffff_0000 != 0x0003_0000 {
        return Err(ExtractError::Unsupported(
            "unsupported KeePass 1.x version".to_owned(),
        ));
    }
    let seed = cursor.bytes(16)?;
    let iv = cursor.bytes(16)?;
    let _groups = cursor.u32()?;
    let _entries = cursor.u32()?;
    let contents = cursor.bytes(32)?;
    let transform_seed = cursor.bytes(32)?;
    let rounds = u64::from(cursor.u32()?);
    let algorithm = if flags & 2 != 0 {
        0
    } else if flags & 8 != 0 {
        1
    } else {
        return Err(ExtractError::Unsupported(
            "unsupported KeePass 1.x cipher".to_owned(),
        ));
    };
    let remaining = usize::try_from(cursor.remaining())
        .map_err(|_| ExtractError::Invalid("KeePass 1.x database is too large".to_owned()))?;
    if remaining == 0 || !remaining.is_multiple_of(16) {
        return Err(ExtractError::Invalid(
            "KeePass 1.x encrypted content is not a whole number of cipher blocks".to_owned(),
        ));
    }
    if remaining > KEEPASS_MAX_CONTENTS {
        return Err(ExtractError::Unsupported(
            "KeePass 1.x database is over the 256 MiB John reads".to_owned(),
        ));
    }
    let data = cursor.bytes(remaining)?;
    Ok(Keepass {
        version: 1,
        rounds,
        algorithm,
        master_seed: seed,
        transform_seed: array(&transform_seed, "transform seed")?,
        iv,
        check: array(&contents, "contents hash")?,
        contents: data,
        key_file: key_file(artifact, false)?,
    })
}

fn parse(artifact: &Artifact) -> Result<Keepass, ExtractError> {
    let mut cursor = Cursor::new(artifact.primary());
    if cursor.remaining() < 12 {
        return Err(ExtractError::Invalid(
            "KeePass database is truncated".to_owned(),
        ));
    }
    if cursor.u32()? != SIGNATURE_PRIMARY {
        return Err(ExtractError::Unsupported(
            "missing KeePass signature".to_owned(),
        ));
    }
    let signature = cursor.u32()?;
    if signature == SIGNATURE_LEGACY {
        return parse_kdb(&mut cursor, artifact);
    }
    if signature != SIGNATURE_SECONDARY && signature != SIGNATURE_SECONDARY_PRE {
        return Err(ExtractError::Unsupported(
            "missing KeePass signature".to_owned(),
        ));
    }
    let version = cursor.u32()?;
    if version & 0xffff_0000 >= VERSION_4 {
        return Err(ExtractError::Unsupported(
            "KeePass KDBX v4 database".to_owned(),
        ));
    }

    let mut cipher = None;
    let mut master_seed = None;
    let mut transform_seed = None;
    let mut transform_rounds = None;
    let mut iv = None;
    let mut stream_start = None;

    loop {
        let id = cursor.u8()?;
        let size = usize::from(cursor.u16()?);
        if id == 0 {
            if size == 0 {
                break;
            }
            let data = cursor.bytes(size)?;
            if data != b"\r\n\r\n" {
                return Err(ExtractError::Invalid(
                    "invalid KeePass end-of-header field".to_owned(),
                ));
            }
            break;
        }
        if size == 0 {
            return Err(ExtractError::Invalid(
                "zero-length KeePass header field".to_owned(),
            ));
        }
        let data = cursor.bytes(size)?;
        match id {
            FIELD_CIPHER => cipher = Some(data),
            FIELD_MASTER_SEED => master_seed = Some(data),
            FIELD_TRANSFORM_SEED => transform_seed = Some(data),
            FIELD_TRANSFORM_ROUNDS => transform_rounds = Some(data),
            FIELD_IV => iv = Some(data),
            FIELD_STREAM_START => stream_start = Some(data),
            _ => {}
        }
    }

    let algorithm = algorithm(&required(cipher, "cipher")?)?;
    let master_seed = required(master_seed, "master seed")?;
    let transform_seed = required(transform_seed, "transform seed")?;
    let transform_rounds = required(transform_rounds, "transform rounds")?;
    let iv = required(iv, "initialization vector")?;
    let stream_start = required(stream_start, "stream start bytes")?;
    if transform_rounds.is_empty() {
        return Err(ExtractError::Invalid(
            "KeePass transform rounds are empty".to_owned(),
        ));
    }
    let round_count = rounds(&transform_rounds);
    if round_count == 0 {
        return Err(ExtractError::Invalid(
            "KeePass transform rounds cannot be zero".to_owned(),
        ));
    }

    expect_len(&master_seed, 32, "master seed")?;
    expect_len(&transform_seed, 32, "transform seed")?;
    expect_len(&stream_start, 32, "stream start bytes")?;
    let iv_len = if algorithm == 2 { 12 } else { 16 };
    expect_len(&iv, iv_len, "initialization vector")?;

    let encrypted = cursor.bytes(32)?;

    Ok(Keepass {
        version: 2,
        rounds: round_count,
        algorithm,
        master_seed,
        transform_seed: array(&transform_seed, "transform seed")?,
        iv,
        check: array(&stream_start, "stream start bytes")?,
        contents: encrypted,
        key_file: key_file(artifact, true)?,
    })
}

const COMPANIONS: &[CompanionSpec] = &[CompanionSpec::optional(
    "keyfile",
    "key file used in addition to the password",
)];

impl Extractor for KeepassExtractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        COMPANIONS
    }

    fn slug(&self) -> &'static str {
        Keepass::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let mut signature = [0; 8];
        match artifact.primary().read_at(0, &mut signature) {
            Ok(8) => {}
            Ok(_) => return Probe::No,
            Err(error) => return Probe::maybe(format!("cannot read artifact: {error}")),
        }
        let primary = u32::from_le_bytes([signature[0], signature[1], signature[2], signature[3]]);
        let secondary =
            u32::from_le_bytes([signature[4], signature[5], signature[6], signature[7]]);
        if primary != SIGNATURE_PRIMARY
            || (secondary != SIGNATURE_SECONDARY
                && secondary != SIGNATURE_SECONDARY_PRE
                && secondary != SIGNATURE_LEGACY)
        {
            return Probe::No;
        }
        match parse(artifact) {
            Ok(_) => Probe::yes("KeePass KDBX v2/v3 header"),
            Err(ExtractError::Unsupported(_)) => Probe::No,
            Err(ExtractError::Invalid(reason)) => Probe::maybe(reason),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
