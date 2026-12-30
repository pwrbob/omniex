//! FreeBSD GELI metadata extraction.

use byteorder::{ByteOrder, LittleEndian};
use pgp::crypto::hash::HashAlgorithm;

use super::container::Container;
use super::partitions::partitions;
use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, Probe, ReadAt};
use crate::types::Geli;
use crate::{HashType, HashValue};

pub struct GeliExtractor;

const MAGIC: &[u8] = b"GEOM::ELI";
const MAX_VERSION: u32 = 7;
/// geli(4) writes its metadata at the start of the provider's last sector,
/// so each sector size a provider may have is tried; a `geli backup` file
/// holds the one sector at its start.
const SECTOR_SIZES: [u64; 9] = [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072];
const SECTOR: usize = 512;
const SALT_LEN: usize = 64;
const MKEYS_LEN: usize = 2 * 192;

const CRYPTO_3DES_CBC: u16 = 2;
const CRYPTO_BLF_CBC: u16 = 3;
const CRYPTO_AES_CBC: u16 = 11;
const CRYPTO_NULL_CBC: u16 = 16;
const CRYPTO_CAMELLIA_CBC: u16 = 21;
const CRYPTO_AES_XTS: u16 = 22;

struct Metadata {
    version: u32,
    ealgo: u16,
    keylen: u16,
    aalgo: u16,
    keys: u8,
    iterations: i32,
    salt: [u8; SALT_LEN],
    mkeys: [u8; MKEYS_LEN],
}

fn md5(data: &[u8]) -> Result<Vec<u8>, ExtractError> {
    let mut hasher = HashAlgorithm::MD5
        .new_hasher()
        .map_err(|error| ExtractError::Invalid(format!("cannot create MD5: {error}")))?;
    hasher.update(data);
    Ok(hasher.finish())
}

/// Decodes one candidate sector, giving `None` when the magic is absent.
fn decode(sector: &[u8]) -> Result<Option<Metadata>, ExtractError> {
    let name = sector.get(..16).unwrap_or_default();
    let name = name.split(|byte| *byte == 0).next().unwrap_or_default();
    if name != MAGIC {
        return Ok(None);
    }
    let version = LittleEndian::read_u32(&sector[16..20]);
    if version > MAX_VERSION {
        return Err(ExtractError::Unsupported(format!(
            "unsupported GELI metadata version {version}"
        )));
    }
    let ealgo = LittleEndian::read_u16(&sector[24..26]);
    let keylen = LittleEndian::read_u16(&sector[26..28]);
    // Version 0 has no md_aalgo, so every later field sits two bytes earlier.
    let (aalgo, base) = if version == 0 {
        (0, 28)
    } else {
        (LittleEndian::read_u16(&sector[28..30]), 30)
    };
    let keys_at = base + 8 + 4;
    let salt_at = keys_at + 1 + 4;
    let hash_at = salt_at + SALT_LEN + MKEYS_LEN;
    if md5(&sector[..hash_at])? != sector[hash_at..hash_at + 16] {
        return Err(ExtractError::Invalid(
            "GELI metadata MD5 does not match".to_owned(),
        ));
    }
    let mut salt = [0; SALT_LEN];
    salt.copy_from_slice(&sector[salt_at..salt_at + SALT_LEN]);
    let mut mkeys = [0; MKEYS_LEN];
    mkeys.copy_from_slice(&sector[salt_at + SALT_LEN..hash_at]);
    Ok(Some(Metadata {
        version,
        ealgo,
        keylen,
        aalgo,
        keys: sector[keys_at],
        iterations: LittleEndian::read_i32(&sector[keys_at + 1..salt_at]),
        salt,
        mkeys,
    }))
}

/// The metadata of every provider: the whole image, a backup file, and each
/// partition of a disk.
fn metadata(artifact: &Artifact) -> Result<Vec<Result<Metadata, ExtractError>>, ExtractError> {
    let source = Container::open(artifact)?;
    let mut ends = vec![(0, source.len())];
    ends.extend(partitions(&source));
    let mut offsets = vec![0];
    for (start, end) in ends {
        for sector in SECTOR_SIZES {
            if let Some(offset) = end.checked_sub(sector).filter(|offset| *offset >= start)
                && !offsets.contains(&offset)
            {
                offsets.push(offset);
            }
        }
    }
    Ok(offsets
        .into_iter()
        .filter_map(|offset| {
            let mut sector = [0; SECTOR];
            source.read_exact_at(offset, &mut sector).ok()?;
            decode(&sector).transpose()
        })
        .collect())
}

/// Refuses metadata no passphrase can open, as geli2hashcat does, and
/// returns the iteration count.
fn check(metadata: &Metadata) -> Result<u32, ExtractError> {
    let keylen = metadata.keylen;
    let valid_length = match metadata.ealgo {
        CRYPTO_AES_CBC | CRYPTO_CAMELLIA_CBC => matches!(keylen, 128 | 192 | 256),
        CRYPTO_AES_XTS => matches!(keylen, 128 | 256),
        CRYPTO_NULL_CBC => keylen <= 64 * 8,
        CRYPTO_3DES_CBC | CRYPTO_BLF_CBC => {
            return Err(ExtractError::Unsupported(
                "GELI provider uses a cipher geli(4) dropped in FreeBSD 13".to_owned(),
            ));
        }
        other => {
            return Err(ExtractError::Unsupported(format!(
                "unsupported GELI encryption algorithm {other}"
            )));
        }
    };
    if !valid_length {
        return Err(ExtractError::Invalid(format!(
            "GELI key length {keylen} does not suit its cipher"
        )));
    }
    if metadata.keys & 0b11 == 0 {
        return Err(ExtractError::Unsupported(
            "GELI metadata holds no master key".to_owned(),
        ));
    }
    if metadata.iterations == -1 {
        return Err(ExtractError::Unsupported(
            "GELI provider opens with a keyfile only (initialized with -P)".to_owned(),
        ));
    }
    u32::try_from(metadata.iterations)
        .map_err(|_| ExtractError::Invalid("GELI iteration count is negative".to_owned()))
}

fn hash(metadata: Metadata) -> Result<Geli, ExtractError> {
    let iterations = check(&metadata)?;
    Ok(Geli {
        version: metadata.version,
        cipher: metadata.ealgo,
        key_length: metadata.keylen,
        authentication: metadata.aalgo,
        keys: metadata.keys,
        iterations,
        salt: metadata.salt,
        master_keys: metadata.mkeys,
    })
}

const NOT_FOUND: &str = "GELI metadata not found";

fn parse(artifact: &Artifact) -> Result<Vec<Geli>, ExtractError> {
    let mut hashes = Vec::new();
    let mut left_out = LeftOut::default();
    let mut only_error = None;
    let found = metadata(artifact)?;
    let single = found.len() == 1;
    for result in found {
        match result.and_then(hash) {
            Ok(hash) if !hashes.contains(&hash) => hashes.push(hash),
            Ok(_) => {}
            Err(error) => {
                left_out.add(format!("GELI providers that cannot be used: {error}"));
                only_error = Some(error);
            }
        }
    }
    if let Some(error) = only_error.filter(|_| single) {
        return Err(error);
    }
    left_out.report(artifact, !hashes.is_empty())?;
    if hashes.is_empty() {
        return Err(ExtractError::Unsupported(NOT_FOUND.to_owned()));
    }
    Ok(hashes)
}

impl Extractor for GeliExtractor {
    fn slug(&self) -> &'static str {
        Geli::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("GELI metadata"),
            Err(ExtractError::Unsupported(reason)) if reason != NOT_FOUND => {
                Probe::unsupported(reason)
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(parse(artifact)?
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
