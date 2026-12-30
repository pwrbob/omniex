//! Java KeyStore container password extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::{KEYSTORE_MAX_DATA, KEYSTORE_TARGET_KEY, KEYSTORE_TARGET_STORE, Keystore};
use crate::{HashType, HashValue};

const JKS_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Most bytes the copies of a keystore in the hashes of its keys may have.
/// Every hash must hold the whole keystore.
const MAX_OUTPUT: usize = 16 * 1024 * 1024;
const JKS_MAGIC: u32 = 0xfeed_feed;
const JCEKS_MAGIC: u32 = 0xcece_cece;

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ExtractError> {
        let end = self
            .pos
            .checked_add(length)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| ExtractError::Invalid("truncated keystore field".to_owned()))?;
        let bytes = &self.data[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    fn u32(&mut self) -> Result<u32, ExtractError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes(
            bytes.try_into().expect("fixed keystore integer width"),
        ))
    }

    fn utf(&mut self) -> Result<(), ExtractError> {
        let length = {
            let bytes = self.take(2)?;
            usize::from(u16::from_be_bytes(
                bytes.try_into().expect("fixed keystore string width"),
            ))
        };
        self.take(length)?;
        Ok(())
    }

    fn field(&mut self) -> Result<&'a [u8], ExtractError> {
        let length = usize::try_from(self.u32()?)
            .map_err(|_| ExtractError::Invalid("keystore field is too long".to_owned()))?;
        self.take(length)
    }
}

fn values(artifact: &Artifact) -> Result<Vec<Keystore>, ExtractError> {
    if artifact.primary().len() > JKS_MAX_BYTES {
        return Err(ExtractError::Unsupported(format!(
            "{} is larger than the keystore limit",
            artifact.label()
        )));
    }
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;
    if data.len() < 12 {
        return Err(ExtractError::Unsupported("not a JKS keystore".to_owned()));
    }

    let mut reader = Reader::new(&data);
    let magic = reader.u32()?;
    if magic == JCEKS_MAGIC {
        return Err(ExtractError::Unsupported(
            "JCEKS keystore container MAC is not modeled".to_owned(),
        ));
    }
    if magic != JKS_MAGIC {
        return Err(ExtractError::Unsupported("not a JKS keystore".to_owned()));
    }
    let version = reader.u32()?;
    if version != 1 && version != 2 {
        return Err(ExtractError::Unsupported(format!(
            "unsupported JKS version {version}"
        )));
    }

    let count = reader.u32()?;
    let mut keys = Vec::new();
    for _ in 0..count {
        match reader.u32()? {
            1 => {
                reader.utf()?;
                reader.take(8)?;
                let protected_key = reader.field()?;
                keys.push(protected_key);
                let certificates = reader.u32()?;
                for _ in 0..certificates {
                    if version == 2 {
                        reader.utf()?;
                    }
                    reader.field()?;
                }
            }
            2 => {
                reader.utf()?;
                reader.take(8)?;
                if version == 2 {
                    reader.utf()?;
                }
                reader.field()?;
            }
            tag => {
                return Err(ExtractError::Invalid(format!(
                    "unrecognized keystore entry tag {tag}"
                )));
            }
        }
    }

    let body = data[..reader.pos].to_vec();
    let digest = reader
        .take(20)?
        .try_into()
        .map_err(|_| ExtractError::Invalid("truncated keystore MAC".to_owned()))?;
    if reader.pos != data.len() {
        return Err(ExtractError::Invalid(
            "trailing bytes after the keystore MAC".to_owned(),
        ));
    }
    if body.len() > KEYSTORE_MAX_DATA {
        return Err(ExtractError::Unsupported(format!(
            "the keystore is over {KEYSTORE_MAX_DATA} bytes"
        )));
    }

    // The store-integrity MAC is keyed by the store password alone, so a
    // keystore with only trusted certificates is still crackable.
    let store = Keystore {
        target: KEYSTORE_TARGET_STORE,
        data: body,
        digest,
        key: keys.first().map(|key| key.to_vec()),
    };
    let mut values = vec![store.clone()];
    let most = MAX_OUTPUT / (store.data.len() + 1);
    if keys.len() > most {
        artifact.note_skipped(format!(
            "{} of the private keys, since each hash repeats the keystore of {} bytes",
            keys.len() - most,
            store.data.len()
        ));
        keys.truncate(most);
    }
    for key in keys {
        values.push(Keystore {
            target: KEYSTORE_TARGET_KEY,
            key: Some(key.to_vec()),
            ..store.clone()
        });
    }
    Ok(values)
}

fn has_jceks_magic(artifact: &Artifact) -> bool {
    let mut magic = [0; 4];
    artifact.primary().read_exact_at(0, &mut magic).is_ok()
        && u32::from_be_bytes(magic) == JCEKS_MAGIC
}

pub struct KeystoreExtractor;

impl Extractor for KeystoreExtractor {
    fn slug(&self) -> &'static str {
        Keystore::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        if has_jceks_magic(artifact) {
            return Probe::maybe("JCEKS keystore container MAC is not modeled");
        }
        match values(artifact) {
            Ok(_) => Probe::yes("JKS keystore container structure"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(values(artifact)?
            .into_iter()
            .map(|value| Box::new(value) as Box<dyn HashValue>)
            .collect())
    }
}
