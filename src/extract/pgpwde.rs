//! PGP Whole Disk Encryption user-record extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::{PGPWDE_CIPHER_AES256, PGPWDE_S2K_TYPE, Pgpwde};
use crate::{HashType, HashValue};

pub struct PgpwdeExtractor;

const RECORD_SIZE: usize = 330;
const SIGNATURE: [u8; 8] = [0x00, 0x02, 0x00, 0x08, 0x00, 0x69, 0x44, 0x57];

/// The user records PGP WDE writes sit in the first sectors of the disk,
/// which is all pgpwde2john reads; the probe looks there.
const PROBE_WINDOW: u64 = 1 << 20;

fn records(source: &dyn ReadAt) -> Result<Vec<Pgpwde>, ExtractError> {
    let mut hashes = Vec::new();
    for offset in bounded::find_all(source, &SIGNATURE, "PGP WDE disk")? {
        let Ok(record) = source.read_vec(offset, RECORD_SIZE as u64) else {
            continue;
        };
        let current = record[9];
        if current != 0 {
            continue;
        }
        let algorithm = record[28];
        let s2k = record[162];
        let iterations = LittleEndian::read_u32(&record[163..167]);
        if algorithm != PGPWDE_CIPHER_AES256 || s2k != PGPWDE_S2K_TYPE {
            continue;
        }
        let mut salt = [0; 16];
        salt.copy_from_slice(&record[170..186]);
        let mut session_key = [0; 128];
        session_key.copy_from_slice(&record[186..314]);
        hashes.push(Pgpwde {
            version: 0,
            cipher: algorithm,
            s2k_type: s2k,
            iterations,
            salt,
            session_key,
        });
    }
    Ok(hashes)
}

impl Extractor for PgpwdeExtractor {
    fn slug(&self) -> &'static str {
        Pgpwde::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let source = artifact.primary();
        let prefix = bounded::Prefix::new(source, PROBE_WINDOW);
        match records(&prefix) {
            Ok(records) if !records.is_empty() => Probe::yes("PGP WDE user record"),
            Ok(_) => Probe::No,
            Err(error) => Probe::maybe(error.to_string()),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let hashes = records(artifact.primary())?;
        if hashes.is_empty() {
            return Err(ExtractError::Unsupported(
                "no PGP WDE user records found".to_owned(),
            ));
        }
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}
