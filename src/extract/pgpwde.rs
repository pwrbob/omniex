//! PGP Whole Disk Encryption user-record extraction.

use byteorder::{ByteOrder, LittleEndian};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe, ReadAt, bounded};
use crate::types::Pgpwde;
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
        let salt = &record[170..186];
        let esk = &record[186..314]
            .iter()
            .take(128)
            .copied()
            .collect::<Vec<_>>();
        hashes.push(Pgpwde {
            fields: format!(
                "0*{}*{}*{}*{}*{}",
                algorithm,
                s2k,
                iterations,
                crate::format::hex(salt),
                crate::format::hex(esk)
            ),
        });
    }
    Ok(hashes)
}

/// A view of the first `len` bytes of a source.
struct Prefix<'a> {
    source: &'a dyn ReadAt,
    len: u64,
}

impl ReadAt for Prefix<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        let available = self.len.saturating_sub(offset);
        let wanted = out
            .len()
            .min(usize::try_from(available).unwrap_or(usize::MAX));
        self.source.read_at(offset, &mut out[..wanted])
    }
}

impl Extractor for PgpwdeExtractor {
    fn slug(&self) -> &'static str {
        Pgpwde::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let source = artifact.primary();
        let prefix = Prefix {
            source,
            len: source.len().min(PROBE_WINDOW),
        };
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
