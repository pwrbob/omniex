//! TrueCrypt volume header extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, OptionSpec, Probe, looks_random};
use crate::types::{TrueCrypt, TrueCryptPrf};
use crate::{HashType, HashValue};

pub struct TrueCryptExtractor;

const HEADER_SIZE: usize = 512;
const SALT_SIZE: usize = 64;
/// Where the boot loader keeps a system-encrypted drive's header, and how far
/// into the volume a hidden volume's header sits.
const BOOTABLE_OFFSET: u64 = 62 * 512;
const HIDDEN_OFFSET: u64 = 64 * 1024;

const OPTIONS: &[OptionSpec] = &[
    OptionSpec::value(
        "offset",
        "header offset: `bootable` (system drive), `hidden`, `bootable+hidden`, or a byte count; default 0",
    ),
    OptionSpec::value(
        "prf",
        "header hash function: `ripemd160`, `ripemd160-boot` (system drive), `sha512` or `whirlpool`; narrows the hashcat modes and enables John",
    ),
];

/// The hash function, which the header does not record.
fn prf(artifact: &Artifact) -> Result<Option<TrueCryptPrf>, ExtractError> {
    let Some(text) = artifact.option("prf") else {
        return Ok(None);
    };
    TrueCryptPrf::from_name(text.trim()).map(Some).ok_or_else(|| {
        ExtractError::Unsupported(format!(
            "unknown TrueCrypt hash function `{}`; expected ripemd160, ripemd160-boot, sha512 or whirlpool",
            text.trim()
        ))
    })
}

/// The header offset, as truecrypt2hashcat and veracrypt2hashcat take it.
fn offset(artifact: &Artifact) -> Result<u64, ExtractError> {
    let Some(text) = artifact.option("offset") else {
        return Ok(0);
    };
    match text.trim() {
        "bootable" => Ok(BOOTABLE_OFFSET),
        "hidden" => Ok(HIDDEN_OFFSET),
        "bootable+hidden" => Ok(BOOTABLE_OFFSET + HIDDEN_OFFSET),
        other => other.parse::<u64>().map_err(|_| {
            ExtractError::Unsupported(format!(
                "invalid header offset `{other}`; expected bootable, hidden, bootable+hidden or a byte count"
            ))
        }),
    }
}

fn parse(artifact: &Artifact) -> Result<TrueCrypt, ExtractError> {
    let mut header = [0u8; HEADER_SIZE];
    artifact
        .primary()
        .read_exact_at(offset(artifact)?, &mut header)
        .map_err(|error| ExtractError::Invalid(format!("cannot read TrueCrypt header: {error}")))?;
    if !looks_random(&header) {
        return Err(ExtractError::Unsupported(
            "the TrueCrypt volume header is empty or not encrypted; for a whole disk pass `--opt offset=`"
                .to_owned(),
        ));
    }
    let mut salt = [0u8; SALT_SIZE];
    salt.copy_from_slice(&header[..SALT_SIZE]);
    let mut data = [0u8; 448];
    data.copy_from_slice(&header[SALT_SIZE..]);
    Ok(TrueCrypt {
        prf: None,
        salt,
        data,
    })
}

impl Extractor for TrueCryptExtractor {
    fn slug(&self) -> &'static str {
        TrueCrypt::SLUG
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn exact(&self) -> bool {
        false
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::maybe("TrueCrypt volume header has no signature"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let prf = prf(artifact)?;
        let header = TrueCrypt {
            prf,
            ..parse(artifact)?
        };
        Ok(vec![Box::new(header) as Box<dyn HashValue>])
    }
}
