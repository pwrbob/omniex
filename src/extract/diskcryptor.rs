//! DiskCryptor volume header extraction.

use super::{Artifact, ExtractError, Extracted, Extractor, OptionSpec, Probe, looks_random};
use crate::types::Diskcryptor;
use crate::{HashType, HashValue};

pub struct DiskcryptorExtractor;

const HEADER_SIZE: usize = 2048;

const OPTIONS: &[OptionSpec] = &[OptionSpec::value(
    "offset",
    "byte offset of the encrypted partition in the image; default 0",
)];

fn offset(artifact: &Artifact) -> Result<u64, ExtractError> {
    artifact.option("offset").map_or(Ok(0), |text| {
        text.trim().parse().map_err(|_| {
            ExtractError::Unsupported(format!("invalid header offset `{text}`; expected a number"))
        })
    })
}

fn parse(artifact: &Artifact) -> Result<Diskcryptor, ExtractError> {
    let mut data = vec![0; HEADER_SIZE];
    artifact
        .primary()
        .read_exact_at(offset(artifact)?, &mut data)
        .map_err(|error| {
            ExtractError::Invalid(format!("cannot read DiskCryptor header: {error}"))
        })?;
    if !looks_random(&data) {
        return Err(ExtractError::Unsupported(
            "the DiskCryptor volume header is empty or not encrypted; for a whole disk pass the \
             offset of the partition as `--opt offset=`"
                .to_owned(),
        ));
    }
    Ok(Diskcryptor { version: 0, data })
}

impl Extractor for DiskcryptorExtractor {
    fn slug(&self) -> &'static str {
        Diskcryptor::SLUG
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn exact(&self) -> bool {
        false
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::maybe("DiskCryptor volume header has no plaintext signature"),
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
