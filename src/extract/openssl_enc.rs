//! OpenSSL `enc` salted payload extraction.
//!
//! The OpenSSL salted envelope records only the salt and ciphertext. The cipher
//! and digest are command-line choices, so `--opt cipher=...` and
//! `--opt digest=...` must give them. Only AES block sizes are serialized:
//! John's `openssl-enc` format supports AES-128 and AES-256.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{Artifact, ExtractError, Extracted, Extractor, OptionSpec, Probe, ReadAt};
use crate::types::OpensslEnc;
use crate::{HashType, HashValue};

pub struct OpensslEncExtractor;

const SALTED_PREFIX: &[u8] = b"Salted__";
const SALTED_HEADER: u64 = 16;
const INLINE_DATA: u64 = 16 * 16;
const LAST_CHUNK: u64 = 32;
const MAX_BASE64: u64 = 16 * 1024 * 1024;

const CIPHERS: &[(&str, u8)] = &[("aes-256", 0), ("aes-128", 1)];
const DIGESTS: &[(&str, u8)] = &[("md5", 0), ("sha1", 1), ("sha256", 2)];

const OPTIONS: &[OptionSpec] = &[
    OptionSpec::value(
        "cipher",
        "AES cipher: `aes-256` (0) or `aes-128` (1); required, since the envelope does not record it",
    ),
    OptionSpec::value(
        "digest",
        "KDF digest: `md5` (0), `sha1` (1), or `sha256` (2); required, since the envelope does not record it",
    ),
];

fn parameter(artifact: &Artifact, name: &str, choices: &[(&str, u8)]) -> Result<u8, ExtractError> {
    let labels = choices
        .iter()
        .map(|(label, _)| *label)
        .collect::<Vec<_>>()
        .join(", ");
    let Some(text) = artifact.option(name) else {
        return Err(ExtractError::Unsupported(format!(
            "the OpenSSL enc envelope does not record its {name}; pass `--opt {name}=` one of {labels}"
        )));
    };
    let text = text.trim().to_ascii_lowercase();
    if let Some(value) = choices
        .iter()
        .find_map(|(label, value)| (*label == text).then_some(*value))
    {
        return Ok(value);
    }
    if let Ok(value) = text.parse::<u8>()
        && let Some(value) = choices
            .iter()
            .find_map(|(_, candidate)| (*candidate == value).then_some(value))
    {
        return Ok(value);
    }
    Err(ExtractError::Unsupported(format!(
        "unsupported OpenSSL {name} `{text}`; expected {labels}"
    )))
}

fn parameters(artifact: &Artifact) -> Result<(u8, u8), ExtractError> {
    Ok((
        parameter(artifact, "cipher", CIPHERS)?,
        parameter(artifact, "digest", DIGESTS)?,
    ))
}

struct Payload {
    head: Vec<u8>,
    tail: Vec<u8>,
    length: u64,
}

fn read_range(source: &dyn ReadAt, offset: u64, length: u64) -> Result<Vec<u8>, ExtractError> {
    source
        .read_vec(offset, length)
        .map_err(|error| ExtractError::Invalid(format!("cannot read OpenSSL payload: {error}")))
}

/// Whether base64 text starts with the salted envelope.
fn base64_envelope(compact: &[u8]) -> bool {
    compact
        .get(..12)
        .and_then(|start| STANDARD.decode(start).ok())
        .is_some_and(|start| start.starts_with(SALTED_PREFIX))
}

fn envelope(artifact: &Artifact) -> Result<Payload, ExtractError> {
    let source = artifact.primary();
    let length = source.len();
    if length < SALTED_HEADER + 16 {
        return Err(ExtractError::Invalid(
            "OpenSSL enc payload is too short".to_owned(),
        ));
    }
    let head_length = length.min(SALTED_HEADER + INLINE_DATA);
    let head = read_range(source, 0, head_length)?;
    if head.starts_with(SALTED_PREFIX) {
        let tail = if length >= LAST_CHUNK {
            read_range(source, length - LAST_CHUNK, LAST_CHUNK)?
        } else {
            head.clone()
        };
        return Ok(Payload { head, tail, length });
    }

    if length > MAX_BASE64 {
        return Err(ExtractError::Unsupported(
            "base64 OpenSSL enc payload is too large; decode it before extraction".to_owned(),
        ));
    }
    let raw = source
        .read_all()
        .map_err(|error| ExtractError::Invalid(format!("cannot read artifact: {error}")))?;
    let compact = raw
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    if !base64_envelope(&compact) {
        return Err(ExtractError::Unsupported(
            "not an OpenSSL enc salted payload".to_owned(),
        ));
    }
    let data = STANDARD.decode(&compact).map_err(|_| {
        ExtractError::Invalid(
            "the base64 text of the OpenSSL enc payload is cut or other data follows it".to_owned(),
        )
    })?;
    if data.len() < 32 {
        return Err(ExtractError::Invalid(
            "OpenSSL enc payload is too short".to_owned(),
        ));
    }
    let head = data[..data.len().min((SALTED_HEADER + INLINE_DATA) as usize)].to_vec();
    let tail = data[data.len() - (LAST_CHUNK as usize)..].to_vec();
    Ok(Payload {
        head,
        tail,
        length: data.len() as u64,
    })
}

fn parse(artifact: &Artifact) -> Result<OpensslEnc, ExtractError> {
    let payload = envelope(artifact)?;
    let ciphertext = payload.length - SALTED_HEADER;
    if !ciphertext.is_multiple_of(16) {
        return Err(ExtractError::Unsupported(format!(
            "OpenSSL ciphertext is {ciphertext} bytes, not a multiple of the AES block size; \
             John's openssl-enc format only serializes AES-128 and AES-256"
        )));
    }
    let (cipher, digest) = parameters(artifact)?;
    let salt = &payload.head[8..16];
    let (last_blocks, data) = if ciphertext <= 16 {
        (&payload.head[16..16 + ciphertext as usize], None)
    } else {
        let end = payload.head.len().min(16 + INLINE_DATA as usize);
        (&payload.tail[..], Some(payload.head[16..end].to_vec()))
    };

    Ok(OpensslEnc {
        cipher,
        digest,
        salt: salt.to_vec(),
        last_blocks: last_blocks.to_vec(),
        data,
        known_plaintext: None,
        ascii_percent: None,
    })
}

impl Extractor for OpensslEncExtractor {
    fn slug(&self) -> &'static str {
        OpensslEnc::SLUG
    }

    fn options(&self) -> &'static [OptionSpec] {
        OPTIONS
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        let source = artifact.primary();
        let length = source.len();
        if length < 16 {
            return Probe::No;
        }
        let mut head = [0u8; 16];
        if source.read_exact_at(0, &mut head).is_err() {
            return Probe::No;
        }
        // Without both options extraction fails, which `--all` must not run into.
        let recognized = || match parameters(artifact) {
            Ok(_) => Probe::yes("OpenSSL enc salted envelope"),
            Err(error) => Probe::maybe(error.to_string()),
        };
        if head.starts_with(SALTED_PREFIX) {
            return if length < 32 {
                Probe::maybe("truncated OpenSSL enc salted payload")
            } else {
                recognized()
            };
        }

        let mut raw = [0u8; 64];
        let Ok(read) = source.read_at(0, &mut raw) else {
            return Probe::No;
        };
        let compact = raw[..read]
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect::<Vec<_>>();
        if base64_envelope(&compact) {
            return recognized();
        }
        Probe::No
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}
