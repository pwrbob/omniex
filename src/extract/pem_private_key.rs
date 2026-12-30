//! PKCS#8 encrypted private key extraction.

use omniex::extract::{Artifact, ExtractError, Extracted, Extractor, Probe};
use omniex::types::PemPrivateKey;
use omniex::{HashType, HashValue};

const PEM_MAX_BYTES: u64 = 4 * 1024 * 1024;

const BEGIN: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const END: &str = "-----END ENCRYPTED PRIVATE KEY-----";

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

struct Der<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn tlv(&mut self) -> Result<(u8, &'a [u8]), ExtractError> {
        let tag = *self
            .data
            .get(self.pos)
            .ok_or_else(|| ExtractError::Invalid("truncated DER tag".to_owned()))?;
        self.pos += 1;
        let first = *self
            .data
            .get(self.pos)
            .ok_or_else(|| ExtractError::Invalid("truncated DER length".to_owned()))?;
        self.pos += 1;
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return Err(ExtractError::Invalid("invalid DER length".to_owned()));
            }
            let mut length = 0usize;
            for _ in 0..count {
                let byte = *self
                    .data
                    .get(self.pos)
                    .ok_or_else(|| ExtractError::Invalid("truncated DER length".to_owned()))?;
                length = (length << 8) | usize::from(byte);
                self.pos += 1;
            }
            length
        };
        let end = self
            .pos
            .checked_add(length)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| ExtractError::Invalid("DER value runs past the input".to_owned()))?;
        let value = &self.data[self.pos..end];
        self.pos = end;
        Ok((tag, value))
    }

    fn value(&mut self, tag: u8, what: &str) -> Result<&'a [u8], ExtractError> {
        let (actual, value) = self.tlv()?;
        if actual != tag {
            return Err(ExtractError::Invalid(format!("expected {what} DER tag")));
        }
        Ok(value)
    }

    fn sequence(&mut self) -> Result<Der<'a>, ExtractError> {
        Ok(Der::new(self.value(0x30, "SEQUENCE")?))
    }

    fn integer(&mut self, what: &str) -> Result<u32, ExtractError> {
        let value = self.value(0x02, what)?;
        if value.is_empty() || value.len() > 4 {
            return Err(ExtractError::Invalid(format!("invalid {what} integer")));
        }
        let mut number = 0u32;
        for byte in value {
            number = (number << 8) | u32::from(*byte);
        }
        Ok(number)
    }

    fn oid(&mut self, what: &str) -> Result<&'a [u8], ExtractError> {
        self.value(0x06, what)
    }
}

/// Decodes an armored or raw DER encrypted private key.
fn decode_armor(text: &str) -> Result<Vec<u8>, ExtractError> {
    let Some(start) = text.find(BEGIN) else {
        return Err(ExtractError::Unsupported(
            "missing encrypted private key armor".to_owned(),
        ));
    };
    let body_start = start + BEGIN.len();
    let body_end = text[body_start..]
        .find(END)
        .map(|offset| body_start + offset)
        .ok_or_else(|| ExtractError::Invalid("unterminated PEM armor".to_owned()))?;
    let body: String = text[body_start..body_end]
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    omniex::parse::decode_base64(&body, body_start)
        .map_err(|error| ExtractError::Invalid(format!("invalid PEM base64: {error}")))
}

fn parse_encrypted_private_key(der: &[u8]) -> Result<PemPrivateKey, ExtractError> {
    let mut outer = Der::new(der);
    let mut info = outer.sequence()?;

    let mut algorithm = info.sequence()?;
    let encryption_algorithm = algorithm.oid("encryption algorithm")?;
    if encryption_algorithm != OID_PBES2 {
        return Err(ExtractError::Unsupported(
            "unsupported PKCS#8 encryption algorithm".to_owned(),
        ));
    }
    let mut parameters = algorithm.sequence()?;

    let mut kdf = parameters.sequence()?;
    let kdf_algorithm = kdf.oid("key derivation function")?;
    if kdf_algorithm != OID_PBKDF2 {
        return Err(ExtractError::Unsupported(
            "unsupported PKCS#8 key derivation function".to_owned(),
        ));
    }
    let mut kdf_parameters = kdf.sequence()?;
    let salt = kdf_parameters.value(0x04, "PBKDF2 salt")?;
    let iterations = kdf_parameters.integer("PBKDF2 iteration count")?;

    let mut prf_id = 1u8;
    if !kdf_parameters.is_empty() {
        if kdf_parameters.peek_tag() == Some(0x02) {
            kdf_parameters.integer("PBKDF2 key length")?;
        }
        if !kdf_parameters.is_empty() {
            let mut prf = kdf_parameters.sequence()?;
            let oid = prf.oid("PBKDF2 PRF")?;
            prf_id = match oid {
                OID_HMAC_SHA1 => 1,
                OID_HMAC_SHA256 => 2,
                _ => {
                    return Err(ExtractError::Unsupported(
                        "hashcat and John read only PBKDF2 with HMAC-SHA1 or HMAC-SHA256"
                            .to_owned(),
                    ));
                }
            };
        }
    }

    let mut scheme = parameters.sequence()?;
    let cipher_oid = scheme.oid("cipher")?;
    let cipher = match cipher_oid {
        OID_DES_EDE3_CBC => 1,
        OID_AES128_CBC => 2,
        OID_AES192_CBC => 3,
        OID_AES256_CBC => 4,
        _ => {
            return Err(ExtractError::Unsupported(
                "unsupported PKCS#8 cipher".to_owned(),
            ));
        }
    };
    let iv = scheme.value(0x04, "cipher initialization vector")?;
    let data = info.value(0x04, "encrypted key")?.to_vec();
    if data.is_empty() {
        return Err(ExtractError::Invalid("empty encrypted key".to_owned()));
    }

    let key = PemPrivateKey {
        prf: prf_id,
        cipher,
        salt: salt.to_vec(),
        iterations,
        iv: iv.to_vec(),
        data,
    };
    key.check()
        .map_err(|reason| ExtractError::Unsupported(reason.to_owned()))?;
    Ok(key)
}

/// The keys the tools read, and why others were skipped. Fails if every key
/// is unsupported or any is malformed.
fn parts_from_artifact(
    artifact: &Artifact,
) -> Result<(Vec<PemPrivateKey>, Vec<String>), ExtractError> {
    if artifact.primary().len() > PEM_MAX_BYTES {
        return Err(ExtractError::Unsupported(format!(
            "{} is larger than the PEM limit",
            artifact.label()
        )));
    }
    let data = artifact.primary().read_all().map_err(|error| {
        ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
    })?;

    if data.starts_with(&[0x30]) {
        return Ok((vec![parse_encrypted_private_key(&data)?], Vec::new()));
    }

    let text = String::from_utf8_lossy(&data);
    let mut parts = Vec::new();
    let mut skipped = Vec::new();
    let mut rest = text.as_ref();
    while let Some(offset) = rest.find(BEGIN) {
        let block = &rest[offset..];
        let Some(end) = block.find(END).map(|end| end + END.len()) else {
            if parts.is_empty() {
                return Err(ExtractError::Invalid("unterminated PEM armor".to_owned()));
            }
            skipped.push("unterminated PEM armor".to_owned());
            break;
        };
        match parse_encrypted_private_key(&decode_armor(&block[..end])?) {
            Ok(key) => parts.push(key),
            Err(ExtractError::Unsupported(reason)) => skipped.push(reason),
            Err(error) => return Err(error),
        }
        rest = &block[end..];
    }
    if parts.is_empty() {
        return Err(ExtractError::Unsupported(
            skipped
                .into_iter()
                .next()
                .unwrap_or_else(|| "no encrypted PKCS#8 private key found".to_owned()),
        ));
    }
    Ok((parts, skipped))
}

/// Whether the armor of an encrypted PKCS#8 key starts the artifact.
fn is_pem(artifact: &Artifact) -> bool {
    artifact
        .primary()
        .read_vec(0, BEGIN.len() as u64)
        .is_ok_and(|start| start == BEGIN.as_bytes())
}

pub struct PemPrivateKeyExtractor;

impl Extractor for PemPrivateKeyExtractor {
    fn slug(&self) -> &'static str {
        PemPrivateKey::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parts_from_artifact(artifact) {
            Ok(_) => Probe::yes("encrypted PKCS#8 private key"),
            Err(ExtractError::Unsupported(reason)) if is_pem(artifact) => {
                Probe::unsupported(reason)
            }
            Err(_) => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let (parts, skipped) = parts_from_artifact(artifact)?;
        for reason in skipped {
            artifact.note_skipped(format!("a private key: {reason}"));
        }
        Ok(parts
            .into_iter()
            .map(|key| Box::new(key) as Box<dyn HashValue>)
            .collect())
    }
}
