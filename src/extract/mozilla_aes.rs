//! Mozilla AES extraction.

use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use sha2::{Digest, Sha256, Sha384};

use super::sqlite::{self, Database, parse_record};
use super::{Artifact, CompanionSpec, ExtractError, Extracted, Extractor, Probe};
use crate::types::MozillaAes;
use crate::{HashType, HashValue};

pub struct MozillaAesExtractor;

const OID_3DES: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

fn metadata_row(sqlite: &Database<'_>) -> Result<(Vec<u8>, Vec<u8>), ExtractError> {
    let mut root = None;
    sqlite.walk_table(1, &mut |payload, _| {
        let values = parse_record(payload)?;
        if values.len() >= 4
            && values[0].text() == Some(b"table")
            && values[1]
                .text()
                .is_some_and(|name| name.eq_ignore_ascii_case(b"metadata"))
        {
            root = values[3].int().and_then(|page| u32::try_from(page).ok());
        }
        Ok(())
    })?;
    let root =
        root.ok_or_else(|| ExtractError::Unsupported("missing key4.db metadata table".to_owned()))?;

    let mut row = None;
    sqlite.walk_table(root, &mut |payload, _| {
        let values = parse_record(payload)?;
        if values.len() >= 3
            && values[0].text() == Some(b"password")
            && let (Some(salt), Some(item)) = (values[1].blob(), values[2].blob())
        {
            row = Some((salt.to_vec(), item.to_vec()));
        }
        Ok(())
    })?;
    row.ok_or_else(|| ExtractError::Unsupported("missing key4.db password metadata".to_owned()))
}

struct Der<'a> {
    tag: u8,
    value: &'a [u8],
    children: Vec<Der<'a>>,
}

fn parse_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), ExtractError> {
    let tag = *data
        .first()
        .ok_or_else(|| ExtractError::Invalid("truncated DER tag".to_owned()))?;
    let first = *data
        .get(1)
        .ok_or_else(|| ExtractError::Invalid("truncated DER length".to_owned()))?;
    let (length, header) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return Err(ExtractError::Invalid("invalid DER length".to_owned()));
        }
        let mut length = 0usize;
        for index in 0..count {
            length = (length << 8)
                | usize::from(
                    *data
                        .get(2 + index)
                        .ok_or_else(|| ExtractError::Invalid("truncated DER length".to_owned()))?,
                );
        }
        (length, 2 + count)
    };
    let value = data
        .get(header..header + length)
        .ok_or_else(|| ExtractError::Invalid("truncated DER value".to_owned()))?;
    let rest = data
        .get(header + length..)
        .ok_or_else(|| ExtractError::Invalid("truncated DER value".to_owned()))?;
    Ok((tag, value, rest))
}

const MAX_DER_DEPTH: usize = 32;

fn parse_der(data: &[u8]) -> Result<Der<'_>, ExtractError> {
    parse_nested_der(data, 0)
}

fn parse_nested_der(data: &[u8], depth: usize) -> Result<Der<'_>, ExtractError> {
    if depth > MAX_DER_DEPTH {
        return Err(ExtractError::Invalid("DER is nested too deep".to_owned()));
    }
    let (tag, value, _) = parse_tlv(data)?;
    let children = if tag & 0x20 != 0 {
        let mut children = Vec::new();
        let mut rest = value;
        while !rest.is_empty() {
            let (_, _, next) = parse_tlv(rest)?;
            children.push(parse_nested_der(rest, depth + 1)?);
            rest = next;
        }
        children
    } else {
        Vec::new()
    };
    Ok(Der {
        tag,
        value,
        children,
    })
}

fn child<'a>(der: &'a Der<'a>, index: usize) -> Result<&'a Der<'a>, ExtractError> {
    der.children
        .get(index)
        .ok_or_else(|| ExtractError::Invalid("missing DER field".to_owned()))
}

fn oid<'a>(der: &'a Der<'a>) -> Result<&'a [u8], ExtractError> {
    if der.tag != 0x06 {
        return Err(ExtractError::Invalid("expected DER OID".to_owned()));
    }
    Ok(der.value)
}

fn octets<'a>(der: &'a Der<'a>) -> Result<&'a [u8], ExtractError> {
    if der.tag != 0x04 {
        return Err(ExtractError::Invalid(
            "expected DER octet string".to_owned(),
        ));
    }
    Ok(der.value)
}

fn integer(der: &Der<'_>) -> Result<u64, ExtractError> {
    if der.tag != 0x02 || der.value.is_empty() || der.value.len() > 8 {
        return Err(ExtractError::Invalid("expected DER integer".to_owned()));
    }
    let mut value = 0u64;
    for byte in der.value {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

pub(super) enum Key4 {
    ThreeDes {
        global_salt: Vec<u8>,
        entry_salt: Vec<u8>,
        digest: [u8; 16],
    },
    Aes(MozillaAes),
}

pub(super) fn parse_key4(database: &Database<'_>) -> Result<Key4, ExtractError> {
    let (global_salt, item) = metadata_row(database)?;
    let root = parse_der(&item)?;
    if root.tag != 0x30 {
        return Err(ExtractError::Invalid("invalid key4.db ASN.1".to_owned()));
    }
    let algorithm = child(&root, 0)?;
    let ciphertext = octets(child(&root, 1)?)?;
    let algorithm_oid = oid(child(algorithm, 0)?)?;
    let parameters = child(algorithm, 1)?;
    if algorithm_oid == OID_3DES {
        let entry_salt = octets(child(parameters, 0)?)?;
        let _iterations = integer(child(parameters, 1)?)?;
        let digest = ciphertext.try_into().map_err(|_| {
            ExtractError::Invalid("invalid key4.db 3DES ciphertext length".to_owned())
        })?;
        return Ok(Key4::ThreeDes {
            global_salt,
            entry_salt: entry_salt.to_vec(),
            digest,
        });
    }
    if algorithm_oid != OID_PBES2 {
        return Err(ExtractError::Unsupported(
            "unsupported key4.db encryption algorithm".to_owned(),
        ));
    }
    let kdf = child(parameters, 0)?;
    if oid(child(kdf, 0)?)? != OID_PBKDF2 {
        return Err(ExtractError::Unsupported(
            "unsupported key4.db key derivation".to_owned(),
        ));
    }
    let pbkdf2 = child(kdf, 1)?;
    let entry_salt = octets(child(pbkdf2, 0)?)?;
    if entry_salt.len() != 32 {
        return Err(ExtractError::Unsupported(
            "unsupported key4.db entry salt length".to_owned(),
        ));
    }
    let iterations = integer(child(pbkdf2, 1)?)?;
    let key_length = integer(child(pbkdf2, 2)?)?;
    if key_length != 32 {
        return Err(ExtractError::Unsupported(
            "unsupported key4.db key length".to_owned(),
        ));
    }
    let prf = child(pbkdf2, 3)?;
    if oid(child(prf, 0)?)? != OID_HMAC_SHA256 {
        return Err(ExtractError::Unsupported(
            "unsupported key4.db PRF".to_owned(),
        ));
    }
    let encryption = child(parameters, 1)?;
    if oid(child(encryption, 0)?)? != OID_AES256_CBC {
        return Err(ExtractError::Unsupported(
            "unsupported key4.db cipher".to_owned(),
        ));
    }
    let iv_value = octets(child(encryption, 1)?)?;
    if iv_value.len() != 14 {
        return Err(ExtractError::Invalid(
            "invalid key4.db initialization vector".to_owned(),
        ));
    }
    if ciphertext.len() != 16 {
        return Err(ExtractError::Invalid(
            "invalid key4.db ciphertext length".to_owned(),
        ));
    }
    if global_salt.len() != 20 && global_salt.len() != 48 {
        return Err(ExtractError::Unsupported(
            "unsupported key4.db global salt length".to_owned(),
        ));
    }
    let iterations = u32::try_from(iterations)
        .map_err(|_| ExtractError::Invalid("key4.db iteration count is too large".to_owned()))?;
    // The decryption uses the DER header of the IV as its first two bytes.
    let mut iv = vec![0x04, 0x0e];
    iv.extend_from_slice(iv_value);
    let invalid = |name: &str| ExtractError::Invalid(format!("invalid key4.db {name} length"));
    Ok(Key4::Aes(MozillaAes {
        global_salt: global_salt.to_vec(),
        entry_salt: entry_salt.try_into().map_err(|_| invalid("entry salt"))?,
        iterations,
        iv: iv.try_into().map_err(|_| invalid("IV"))?,
        ciphertext: ciphertext.try_into().map_err(|_| invalid("ciphertext"))?,
    }))
}

/// The value whose encryption shows that a password is right.
const CHECK: &[u8; 16] = b"password-check\x02\x02";

/// Whether CBC encryption of the check value gives `ciphertext`.
fn encrypts_check(
    cipher: SymmetricKeyAlgorithm,
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8; 16],
) -> bool {
    let mut previous = iv.to_vec();
    for (plain, expected) in CHECK.chunks(iv.len()).zip(ciphertext.chunks(iv.len())) {
        let input: Vec<u8> = plain.iter().zip(&previous).map(|(a, b)| a ^ b).collect();
        // Encrypting zeros in CFB mode encrypts the IV as one block.
        let mut block = vec![0; iv.len()];
        if cipher
            .encrypt_with_iv_regular(key, &input, &mut block)
            .is_err()
            || block != expected
        {
            return false;
        }
        previous = block;
    }
    true
}

fn hmac(hash: impl Fn(&[u8]) -> Vec<u8>, key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut block = [0; 64];
    block[..key.len()].copy_from_slice(key);
    let inner = hash(&[&block.map(|byte| byte ^ 0x36), data].concat());
    hash(&[&block.map(|byte| byte ^ 0x5c), &inner[..]].concat())
}

/// Whether the store has no primary password, as mozilla2hashcat.py finds out:
/// the check value then decrypts with an empty one.
fn is_open(value: &MozillaAes) -> bool {
    // Firefox uses 10,000. Far more would only slow a probe down.
    const MAX_ITERATIONS: u32 = 100_000;
    if value.iterations > MAX_ITERATIONS {
        return false;
    }
    let hash = |data: &[u8]| Sha256::digest(data).to_vec();
    let password = if value.global_salt.len() == 48 {
        Sha384::digest(&value.global_salt).to_vec()
    } else {
        let Ok(password) = HashAlgorithm::SHA1.digest(&value.global_salt) else {
            return false;
        };
        password
    };
    let mut round = hmac(
        hash,
        &password,
        &[&value.entry_salt[..], &[0, 0, 0, 1]].concat(),
    );
    let mut key = round.clone();
    for _ in 1..value.iterations {
        round = hmac(hash, &password, &round);
        key.iter_mut()
            .zip(&round)
            .for_each(|(key, round)| *key ^= round);
    }
    encrypts_check(
        SymmetricKeyAlgorithm::AES256,
        &key,
        &value.iv,
        &value.ciphertext,
    )
}

/// The same for the older 3DES scheme.
pub(super) fn is_open_3des(global_salt: &[u8], entry_salt: &[u8], ciphertext: &[u8; 16]) -> bool {
    let sha1 = |data: &[u8]| HashAlgorithm::SHA1.digest(data).unwrap_or_default();
    let mut padded = entry_salt.to_vec();
    padded.resize(padded.len().max(20), 0);
    let secret = sha1(&[&sha1(global_salt), entry_salt].concat());
    let mac = |data: &[u8]| hmac(sha1, &secret, data);
    let mut key = mac(&[&padded, entry_salt].concat());
    key.extend(mac(&[&mac(&padded), entry_salt].concat()));
    key.len() == 40
        && encrypts_check(
            SymmetricKeyAlgorithm::TripleDES,
            &key[..24],
            &key[32..],
            ciphertext,
        )
}

pub(super) const NO_PASSWORD: &str = "no primary password is set, so there is nothing to attack";

fn parse(artifact: &Artifact) -> Result<MozillaAes, ExtractError> {
    let database = Database::open(artifact)?;
    match parse_key4(&database)? {
        Key4::Aes(value) if is_open(&value) => {
            Err(ExtractError::Unsupported(NO_PASSWORD.to_owned()))
        }
        Key4::Aes(value) => {
            sqlite::note_log(artifact, &database);
            Ok(value)
        }
        Key4::ThreeDes { .. } => Err(ExtractError::Unsupported(
            "key4.db uses 3DES; use the mozilla-3des extractor".to_owned(),
        )),
    }
}

impl Extractor for MozillaAesExtractor {
    fn companions(&self) -> &'static [CompanionSpec] {
        &[sqlite::WAL]
    }

    fn slug(&self) -> &'static str {
        MozillaAes::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        match parse(artifact) {
            Ok(_) => Probe::yes("key4.db SQLite metadata"),
            Err(ExtractError::Unsupported(reason)) if reason == NO_PASSWORD => {
                Probe::unsupported(reason)
            }
            Err(error) => sqlite::probe_failure(artifact, &error),
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        Ok(vec![Box::new(parse(artifact)?) as Box<dyn HashValue>])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes<const N: usize>() -> [u8; N] {
        std::array::from_fn(|index| index as u8)
    }

    fn decode(text: &str) -> [u8; 16] {
        hex::decode(text).unwrap().try_into().unwrap()
    }

    /// Check values that Python's `cryptography` encrypted with the keys that
    /// mozilla2hashcat.py derives from an empty password.
    #[test]
    fn stores_without_a_primary_password_are_told_apart() {
        let mut iv = [0; 16];
        iv[..2].copy_from_slice(&[4, 14]);
        iv[2..].copy_from_slice(&bytes::<14>());
        let store = |global_salt: Vec<u8>, ciphertext| MozillaAes {
            global_salt,
            entry_salt: bytes(),
            iterations: 3,
            iv,
            ciphertext,
        };
        let sha1 = decode("7c573a26a641b985bf83ffa9a0ace15c");
        let sha384 = decode("7f861ea113983d410841279bd632fd02");
        assert!(is_open(&store(bytes::<20>().to_vec(), sha1)));
        assert!(is_open(&store(bytes::<48>().to_vec(), sha384)));
        assert!(!is_open(&store(bytes::<20>().to_vec(), sha384)));

        let old = decode("d45490b8bd047b3f6eb3ce7e4d49b17b");
        assert!(is_open_3des(&bytes::<20>(), &bytes::<20>(), &old));
        assert!(!is_open_3des(&bytes::<20>(), &bytes::<20>(), &sha1));
    }
}
