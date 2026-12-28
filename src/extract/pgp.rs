//! OpenPGP secret-key and symmetrically encrypted file extraction.

use std::io::{Cursor, Read};

use pgp::armor::Dearmor;
use pgp::packet::{Packet, PacketParser};
use pgp::types::{
    EcdhPublicParams, PublicKeyTrait, PublicParams, S2kParams, SecretParams, StringToKey,
};

use super::{Artifact, ExtractError, Extracted, Extractor, Probe};
use crate::types::Pgp;
use crate::{HashType, HashValue};

pub struct PgpExtractor;

struct SymmetricSession {
    s2k_type: u8,
    s2k_hash: u32,
    cipher: u8,
    iterations: u32,
    salt: [u8; 8],
}

fn skip_space(data: &[u8], mut pos: usize) -> usize {
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

fn quoted(data: &[u8], pos: usize) -> Option<(Vec<u8>, usize)> {
    if data.get(pos) != Some(&b'"') {
        return None;
    }
    let end = pos + 1 + data.get(pos + 1..)?.iter().position(|byte| *byte == b'"')?;
    Some((data[pos + 1..end].to_vec(), end + 1))
}

fn hash_hex(data: &[u8], pos: usize) -> Option<(Vec<u8>, usize)> {
    if data.get(pos) != Some(&b'#') {
        return None;
    }
    let end = pos + 1 + data.get(pos + 1..)?.iter().position(|byte| *byte == b'#')?;
    let compact = data[pos + 1..end]
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .copied()
        .collect::<Vec<_>>();
    let text = std::str::from_utf8(&compact).ok()?;
    Some((crate::parse::decode_hex(text, 0).ok()?, end + 1))
}

fn token(data: &[u8], pos: usize) -> Option<(Vec<u8>, usize)> {
    quoted(data, pos).or_else(|| hash_hex(data, pos))
}

fn pgp_ocb(data: &[u8]) -> Option<Pgp> {
    let marker = data
        .windows(b"openpgp-s2k3-ocb-aes".len())
        .position(|window| window == b"openpgp-s2k3-ocb-aes")?;
    let sha = data[marker..]
        .windows(5)
        .position(|window| window == b"(sha1")?
        + marker
        + 5;
    let mut pos = skip_space(data, sha);
    let (salt, next) = token(data, pos)?;
    if !matches!(salt.len(), 8 | 16) {
        return None;
    }
    pos = skip_space(data, next);
    let (iterations, next) = if data.get(pos) == Some(&b'"') {
        let (value, next) = quoted(data, pos)?;
        (String::from_utf8(value).ok()?.parse::<u32>().ok()?, next)
    } else {
        let end = data[pos..]
            .iter()
            .position(|byte| *byte == b')' || byte.is_ascii_whitespace())
            .map(|offset| pos + offset)?;
        let value = std::str::from_utf8(&data[pos..end])
            .ok()?
            .parse::<u32>()
            .ok()?;
        (value, end)
    };
    let close = data[next..].iter().position(|byte| *byte == b')')? + next + 1;
    pos = skip_space(data, close);
    let (nonce, next) = token(data, pos)?;
    if nonce.len() != 12 {
        return None;
    }
    pos = skip_space(data, next);
    if data.get(pos) == Some(&b')') {
        pos = skip_space(data, pos + 1);
    }
    let (ciphertext, _) = token(data, pos)?;
    if ciphertext.len() < 16 {
        return None;
    }
    Some(Pgp {
        algorithm: 1,
        encrypted_size: u32::try_from(ciphertext.len()).ok()?,
        modulus_size: 4096,
        encrypted_data: ciphertext,
        s2k_type: 1,
        s2k_mode: 254,
        s2k_hash: 2,
        cipher: 7,
        iv_size: 12,
        iv: nonce,
        iterations: Some(iterations),
        salt: Some(salt.try_into().ok()?),
        modulus: None,
        order: None,
        generator: None,
        public_value: None,
    })
}

const PROBE_PREFIX: u64 = 1 << 20;

impl Extractor for PgpExtractor {
    fn slug(&self) -> &'static str {
        Pgp::SLUG
    }

    fn probe(&self, artifact: &Artifact) -> Probe {
        // The packets that identify a key or encrypted file come first, so
        // the probe reads a prefix; extraction still scans the whole file.
        let source = artifact.primary();
        let prefix = source.len().min(PROBE_PREFIX);
        let truncated = prefix < source.len();
        let data = match source.read_vec(0, prefix) {
            Ok(data) => data,
            Err(error) => return Probe::maybe(format!("cannot read artifact: {error}")),
        };
        if pgp_ocb(&data).is_some() {
            return Probe::yes("GnuPG agent OCB private key");
        }
        let armored = armor_start(&data).is_some();
        if !armored && data.first().is_none_or(|first| first & 0x80 == 0) {
            return Probe::No;
        }
        let data = match dearmor(&data) {
            Ok(data) => data,
            Err(_) if truncated => {
                return Probe::maybe("armored OpenPGP data longer than the probe reads");
            }
            Err(error) => return Probe::maybe(error.to_string()),
        };
        let (framed, framing_error) = match check_framing(&data) {
            Ok(()) => (data.as_slice(), None),
            Err(error) => (&data[..error.offset], Some(error)),
        };

        let mut saw_packet = false;
        let mut saw_symmetric_session = false;
        for packet in PacketParser::new(framed) {
            match packet {
                Ok(Packet::SecretKey(_) | Packet::SecretSubkey(_)) => {
                    return Probe::yes("OpenPGP secret-key packet");
                }
                Ok(Packet::SymKeyEncryptedSessionKey(_)) => {
                    saw_symmetric_session = true;
                    saw_packet = true;
                }
                Ok(Packet::SymEncryptedData(_) | Packet::SymEncryptedProtectedData(_))
                    if saw_symmetric_session =>
                {
                    return Probe::yes("OpenPGP symmetrically encrypted file");
                }
                Ok(_) => saw_packet = true,
                Err(_) if truncated => break,
                Err(error) if armored || saw_packet => {
                    return Probe::maybe(format!("invalid OpenPGP packet: {error}"));
                }
                Err(_) => return Probe::No,
            }
        }
        match framing_error {
            _ if truncated && saw_packet => Probe::maybe(
                "OpenPGP packets without a secret key or encrypted data in the first MiB",
            ),
            _ if truncated => Probe::No,
            Some(error) if armored || saw_packet => {
                Probe::maybe(format!("invalid OpenPGP packet: {error}"))
            }
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let data = artifact.primary().read_all().map_err(|error| {
            ExtractError::Invalid(format!("cannot read {}: {error}", artifact.label()))
        })?;
        if let Some(hash) = pgp_ocb(&data) {
            return Ok(vec![Box::new(hash) as Box<dyn HashValue>]);
        }
        let data = dearmor(&data)?;
        check_framing(&data)
            .map_err(|error| ExtractError::Invalid(format!("invalid OpenPGP packet: {error}")))?;
        let mut hashes = Vec::new();
        let mut pending_symmetric = None;

        for packet in PacketParser::new(data.as_slice()) {
            let packet = packet.map_err(|error| {
                ExtractError::Invalid(format!("invalid OpenPGP packet: {error}"))
            })?;
            match packet {
                Packet::SecretKey(key) => match key.secret_params() {
                    SecretParams::Encrypted(secret) => {
                        hashes
                            .push(Box::new(convert(key.public_params(), secret)?)
                                as Box<dyn HashValue>);
                    }
                    SecretParams::Plain(_) => {}
                },
                Packet::SecretSubkey(key) => match key.secret_params() {
                    SecretParams::Encrypted(secret) => {
                        hashes
                            .push(Box::new(convert(key.public_params(), secret)?)
                                as Box<dyn HashValue>);
                    }
                    SecretParams::Plain(_) => {}
                },
                Packet::SymKeyEncryptedSessionKey(key) => {
                    pending_symmetric = Some(symmetric_session(key)?);
                }
                Packet::SymEncryptedData(data) => {
                    let session = pending_symmetric.take().ok_or_else(|| {
                        ExtractError::Unsupported(
                            "OpenPGP encrypted data has no symmetric session key".to_owned(),
                        )
                    })?;
                    hashes
                        .push(Box::new(symmetric_hash(session, 9, data.data())?)
                            as Box<dyn HashValue>);
                }
                Packet::SymEncryptedProtectedData(data) => {
                    let session = pending_symmetric.take().ok_or_else(|| {
                        ExtractError::Unsupported(
                            "OpenPGP encrypted data has no symmetric session key".to_owned(),
                        )
                    })?;
                    hashes.push(Box::new(symmetric_hash(
                        session,
                        18,
                        protected_payload(data.data())?,
                    )?) as Box<dyn HashValue>);
                }
                _ => {}
            }
        }

        if hashes.is_empty() {
            return Err(ExtractError::Unsupported(
                "no encrypted OpenPGP secret-key or symmetric packet found".to_owned(),
            ));
        }

        Ok(hashes)
    }
}

struct StringToKeyFields {
    kind: u8,
    hash: u32,
    salt: [u8; 8],
    iterations: u32,
}

fn string_to_key(s2k: &StringToKey) -> Result<StringToKeyFields, ExtractError> {
    match s2k {
        StringToKey::IteratedAndSalted {
            hash_alg,
            salt,
            count,
        } => Ok(StringToKeyFields {
            kind: 3,
            hash: u32::from(hash_algorithm(*hash_alg)),
            salt: *salt,
            iterations: (16 + u32::from(count & 15)) << (u32::from(count >> 4) + 6),
        }),
        other => Err(ExtractError::Unsupported(format!(
            "unsupported OpenPGP string-to-key type {other:?}"
        ))),
    }
}

fn symmetric_session(
    key: pgp::packet::SymKeyEncryptedSessionKey,
) -> Result<SymmetricSession, ExtractError> {
    let s2k = string_to_key(key.s2k())?;
    Ok(SymmetricSession {
        s2k_type: s2k.kind,
        s2k_hash: s2k.hash,
        cipher: symmetric_algorithm(key.sym_algorithm()),
        iterations: s2k.iterations,
        salt: s2k.salt,
    })
}

fn protected_payload(data: &pgp::packet::Data) -> Result<&[u8], ExtractError> {
    match data {
        pgp::packet::Data::V1 { data } => Ok(data),
        _ => Err(ExtractError::Unsupported(
            "OpenPGP AEAD protected data is not serialized".to_owned(),
        )),
    }
}

fn symmetric_hash(session: SymmetricSession, usage: u8, data: &[u8]) -> Result<Pgp, ExtractError> {
    Ok(Pgp {
        algorithm: 0,
        encrypted_size: u32::try_from(data.len())
            .map_err(|_| ExtractError::Invalid("OpenPGP encrypted data is too large".to_owned()))?,
        modulus_size: 0,
        encrypted_data: data.to_vec(),
        s2k_type: session.s2k_type,
        s2k_mode: usage,
        s2k_hash: session.s2k_hash,
        cipher: session.cipher,
        iv_size: 0,
        iv: Vec::new(),
        iterations: Some(session.iterations),
        salt: Some(session.salt),
        modulus: None,
        order: None,
        generator: None,
        public_value: None,
    })
}

struct FramingError {
    offset: usize,
    reason: &'static str,
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} at offset {}", self.reason, self.offset)
    }
}

/// Walks the RFC 9580 section 4.2 packet framing so that no header can make
/// the `pgp` crate allocate a body larger than the input that remains.
fn check_framing(data: &[u8]) -> Result<(), FramingError> {
    let mut pos = 0;
    while pos < data.len() {
        let offset = pos;
        let fail = |reason| FramingError { offset, reason };
        let tag = data[pos];
        pos += 1;
        if tag & 0x80 == 0 {
            return Err(fail("missing packet tag marker"));
        }
        if tag & 0x40 == 0 {
            let width = match tag & 3 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => return Ok(()),
            };
            let len = data
                .get(pos..pos + width)
                .ok_or_else(|| fail("truncated packet header"))?
                .iter()
                .fold(0usize, |len, byte| len << 8 | usize::from(*byte));
            pos = body_end(data, pos + width, len)
                .ok_or_else(|| fail("packet length exceeds the input"))?;
            continue;
        }
        loop {
            let (len, partial, next) =
                new_length(data, pos).ok_or_else(|| fail("truncated packet header"))?;
            pos =
                body_end(data, next, len).ok_or_else(|| fail("packet length exceeds the input"))?;
            if !partial {
                break;
            }
        }
    }
    Ok(())
}

fn new_length(data: &[u8], pos: usize) -> Option<(usize, bool, usize)> {
    let first = usize::from(*data.get(pos)?);
    match first {
        0..=191 => Some((first, false, pos + 1)),
        192..=223 => {
            let second = usize::from(*data.get(pos + 1)?);
            Some((((first - 192) << 8) + 192 + second, false, pos + 2))
        }
        224..=254 => Some((1 << (first & 0x1f), true, pos + 1)),
        _ => {
            let bytes = data.get(pos + 1..pos + 5)?;
            let len = u32::from_be_bytes(bytes.try_into().ok()?);
            Some((usize::try_from(len).ok()?, false, pos + 5))
        }
    }
}

fn body_end(data: &[u8], start: usize, len: usize) -> Option<usize> {
    let end = start.checked_add(len)?;
    (end <= data.len()).then_some(end)
}

const ARMOR_BEGIN: &[u8] = b"-----BEGIN PGP ";

fn armor_start(data: &[u8]) -> Option<usize> {
    data.windows(ARMOR_BEGIN.len())
        .position(|window| window == ARMOR_BEGIN)
}

fn dearmor(data: &[u8]) -> Result<Vec<u8>, ExtractError> {
    let Some(start) = armor_start(data) else {
        return Ok(data.to_vec());
    };

    let mut decoded = Vec::new();
    Dearmor::new(Cursor::new(&data[start..]))
        .read_to_end(&mut decoded)
        .map_err(|error| ExtractError::Invalid(format!("invalid OpenPGP armor: {error}")))?;
    Ok(decoded)
}

fn convert(
    public: &PublicParams,
    secret: &pgp::types::EncryptedSecretParams,
) -> Result<Pgp, ExtractError> {
    let (algorithm, modulus_size) = match public {
        PublicParams::RSA { n, e: _ } => (1, bit_length(n)),
        PublicParams::DSA {
            p,
            q: _,
            g: _,
            y: _,
        } => (17, bit_length(p)),
        PublicParams::ECDSA(params) => {
            let p = match params {
                pgp::types::EcdsaPublicParams::P256 { key: _, p } => p,
                pgp::types::EcdsaPublicParams::P384 { key: _, p } => p,
                pgp::types::EcdsaPublicParams::P521 { key: _, p } => p,
                pgp::types::EcdsaPublicParams::Secp256k1 { key: _, p } => p,
                pgp::types::EcdsaPublicParams::Unsupported { curve: _, p } => p,
            };
            (19, bit_length(p))
        }
        PublicParams::ECDH(params) => match params {
            EcdhPublicParams::Known { p, .. } => (18, bit_length(p)),
            EcdhPublicParams::Unsupported { opaque, .. } => (18, opaque.len() * 8),
        },
        PublicParams::Elgamal { p, g: _, y: _ } => (16, bit_length(p)),
        PublicParams::EdDSALegacy { curve: _, q } => (18, bit_length(q)),
        PublicParams::Ed25519 { public } => (18, public.len() * 8),
        PublicParams::X25519 { public } => (18, public.len() * 8),
        PublicParams::X448 { public } => (18, public.len() * 8),
        PublicParams::Unknown { .. } => {
            return Err(ExtractError::Unsupported(
                "unknown OpenPGP public-key parameters".to_owned(),
            ));
        }
    };

    let (s2k, cipher, iv) = match secret.string_to_key_params() {
        S2kParams::Cfb { sym_alg, s2k, iv } | S2kParams::MalleableCfb { sym_alg, s2k, iv } => {
            (s2k, *sym_alg, iv)
        }
        _ => {
            return Err(ExtractError::Unsupported(
                "unsupported OpenPGP secret-key encryption mode".to_owned(),
            ));
        }
    };
    let s2k = string_to_key(s2k)?;
    let data = secret.data();

    Ok(Pgp {
        algorithm,
        encrypted_size: u32::try_from(data.len())
            .map_err(|_| ExtractError::Invalid("OpenPGP secret data is too large".to_owned()))?,
        modulus_size: u32::try_from(modulus_size)
            .map_err(|_| ExtractError::Invalid("OpenPGP key is too large".to_owned()))?,
        encrypted_data: data.to_vec(),
        s2k_type: s2k.kind,
        s2k_hash: s2k.hash,
        s2k_mode: secret.string_to_key_id(),
        cipher: symmetric_algorithm(cipher),
        iv_size: u8::try_from(iv.len())
            .map_err(|_| ExtractError::Invalid("OpenPGP IV is too large".to_owned()))?,
        iv: iv.to_vec(),
        iterations: Some(s2k.iterations),
        salt: Some(s2k.salt),
        modulus: None,
        order: None,
        generator: None,
        public_value: None,
    })
}

fn bit_length(value: &pgp::types::Mpi) -> usize {
    value.as_bytes().len() * 8
}

fn hash_algorithm(hash: pgp::crypto::hash::HashAlgorithm) -> u8 {
    use pgp::crypto::hash::HashAlgorithm;
    match hash {
        HashAlgorithm::MD5 => 1,
        HashAlgorithm::SHA1 => 2,
        HashAlgorithm::RIPEMD160 => 3,
        HashAlgorithm::SHA2_256 => 8,
        HashAlgorithm::SHA2_384 => 9,
        HashAlgorithm::SHA2_512 => 10,
        HashAlgorithm::SHA2_224 => 11,
        _ => 0,
    }
}

fn symmetric_algorithm(algorithm: pgp::crypto::sym::SymmetricKeyAlgorithm) -> u8 {
    use pgp::crypto::sym::SymmetricKeyAlgorithm;
    match algorithm {
        SymmetricKeyAlgorithm::IDEA => 1,
        SymmetricKeyAlgorithm::TripleDES => 2,
        SymmetricKeyAlgorithm::CAST5 => 3,
        SymmetricKeyAlgorithm::Blowfish => 4,
        SymmetricKeyAlgorithm::AES128 => 7,
        SymmetricKeyAlgorithm::AES192 => 8,
        SymmetricKeyAlgorithm::AES256 => 9,
        SymmetricKeyAlgorithm::Twofish => 10,
        SymmetricKeyAlgorithm::Camellia128 => 11,
        SymmetricKeyAlgorithm::Camellia192 => 12,
        SymmetricKeyAlgorithm::Camellia256 => 13,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offset(data: &[u8]) -> Option<usize> {
        check_framing(data).err().map(|error| error.offset)
    }

    #[test]
    fn framing_accepts_every_length_encoding() {
        let mut data = vec![0xb4, 0x02, 0xaa, 0xbb];
        data.extend_from_slice(&[0xb5, 0x00, 0x01, 0xcc]);
        data.extend_from_slice(&[0xb6, 0x00, 0x00, 0x00, 0x00]);
        data.extend_from_slice(&[0xcd, 0x01, 0xdd]);
        data.extend_from_slice(&[0xcd, 0xc0, 0x00]);
        data.extend(std::iter::repeat_n(0, 192));
        data.extend_from_slice(&[0xcd, 0xff, 0x00, 0x00, 0x00, 0x01, 0xee]);
        data.push(0xcb);
        data.push(0xe9);
        data.extend(std::iter::repeat_n(0, 512));
        data.push(0xe0);
        data.push(0);
        data.push(0x01);
        data.push(0);
        data.extend_from_slice(&[0xab, 0x01, 0x02, 0x03]);
        assert_eq!(offset(&data), None);
        assert_eq!(offset(&[]), None);
    }

    #[test]
    fn framing_rejects_lengths_beyond_the_input() {
        assert_eq!(offset(&[0xfe, 0xff, 0x38, 0x38, 0x39, 0x62, 0x00]), Some(0));
        assert_eq!(offset(&[0xaa, 0x3a, 0xaa, 0xaa, 0xaa, 0x00]), Some(0));
        assert_eq!(offset(&[0xb4, 0x01, 0x00, 0xb4, 0x02, 0x00]), Some(3));
        assert_eq!(offset(&[0xcd, 0xc1, 0x00, 0x00]), Some(0));
        assert_eq!(offset(&[0xcb, 0xfe, 0x00, 0x00]), Some(0));
        let mut partial = vec![0xcb, 0xe9];
        partial.extend(std::iter::repeat_n(0, 512));
        partial.push(0xfe);
        assert_eq!(offset(&partial), Some(0));
    }

    #[test]
    fn framing_rejects_truncated_and_untagged_headers() {
        assert_eq!(offset(&[0xb6, 0x00, 0x00]), Some(0));
        assert_eq!(offset(&[0xcd, 0xff, 0x00]), Some(0));
        assert_eq!(offset(&[0xcd]), Some(0));
        assert_eq!(offset(&[0xb4, 0x00, 0x7f]), Some(2));
    }
}
