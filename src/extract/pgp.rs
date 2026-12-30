//! OpenPGP secret-key and symmetrically encrypted file extraction.
//!
//! The packets are read here rather than by the `pgp` crate, which stops at a
//! packet or curve it does not know and does not tell a checksum from a SHA-1
//! protection.

use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::bounded::{SourceReader, find_all, find_next};
use super::{Artifact, ExtractError, Extracted, Extractor, LeftOut, MemorySource, Probe, ReadAt};
use crate::types::{ByteData, Pgp};
use crate::{HashType, HashValue};

pub struct PgpExtractor;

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

const AGENT_MARKER: &[u8] = b"openpgp-s2k3-ocb-aes";

fn pgp_ocb(data: &[u8]) -> Option<Pgp> {
    let marker = memchr::memmem::find(data, AGENT_MARKER)?;
    let sha = data[marker..]
        .windows(5)
        .position(|window| window == b"(sha1")?
        + marker
        + 5;
    let mut pos = skip_space(data, sha);
    let (salt, next) = token(data, pos)?;
    if salt.len() != 8 {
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
        encrypted_data: ciphertext.into(),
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
/// Longest packet other than encrypted data that is read. Keys are far shorter.
const MAX_PACKET: u64 = 1 << 20;
/// Encrypted data above this size stays in the artifact.
const MAX_EMBEDDED: u64 = 4 << 20;

const TAG_PUBLIC_SESSION_KEY: u8 = 1;
const TAG_SIGNATURE: u8 = 2;
const TAG_SYMMETRIC_SESSION_KEY: u8 = 3;
const TAG_SECRET_KEY: u8 = 5;
const TAG_PUBLIC_KEY: u8 = 6;
const TAG_SECRET_SUBKEY: u8 = 7;
const TAG_ENCRYPTED: u8 = 9;
const TAG_PUBLIC_SUBKEY: u8 = 14;
const TAG_INTEGRITY_PROTECTED: u8 = 18;
const TAG_AEAD_ENCRYPTED: u8 = 20;

const USAGE_PLAIN: u8 = 0;
const USAGE_SHA1: u8 = 254;
const USAGE_CHECKSUM: u8 = 255;

/// What the probe knows after reading packets.
#[derive(Default)]
struct Evidence {
    secret_key: bool,
    encrypted_file: bool,
    packet: bool,
}

impl Evidence {
    /// Reads packets. The last one of a cut file is incomplete, which still
    /// shows that data follows a session key.
    fn read(&mut self, source: &dyn ReadAt) -> Option<FramingError> {
        let mut session = false;
        let error = packets(source, |packet| {
            let body = match packet.tag {
                TAG_ENCRYPTED | TAG_INTEGRITY_PROTECTED => Vec::new(),
                _ => match packet.read(source) {
                    Some(body) => body,
                    None => return,
                },
            };
            match packet.tag {
                TAG_SECRET_KEY | TAG_SECRET_SUBKEY if secret_key(&body).is_some() => {
                    self.secret_key = true;
                }
                TAG_SYMMETRIC_SESSION_KEY if session_key(&body).is_some() => session = true,
                TAG_PUBLIC_KEY | TAG_PUBLIC_SUBKEY if is_public_key(&body) => {}
                TAG_PUBLIC_SESSION_KEY if body.first() == Some(&3) => {}
                TAG_SIGNATURE if matches!(body.first(), Some(3..=6)) => {}
                TAG_ENCRYPTED | TAG_INTEGRITY_PROTECTED if session => self.encrypted_file = true,
                _ => return,
            }
            self.packet = true;
        });
        let cut = error.as_ref().and_then(|error| error.tag);
        if session && matches!(cut, Some(TAG_ENCRYPTED | TAG_INTEGRITY_PROTECTED)) {
            self.encrypted_file = true;
        }
        error
    }
}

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
        let not_binary = data.first().is_none_or(|first| first & 0x80 == 0);
        let data = MemorySource::new(data);
        let blocks = match armored_blocks(&data) {
            Ok(blocks) => blocks,
            Err(error) => return Probe::maybe(error.to_string()),
        };
        let armored = !blocks.is_empty();
        if !armored && not_binary {
            return Probe::No;
        }
        let mut evidence = Evidence::default();
        let mut failure = None;
        if armored {
            for block in blocks {
                match dearmor(&data, block) {
                    Ok(block) => {
                        let error = evidence.read(&MemorySource::new(block));
                        failure = failure.or(error.map(|error| error.to_string()));
                    }
                    Err(error) => failure = failure.or(Some(error.to_owned())),
                }
            }
        } else {
            failure = evidence.read(&data).map(|error| error.to_string());
        }
        if evidence.secret_key {
            return Probe::yes("OpenPGP secret-key packet");
        }
        if evidence.encrypted_file {
            return Probe::yes("OpenPGP symmetrically encrypted file");
        }
        match failure {
            _ if truncated && evidence.packet => Probe::maybe(
                "OpenPGP packets without a secret key or encrypted data in the first MiB",
            ),
            _ if truncated => Probe::No,
            Some(error) if armored || evidence.packet => {
                Probe::maybe(format!("invalid OpenPGP packet: {error}"))
            }
            _ => Probe::No,
        }
    }

    fn extract(&self, artifact: &Artifact) -> Result<Extracted, ExtractError> {
        let source = artifact.primary_shared();
        if let Some(hash) = agent_key(source.as_ref())? {
            return Ok(vec![Box::new(hash) as Box<dyn HashValue>]);
        }
        let mut hashes = Vec::new();
        let mut left_out = LeftOut::default();
        let mut failure = None;
        let blocks = armored_blocks(source.as_ref())?;
        let armored = !blocks.is_empty();
        let mut read = |source: &Arc<dyn ReadAt>| {
            read_hashes(source, &mut hashes, &mut left_out)
                .map(|error| format!("invalid OpenPGP packet: {error}"))
        };
        if !armored {
            failure = read(&source);
        }
        for block in blocks {
            let error = match dearmor(source.as_ref(), block) {
                Ok(block) => read(&(Arc::new(MemorySource::new(block)) as Arc<dyn ReadAt>)),
                Err(error) => Some(format!("invalid OpenPGP armor: {error}")),
            };
            if let Some(error) = error {
                failure.get_or_insert(error);
            }
        }
        match failure {
            Some(error) if hashes.is_empty() => return Err(ExtractError::Invalid(error)),
            Some(error) => artifact.note_skipped(error),
            None => {}
        }
        left_out.report(artifact, !hashes.is_empty())?;
        if hashes.is_empty() {
            return Err(ExtractError::Unsupported(
                "no encrypted OpenPGP secret-key or symmetric packet found".to_owned(),
            ));
        }
        Ok(hashes
            .into_iter()
            .map(|hash| Box::new(hash) as Box<dyn HashValue>)
            .collect())
    }
}

/// Reads the key file of a GnuPG agent, whose text names the protection.
fn agent_key(source: &dyn ReadAt) -> Result<Option<Pgp>, ExtractError> {
    const LONGEST: u64 = 1 << 20;
    let Some(marker) = find_next(source, 0, AGENT_MARKER, "artifact")? else {
        return Ok(None);
    };
    let data = source
        .read_vec(marker, (source.len() - marker).min(LONGEST))
        .map_err(|error| ExtractError::Invalid(format!("cannot read artifact: {error}")))?;
    Ok(pgp_ocb(&data))
}

/// Converts every packet, and returns where the framing broke, if it did.
fn read_hashes(
    source: &Arc<dyn ReadAt>,
    hashes: &mut Vec<Pgp>,
    left_out: &mut LeftOut,
) -> Option<FramingError> {
    let mut sessions: Vec<Result<StringToKey, &'static str>> = Vec::new();
    packets(source.as_ref(), |packet| match packet.tag {
        TAG_SECRET_KEY | TAG_SECRET_SUBKEY => {
            let body = packet.read(source.as_ref());
            match body.map_or(Err(DAMAGED_KEY.to_owned()), |body| convert(&body)) {
                Ok(Some(hash)) => hashes.push(hash),
                Ok(None) => {}
                Err(reason) => left_out.add(reason),
            }
        }
        TAG_PUBLIC_SESSION_KEY => {
            sessions.push(Err("OpenPGP session keys encrypted to a public key"));
        }
        TAG_SYMMETRIC_SESSION_KEY => sessions.push(
            packet
                .read(source.as_ref())
                .and_then(|body| session_key(&body))
                .unwrap_or(Err("OpenPGP session-key packets of an unsupported version")),
        ),
        TAG_ENCRYPTED | TAG_INTEGRITY_PROTECTED | TAG_AEAD_ENCRYPTED => {
            // Integrity protected data starts with its version.
            let payload = match packet.tag {
                TAG_ENCRYPTED => Some(packet.body.clone()),
                TAG_INTEGRITY_PROTECTED if packet.first(source.as_ref()) == Some(1) => {
                    Some(packet.without_first())
                }
                _ => None,
            };
            let Some(payload) = payload else {
                left_out.add("OpenPGP messages with AEAD encryption");
                sessions.clear();
                return;
            };
            if sessions.is_empty() {
                left_out.add("OpenPGP messages without a session key");
            }
            let payload = payload_data(source, payload, sessions.len());
            for session in sessions.drain(..) {
                let hash =
                    session.and_then(|session| symmetric_hash(&session, packet.tag, &payload));
                match hash {
                    Ok(hash) => hashes.push(hash),
                    Err(reason) => left_out.add(reason),
                }
            }
        }
        _ => {}
    })
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.data.split_at_checked(len)?;
        self.data = rest;
        Some(taken)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|byte| byte[0])
    }

    /// A multiprecision integer: its bit count and big-endian bytes.
    fn number(&mut self) -> Option<Number<'a>> {
        let bits = self.take(2)?;
        let bits = u16::from_be_bytes([bits[0], bits[1]]);
        let bytes = self.take(usize::from(bits).div_ceil(8))?;
        Some(Number { bits, bytes })
    }

    /// A string preceded by its one-byte length, as curve names are.
    fn short_string(&mut self) -> Option<&'a [u8]> {
        let len = self.byte()?;
        self.take(usize::from(len))
    }
}

struct Number<'a> {
    bits: u16,
    bytes: &'a [u8],
}

/// Public part of a version 4 key (RFC 9580, section 5.5.5).
enum PublicKey<'a> {
    Rsa {
        n: Number<'a>,
    },
    Dsa {
        p: Number<'a>,
        q: Number<'a>,
        g: Number<'a>,
        y: Number<'a>,
    },
    Elgamal {
        p: Number<'a>,
        g: Number<'a>,
        y: Number<'a>,
    },
    /// John reads both elliptic-curve families as one with the point's size
    /// as the limit of the secret number.
    Curve {
        algorithm: u8,
        point: Number<'a>,
    },
    /// X25519, X448, Ed25519 and Ed448 of RFC 9580, whose secrets are plain
    /// strings without the bit count that John checks.
    Native,
}

const PACKET_ECDH: u8 = 18;
const PACKET_ECDSA: u8 = 19;

fn public_key<'a>(reader: &mut Reader<'a>) -> Option<PublicKey<'a>> {
    let _created = reader.take(4)?;
    Some(match reader.byte()? {
        1..=3 => {
            let n = reader.number()?;
            reader.number()?;
            PublicKey::Rsa { n }
        }
        16 | 20 => PublicKey::Elgamal {
            p: reader.number()?,
            g: reader.number()?,
            y: reader.number()?,
        },
        17 => PublicKey::Dsa {
            p: reader.number()?,
            q: reader.number()?,
            g: reader.number()?,
            y: reader.number()?,
        },
        algorithm @ (18 | 19 | 22) => {
            reader.short_string()?;
            let point = reader.number()?;
            if algorithm == PACKET_ECDH {
                reader.short_string()?;
            }
            PublicKey::Curve {
                algorithm: if algorithm == PACKET_ECDSA { 19 } else { 18 },
                point,
            }
        }
        algorithm @ 25..=28 => {
            reader.take(match algorithm {
                26 => 56,
                28 => 57,
                _ => 32,
            })?;
            PublicKey::Native
        }
        _ => return None,
    })
}

fn is_public_key(body: &[u8]) -> bool {
    match body.split_first() {
        Some((2 | 3 | 5 | 6, _)) => true,
        Some((4, data)) => public_key(&mut Reader { data }).is_some(),
        _ => false,
    }
}

/// The protection of a secret key packet, or why it is left out.
type Secret<'a> = Result<Option<(PublicKey<'a>, u8, &'a [u8])>, &'static str>;

/// Splits a secret-key packet into its public part, the string-to-key usage
/// and what follows. `None` when it is not a secret-key packet at all.
fn secret_key(body: &[u8]) -> Option<Secret<'_>> {
    let mut reader = Reader { data: body };
    match reader.byte()? {
        // Each number is encrypted on its own and keeps its plain bit count.
        2 | 3 => return Some(Err("version 3 OpenPGP keys, which no tool cracks")),
        4 => {}
        5 | 6 => return Some(Err("OpenPGP keys of an unsupported version")),
        _ => return None,
    }
    let algorithm = *reader.data.get(4)?;
    let Some(public) = public_key(&mut reader) else {
        return (!matches!(algorithm, 1..=3 | 16..=20 | 22 | 25..=28))
            .then_some(Err("OpenPGP keys with an unknown algorithm"));
    };
    let usage = reader.byte()?;
    Some(Ok(Some((public, usage, reader.data))))
}

const DAMAGED_KEY: &str = "damaged OpenPGP secret-key packets";

/// Converts a secret-key packet. `None` for a key that is not encrypted.
fn convert(body: &[u8]) -> Result<Option<Pgp>, String> {
    const DAMAGED: &str = DAMAGED_KEY;
    let Some((public, usage, data)) = secret_key(body).ok_or(DAMAGED)?? else {
        return Ok(None);
    };
    match usage {
        USAGE_PLAIN => return Ok(None),
        USAGE_SHA1 | USAGE_CHECKSUM => {}
        _ => return Err("OpenPGP keys with an unsupported protection".to_owned()),
    }
    let mut reader = Reader { data };
    let cipher = reader.byte().ok_or(DAMAGED)?;
    let s2k = string_to_key(cipher, &mut reader).ok_or(DAMAGED)??;
    let iv = reader.take(block_size(cipher)).ok_or(DAMAGED)?.to_vec();
    let data = reader.data;
    if data.is_empty() {
        return Err(DAMAGED.to_owned());
    }
    let mut hash = Pgp {
        algorithm: 0,
        encrypted_size: u32::try_from(data.len()).map_err(|_| DAMAGED)?,
        modulus_size: 0,
        encrypted_data: data.to_vec().into(),
        s2k_type: s2k.kind,
        s2k_mode: usage,
        s2k_hash: s2k.hash,
        cipher,
        iv_size: u8::try_from(iv.len()).map_err(|_| DAMAGED)?,
        iv,
        iterations: s2k.iterations,
        salt: s2k.salt,
        modulus: None,
        order: None,
        generator: None,
        public_value: None,
    };
    let numbers = match public {
        PublicKey::Rsa { n } => {
            hash.algorithm = 1;
            hash.modulus_size = u32::from(n.bits);
            [Some(n), None, None, None]
        }
        PublicKey::Dsa { p, q, g, y } => {
            hash.algorithm = 17;
            hash.modulus_size = u32::from(p.bits);
            [Some(p), Some(q), Some(g), Some(y)]
        }
        PublicKey::Elgamal { p, g, y } => {
            hash.algorithm = 16;
            hash.modulus_size = u32::from(p.bits);
            [Some(p), None, Some(g), Some(y)]
        }
        PublicKey::Curve { algorithm, point } => {
            hash.algorithm = algorithm;
            hash.modulus_size = u32::from(point.bits).next_multiple_of(8);
            [None, None, None, None]
        }
        PublicKey::Native => {
            return Err("OpenPGP keys in the RFC 9580 curve formats, which no tool cracks".into());
        }
    };
    if usage == USAGE_CHECKSUM {
        // The checksum is too short to tell passwords apart, so John tests the
        // secret against the public numbers, which it knows for these only.
        if numbers[0].is_none() {
            return Err("elliptic-curve OpenPGP keys protected only by a checksum".to_owned());
        }
        if s2k.salt.is_none() {
            return Err("OpenPGP keys with a simple string-to-key and only a checksum".to_owned());
        }
        if numbers
            .iter()
            .flatten()
            .any(|number| number.bytes.len() > Pgp::MAX_NUMBER)
        {
            return Err(format!(
                "OpenPGP keys over {} bits protected only by a checksum",
                Pgp::MAX_NUMBER * 8
            ));
        }
        let [modulus, order, generator, public_value] =
            numbers.map(|number| number.map(|number| number.bytes.to_vec()));
        hash.modulus = modulus;
        hash.order = order;
        hash.generator = generator;
        hash.public_value = public_value;
    }
    Ok(Some(hash))
}

struct StringToKey {
    kind: u8,
    hash: u32,
    cipher: u8,
    salt: Option<[u8; 8]>,
    iterations: Option<u32>,
}

/// Cipher block size, and 0 for one that is not in RFC 9580.
fn block_size(cipher: u8) -> usize {
    match cipher {
        1..=4 => 8,
        7..=13 => 16,
        _ => 0,
    }
}

/// Reads a string-to-key specifier (RFC 9580, section 3.7). `None` when it is
/// cut, and an error when no tool can compute it.
fn string_to_key(cipher: u8, reader: &mut Reader<'_>) -> Option<Result<StringToKey, &'static str>> {
    const SIMPLE: u8 = 0;
    const SALTED: u8 = 1;
    const ITERATED: u8 = 3;
    const GNU: u8 = 101;
    let kind = reader.byte()?;
    let hash = reader.byte()?;
    let (salt, iterations) = match kind {
        SIMPLE => (None, None),
        SALTED => (Some(reader.take(8)?.try_into().ok()?), Some(0)),
        ITERATED => {
            let salt = reader.take(8)?.try_into().ok()?;
            let count = reader.byte()?;
            let iterations = (16 + u32::from(count & 15)) << (u32::from(count >> 4) + 6);
            (Some(salt), Some(iterations))
        }
        GNU => {
            return Some(Err(
                "OpenPGP keys without their secret part (offline or on a smartcard)",
            ));
        }
        _ => return Some(Err("OpenPGP passwords with an unsupported string-to-key")),
    };
    let known = match kind {
        ITERATED => matches!(hash, 1..=3 | 8..=11),
        _ => matches!(hash, 1 | 2),
    };
    if !known || block_size(cipher) == 0 {
        return Some(Err(
            "OpenPGP passwords with a hash or cipher that no tool reads",
        ));
    }
    Some(Ok(StringToKey {
        kind,
        hash: u32::from(hash),
        cipher,
        salt,
        iterations,
    }))
}

/// Reads a symmetric-key encrypted session key packet (RFC 9580, section
/// 5.3). One that holds an encrypted session key is not the key of the data
/// that follows, and John has no field for it.
fn session_key(body: &[u8]) -> Option<Result<StringToKey, &'static str>> {
    let mut reader = Reader { data: body };
    match reader.byte()? {
        4 => {}
        5 | 6 => return Some(Err("OpenPGP messages with AEAD encryption")),
        _ => return None,
    }
    let cipher = reader.byte()?;
    let s2k = string_to_key(cipher, &mut reader)?;
    Some(match s2k {
        Ok(_) if !reader.data.is_empty() => {
            Err("OpenPGP passwords that encrypt a separate session key")
        }
        s2k => s2k,
    })
}

/// The encrypted data of a message, left in the artifact when it or its copies
/// for each password are large.
fn payload_data(source: &Arc<dyn ReadAt>, parts: Vec<Range<u64>>, passwords: usize) -> ByteData {
    let embedded = total(&parts).saturating_mul(passwords as u64) <= MAX_EMBEDDED;
    match embedded
        .then(|| read_parts(source.as_ref(), &parts))
        .flatten()
    {
        Some(data) => data.into(),
        None => ByteData::streamed(parts, Arc::clone(source)),
    }
}

fn symmetric_hash(session: &StringToKey, tag: u8, data: &ByteData) -> Result<Pgp, &'static str> {
    let length = data.len();
    // The data starts with one block and two bytes to check the password.
    if length < block_size(session.cipher) as u64 + 2 {
        return Err("damaged OpenPGP encrypted data");
    }
    let encrypted_size = u32::try_from(length).map_err(|_| "OpenPGP messages of 4 GiB and more")?;
    Ok(Pgp {
        algorithm: 0,
        encrypted_size,
        modulus_size: 0,
        encrypted_data: data.clone(),
        s2k_type: session.kind,
        s2k_mode: tag,
        s2k_hash: session.hash,
        cipher: session.cipher,
        iv_size: 0,
        iv: Vec::new(),
        iterations: session.iterations,
        salt: session.salt,
        modulus: None,
        order: None,
        generator: None,
        public_value: None,
    })
}

/// A packet whose body is left where it is, in one part or, for a body of
/// partial lengths, in several.
struct Packet {
    tag: u8,
    body: Vec<Range<u64>>,
}

fn total(parts: &[Range<u64>]) -> u64 {
    parts.iter().map(|part| part.end - part.start).sum()
}

fn read_parts(source: &dyn ReadAt, parts: &[Range<u64>]) -> Option<Vec<u8>> {
    let mut data = Vec::with_capacity(usize::try_from(total(parts)).ok()?);
    for part in parts {
        data.extend(source.read_vec(part.start, part.end - part.start).ok()?);
    }
    Some(data)
}

impl Packet {
    /// The body, unless it is longer than any key or session key.
    fn read(&self, source: &dyn ReadAt) -> Option<Vec<u8>> {
        (total(&self.body) <= MAX_PACKET)
            .then(|| read_parts(source, &self.body))
            .flatten()
    }

    fn first(&self, source: &dyn ReadAt) -> Option<u8> {
        let part = self.body.iter().find(|part| !part.is_empty())?;
        source.read_vec(part.start, 1).ok()?.first().copied()
    }

    fn without_first(&self) -> Vec<Range<u64>> {
        let mut body = self.body.clone();
        if let Some(part) = body.iter_mut().find(|part| !part.is_empty()) {
            part.start += 1;
        }
        body
    }
}

struct FramingError {
    offset: u64,
    reason: &'static str,
    /// Type of the packet whose body is cut.
    tag: Option<u8>,
}

impl std::fmt::Display for FramingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} at offset {}", self.reason, self.offset)
    }
}

/// Bytes of a source around the place read last, so that a run of short packets
/// does not read each header on its own.
struct Window<'a> {
    source: &'a dyn ReadAt,
    start: u64,
    data: Vec<u8>,
}

impl Window<'_> {
    const SIZE: u64 = 64 << 10;

    /// The bytes at `offset`, or `None` when the source ends before.
    fn get<const N: usize>(&mut self, offset: u64) -> Option<[u8; N]> {
        let end = offset.checked_add(N as u64)?;
        if end > self.source.len() {
            return None;
        }
        if offset < self.start || end > self.start + self.data.len() as u64 {
            let length = (self.source.len() - offset).min(Self::SIZE);
            self.data = self.source.read_vec(offset, length).ok()?;
            self.start = offset;
        }
        let at = usize::try_from(offset - self.start).ok()?;
        self.data.get(at..at + N)?.try_into().ok()
    }
}

/// Visits the packets (RFC 9580, section 4.2) up to the first header that is
/// damaged or whose body exceeds the input.
fn packets(source: &dyn ReadAt, mut visit: impl FnMut(&Packet)) -> Option<FramingError> {
    let mut window = Window {
        source,
        start: 0,
        data: Vec::new(),
    };
    let mut offset = 0;
    while offset < source.len() {
        match packet(&mut window, offset) {
            Ok((packet, next)) => {
                visit(&packet);
                offset = next;
            }
            Err(error) => return Some(error),
        }
    }
    None
}

fn packet(data: &mut Window<'_>, offset: u64) -> Result<(Packet, u64), FramingError> {
    // Programs write parts of 512 bytes and more; far shorter ones would make
    // the list of parts longer than the data.
    const MAX_PARTS: usize = 1 << 20;
    let fail = |reason, tag| FramingError {
        offset,
        reason,
        tag,
    };
    let cut = |tag| fail("packet length exceeds the input", Some(tag));
    let header = || fail("truncated packet header", None);
    let size = data.source.len();
    let end = |start: u64, len: u32| {
        let end = start + u64::from(len);
        (end <= size).then_some(end)
    };
    let [first] = data.get(offset).ok_or_else(header)?;
    let mut pos = offset + 1;
    if first & 0x80 == 0 {
        return Err(fail("missing packet tag marker", None));
    }
    if first & 0x40 == 0 {
        let tag = first >> 2 & 0xf;
        let (len, start) = match first & 3 {
            0 => (data.get(pos).map(u8::from_be_bytes).map(u32::from), pos + 1),
            1 => (
                data.get(pos).map(u16::from_be_bytes).map(u32::from),
                pos + 2,
            ),
            2 => (data.get(pos).map(u32::from_be_bytes), pos + 4),
            _ => {
                let body = std::iter::once(pos..size).collect();
                return Ok((Packet { tag, body }, size));
            }
        };
        let end = end(start, len.ok_or_else(header)?).ok_or_else(|| cut(tag))?;
        let body = std::iter::once(start..end).collect();
        return Ok((Packet { tag, body }, end));
    }
    let tag = first & 0x3f;
    let mut body = Vec::new();
    loop {
        let (len, partial, start) = new_length(data, pos).ok_or_else(header)?;
        pos = end(start, len).ok_or_else(|| cut(tag))?;
        body.push(start..pos);
        if !partial {
            return Ok((Packet { tag, body }, pos));
        }
        if body.len() == MAX_PARTS {
            return Err(fail("packet with too many partial lengths", None));
        }
    }
}

fn new_length(data: &mut Window<'_>, pos: u64) -> Option<(u32, bool, u64)> {
    let [first] = data.get(pos)?;
    let length = u32::from(first);
    match first {
        0..=191 => Some((length, false, pos + 1)),
        192..=223 => {
            let [second] = data.get(pos + 1)?;
            Some((
                ((length - 192) << 8) + 192 + u32::from(second),
                false,
                pos + 2,
            ))
        }
        224..=254 => Some((1 << (first & 0x1f), true, pos + 1)),
        255 => Some((u32::from_be_bytes(data.get(pos + 1)?), false, pos + 5)),
    }
}

const ARMOR_BEGIN: &[u8] = b"-----BEGIN PGP ";

/// Finds every armored block that can hold keys or messages.
fn armored_blocks(source: &dyn ReadAt) -> Result<Vec<Range<u64>>, ExtractError> {
    let starts = find_all(source, ARMOR_BEGIN, "artifact")?;
    let ends = starts.iter().skip(1).copied().chain([source.len()]);
    Ok(starts
        .iter()
        .zip(ends)
        .map(|(start, end)| start + ARMOR_BEGIN.len() as u64..end)
        .filter(|block| {
            let mut kind = [0; 4];
            let read = block.end - block.start >= 4
                && source.read_exact_at(block.start, &mut kind).is_ok();
            !(read && kind == *b"SIGN")
        })
        .collect())
}

/// Decodes the base64 body of one block (RFC 9580, section 6.2) up to its
/// checksum, its end line or the end of the data.
fn dearmor(source: &dyn ReadAt, block: Range<u64>) -> Result<Vec<u8>, &'static str> {
    const CANNOT_READ: &str = "the block cannot be read";
    const NOT_BASE64: &str = "the body is not base64";
    // Decoded in parts, so that the text is not held next to the data.
    const PART: usize = 64 << 10;
    let mut reader = SourceReader::new(source);
    reader
        .seek(SeekFrom::Start(block.start))
        .map_err(|_| CANNOT_READ)?;
    let mut reader = BufReader::new(reader.take(block.end - block.start));
    let (mut text, mut data) = (Vec::new(), Vec::new());
    let mut line = Vec::new();
    let mut next_line = |line: &mut Vec<u8>| {
        line.clear();
        reader
            .read_until(b'\n', line)
            .map(|read| read > 0)
            .map_err(|_| CANNOT_READ)
    };
    next_line(&mut line)?;
    let (mut in_headers, mut padded) = (true, false);
    while next_line(&mut line)? {
        let line = line.trim_ascii();
        in_headers &= line.contains(&b':');
        if in_headers {
            continue;
        }
        if line.starts_with(b"-----") || line.starts_with(b"=") {
            break;
        }
        text.extend_from_slice(line);
        padded |= line.contains(&b'=');
        if text.len() >= PART && !padded {
            let rest = text.split_off(text.len() / 4 * 4);
            STANDARD
                .decode_vec(&text, &mut data)
                .map_err(|_| NOT_BASE64)?;
            text = rest;
        }
    }
    if !text.ends_with(b"=") {
        text.truncate(text.len() / 4 * 4);
    }
    STANDARD
        .decode_vec(&text, &mut data)
        .map_err(|_| NOT_BASE64)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offset(data: &[u8]) -> Option<u64> {
        packets(&MemorySource::new(data.to_vec()), |_| {}).map(|error| error.offset)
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
