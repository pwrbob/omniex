//! OpenPGP files with keys and messages next to those that can be extracted.
//! The packets are built from RFC 9580 with made-up numbers.

use base64::Engine;
use omniex::extract::{self, Artifact, ExtractError, Probe, Selection};
use omniex::types::Pgp;
use omniex::{Mode, Parse, ParseOptions, RenderOptions, Tool};

const RSA: u8 = 1;
const ELGAMAL: u8 = 16;
const DSA: u8 = 17;
const ECDH: u8 = 18;
const ECDSA: u8 = 19;
const X25519: u8 = 25;

const BRAINPOOL_P256: &[u8] = &[0x2b, 0x24, 3, 3, 2, 8, 1, 1, 7];
const ITERATED_SHA1: &[u8] = &[3, 2, 1, 2, 3, 4, 5, 6, 7, 8, 0x60];

fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut data = vec![0xc0 | tag, 0xff];
    data.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
    data.extend(body);
    data
}

fn number(first: u8, len: usize) -> Vec<u8> {
    let bits = len * 8 - first.leading_zeros() as usize;
    let mut data = u16::try_from(bits).unwrap().to_be_bytes().to_vec();
    data.push(first);
    data.extend(vec![0x5a; len - 1]);
    data
}

fn public(algorithm: u8) -> Vec<u8> {
    let mut data = vec![4, 0, 0, 0, 0, algorithm];
    let curve = || [&[9], BRAINPOOL_P256, &number(4, 65)].concat();
    data.extend(match algorithm {
        RSA => [number(0x80, 256), number(1, 3)].concat(),
        DSA => [
            number(0x80, 128),
            number(0x81, 20),
            number(0x42, 128),
            number(0x43, 128),
        ]
        .concat(),
        ELGAMAL => [number(0x80, 128), number(5, 1), number(0x44, 128)].concat(),
        ECDSA => curve(),
        ECDH => [curve(), vec![3, 1, 8, 7]].concat(),
        X25519 => vec![9; 32],
        _ => vec![1; 40],
    });
    data
}

fn key(tag: u8, algorithm: u8, usage: u8, cipher: u8, s2k: &[u8]) -> Vec<u8> {
    let mut body = public(algorithm);
    body.extend([usage, cipher]);
    body.extend(s2k);
    body.extend(vec![0x11; if cipher <= 4 { 8 } else { 16 }]);
    body.extend(vec![algorithm; 180]);
    packet(tag, &body)
}

fn good_key() -> Vec<u8> {
    key(5, RSA, 254, 7, ITERATED_SHA1)
}

fn armor(kind: &str, data: &[u8]) -> Vec<u8> {
    let text = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = format!("-----BEGIN PGP {kind}-----\nComment: test\n\n");
    for line in text.as_bytes().chunks(64) {
        out += std::str::from_utf8(line).unwrap();
        out.push('\n');
    }
    out += &format!("=AAAA\n-----END PGP {kind}-----\n");
    out.into_bytes()
}

fn run(data: Vec<u8>) -> (Result<Vec<String>, ExtractError>, Vec<String>) {
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let artifact = Artifact::from_bytes("test.gpg", data);
    let found = extract::run(extract::by_slug("pgp").unwrap(), &artifact).map(|values| {
        values
            .iter()
            .map(|value| value.render(&john).unwrap())
            .collect()
    });
    (found, artifact.take_skipped())
}

fn detected(data: Vec<u8>) -> Option<&'static str> {
    match extract::select(extract::EXTRACTORS, &Artifact::from_bytes("test.gpg", data)) {
        Selection::Unique(extractor) => Some(extractor.slug()),
        _ => None,
    }
}

#[test]
fn a_key_that_no_line_can_hold_does_not_hide_others() {
    let mut version3 = good_key();
    version3[6] = 3;
    for (label, other, reason) in [
        (
            "gnu-dummy",
            key(5, RSA, 254, 7, &[101, 0, b'G', b'N', b'U', 1]),
            "without their secret part",
        ),
        ("version 3", version3, "version 3"),
        (
            "SHA3-256",
            key(5, RSA, 254, 9, &[3, 12, 1, 2, 3, 4, 5, 6, 7, 8, 0x60]),
            "hash or cipher",
        ),
        (
            "native curve",
            key(7, X25519, 254, 7, ITERATED_SHA1),
            "RFC 9580 curve",
        ),
        (
            "unknown algorithm",
            key(5, 99, 254, 7, ITERATED_SHA1),
            "unknown algorithm",
        ),
        (
            "curve with a checksum",
            key(5, ECDSA, 255, 7, ITERATED_SHA1),
            "only by a checksum",
        ),
    ] {
        let (found, skipped) = run([other.clone(), good_key()].concat());
        assert_eq!(found.unwrap().len(), 1, "{label}");
        assert_eq!(skipped.len(), 1, "{label}: {skipped:?}");
        assert!(skipped[0].contains(reason), "{label}: {skipped:?}");
        let error = run(other).0.unwrap_err().to_string();
        assert!(error.contains(reason), "{label}: {error}");
    }
}

#[test]
fn unknown_packets_and_curves_do_not_end_the_extraction() {
    let data = [
        key(5, ECDSA, 254, 7, ITERATED_SHA1),
        packet(61, b"GnuPG comment"),
        key(7, ECDH, 254, 7, ITERATED_SHA1),
    ]
    .concat();
    let (found, skipped) = run(data);
    assert_eq!(found.unwrap().len(), 2);
    assert!(skipped.is_empty(), "{skipped:?}");
}

#[test]
fn every_armored_block_is_read() {
    let public_key = armor("PUBLIC KEY BLOCK", &packet(6, &public(RSA)));
    let signature = armor("SIGNATURE", b"not a packet");
    let secret = armor("PRIVATE KEY BLOCK", &good_key());
    let data = [public_key, signature, secret].concat();
    assert_eq!(detected(data.clone()), Some("pgp"));
    assert_eq!(run(data).0.unwrap().len(), 1);
}

#[test]
fn keys_with_only_a_checksum_carry_their_public_numbers() {
    let sized = |number: Vec<u8>| format!("*{}*{}", number.len() - 2, hex::encode(&number[2..]));
    let numbers = |list: Vec<Vec<u8>>| list.into_iter().map(sized).collect::<String>();
    for (algorithm, expected) in [
        (RSA, numbers(vec![number(0x80, 256)])),
        (
            DSA,
            numbers(vec![
                number(0x80, 128),
                number(0x81, 20),
                number(0x42, 128),
                number(0x43, 128),
            ]),
        ),
        (
            ELGAMAL,
            numbers(vec![number(0x80, 128), number(5, 1), number(0x44, 128)]),
        ),
    ] {
        for s2k in [ITERATED_SHA1, &ITERATED_SHA1_AS_SALTED] {
            let lines = run(key(5, algorithm, 255, 7, s2k)).0.unwrap();
            assert!(lines[0].contains("*255*2*7*16*"), "{}", lines[0]);
            assert!(
                lines[0].ends_with(&format!("*0102030405060708{expected}")),
                "{}",
                lines[0]
            );
        }
    }
}

const ITERATED_SHA1_AS_SALTED: [u8; 10] = [1, 2, 1, 2, 3, 4, 5, 6, 7, 8];

fn session(extra: &[u8]) -> Vec<u8> {
    packet(3, &[&[4, 9], ITERATED_SHA1, extra].concat())
}

fn message(len: usize) -> Vec<u8> {
    let mut body = vec![0x77; len];
    body[0] = 1;
    packet(18, &body)
}

#[test]
fn only_passwords_that_are_the_key_of_a_message_are_extracted() {
    assert_eq!(
        run([session(&[]), message(80)].concat()).0.unwrap().len(),
        1
    );

    let mixed = [
        packet(1, &[3; 100]),
        session(&[0x42; 33]),
        message(80),
        session(&[]),
        message(90),
    ];
    let (found, skipped) = run(mixed.concat());
    let found = found.unwrap();
    assert_eq!(found.len(), 1);
    assert!(found[0].starts_with("$gpg$*0*89*"), "{}", found[0]);
    assert_eq!(skipped.len(), 2, "{skipped:?}");
    assert!(
        run(mixed[..3].concat())
            .0
            .unwrap_err()
            .to_string()
            .contains("separate session key")
    );
}

#[test]
fn encrypted_files_larger_than_the_probe_reads_are_detected() {
    let data = [session(&[]), message(2 << 20)].concat();
    assert_eq!(detected(data.clone()), Some("pgp"));
    assert_eq!(detected(armor("MESSAGE", &data)), Some("pgp"));
    let other = [packet(1, &[3; 100]), message(2 << 20)].concat();
    assert_eq!(detected(other), None);
}

#[test]
fn an_ocb_agent_key_needs_an_8_byte_salt() {
    let file = |salt: usize| {
        format!(
            "(21:protected-private-key(3:rsa(9:protected openpgp-s2k3-ocb-aes \
             ((sha1 #{}# \"1024\") #{}#) #{}#)))",
            "ab".repeat(salt),
            "cd".repeat(12),
            "ef".repeat(64)
        )
        .into_bytes()
    };
    let probe = |salt| {
        extract::by_slug("pgp")
            .unwrap()
            .probe(&Artifact::from_bytes("key", file(salt)))
    };
    assert!(matches!(probe(8), Probe::Yes(_)));
    assert_eq!(probe(16), Probe::No);
}

#[test]
fn modes_follow_what_the_tools_load() {
    let modes = |line: String| {
        use omniex::ModeCompat;
        Pgp::parse(&line, &ParseOptions::default()).unwrap().modes()
    };
    let line = |algorithm: u8, cipher: u8, iv: usize| {
        format!(
            "$gpg$*{algorithm}*4*1024*01020304*3*254*2*{cipher}*{iv}*{}*65536*0102030405060708",
            "11".repeat(iv)
        )
    };
    assert_eq!(
        modes(line(RSA, 3, 8)),
        [Mode::Hashcat(17040), Mode::John("gpg")]
    );
    assert_eq!(modes(line(DSA, 3, 8)), [Mode::John("gpg")]);
    let long = |length: usize| {
        let data = "01".repeat(length);
        line(RSA, 3, 8).replace("*4*1024*01020304*", &format!("*{length}*8192*{data}*"))
    };
    assert_eq!(modes(long(1536)).len(), 2);
    assert_eq!(modes(long(1537)), [Mode::John("gpg")]);
    assert_eq!(modes(line(RSA, 7, 12)), [Mode::Hashcat(17050)]);
}
