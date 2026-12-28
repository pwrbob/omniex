//! KeePass extraction special cases taken from keepass2john and KeePass's own
//! key file rules.

use std::path::Path;

use omniex::extract::{self, Artifact, MemorySource, Probe};
use omniex::{Mode, RenderOptions, Tool};
use sha2::{Digest, Sha256};

const KEY: &str = "4c772d15a5d58bec0c707345ecebdfe218f0529a4882fe3cd48f00e54b733073";

fn kdbx3() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/artifacts/keepass/sample.kdbx"),
    )
    .unwrap()
}

fn kdbx3_with(field: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x9AA2_D903u32.to_le_bytes());
    out.extend_from_slice(&0xB54B_FB67u32.to_le_bytes());
    out.extend_from_slice(&0x0003_0001u32.to_le_bytes());
    let mut fields: Vec<(u8, Vec<u8>)> = vec![
        (
            2,
            vec![
                0x31, 0xc1, 0xf2, 0xe6, 0x43, 0x51, 0x44, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
                0x5a, 0xff,
            ],
        ),
        (4, vec![0x11; 32]),
        (5, vec![0x22; 32]),
        (6, 6000u64.to_le_bytes().to_vec()),
        (7, vec![0x33; 16]),
        (9, vec![0x55; 32]),
    ];
    for entry in &mut fields {
        if entry.0 == field {
            entry.1 = value.to_vec();
        }
    }
    for (id, data) in fields {
        out.push(id);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&data);
    }
    out.extend_from_slice(&[0, 4, 0, b'\r', b'\n', b'\r', b'\n']);
    out.extend_from_slice(&[0x66; 32]);
    out
}

fn kdb(content_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x9AA2_D903u32.to_le_bytes());
    out.extend_from_slice(&0xB54B_FB65u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&0x0003_0002u32.to_le_bytes());
    out.extend_from_slice(&[0x11; 16]);
    out.extend_from_slice(&[0x33; 16]);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&[0x44; 32]);
    out.extend_from_slice(&[0x22; 32]);
    out.extend_from_slice(&50_000u32.to_le_bytes());
    assert_eq!(out.len(), 124);
    out.extend(std::iter::repeat_n(0x77, content_len));
    out
}

fn john(artifact: &Artifact) -> Result<String, extract::ExtractError> {
    let extractor = extract::by_slug("keepass").unwrap();
    let values = extract::run(extractor, artifact)?;
    assert_eq!(values.len(), 1);
    let render = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    Ok(values[0].render(&render).unwrap())
}

fn with_keyfile(data: Vec<u8>, keyfile: &[u8]) -> Artifact {
    Artifact::from_bytes("db", data).with_member("keyfile", MemorySource::from(keyfile.to_vec()))
}

#[test]
fn kdbx3_appends_the_key_file_like_keepass2john() {
    let plain = john(&Artifact::from_bytes("db", kdbx3())).unwrap();
    let keyed = john(&with_keyfile(kdbx3(), &hex::decode(KEY).unwrap())).unwrap();
    assert_eq!(keyed, format!("{plain}*1*64*{KEY}"));
}

#[test]
fn key_files_follow_keepass_size_rules() {
    let raw = hex::decode(KEY).unwrap();
    let suffix = |keyfile: &[u8]| {
        let hash = john(&with_keyfile(kdbx3(), keyfile)).unwrap();
        hash.rsplit('*').next().unwrap().to_owned()
    };

    assert_eq!(suffix(&raw), KEY, "a 32-byte key file is the key itself");
    assert_eq!(
        suffix(KEY.to_uppercase().as_bytes()),
        KEY,
        "64 hex characters decode"
    );

    let not_hex = [b'z'; 64];
    assert_eq!(suffix(&not_hex), hex::encode(Sha256::digest(not_hex)));

    let newline = format!("{KEY}\n");
    assert_eq!(
        suffix(newline.as_bytes()),
        hex::encode(Sha256::digest(newline.as_bytes())),
        "KeePass hashes a 65-byte file rather than trimming it"
    );
}

#[test]
fn xml_key_files_are_read_for_kdbx_but_not_kdb() {
    let suffix = |artifact: Artifact| {
        let hash = john(&artifact).unwrap();
        hash.rsplit('*').next().unwrap().to_owned()
    };
    let v2 = br#"<?xml version="1.0" encoding="utf-8"?>
<KeyFile>
    <Meta><Version>2.0</Version></Meta>
    <Key>
        <Data Hash="50BD7B21">
            4C772D15 A5D58BEC 0C707345 ECEBDFE2
            18F0529A 4882FE3C D48F00E5 4B733073
        </Data>
    </Key>
</KeyFile>"#;
    assert_eq!(suffix(with_keyfile(kdbx3(), v2)), KEY);

    let base64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(hex::decode(KEY).unwrap())
    };
    let v1 = format!(
        "<?xml version=\"1.0\"?>\n<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{base64}</Data></Key></KeyFile>"
    );
    assert_eq!(suffix(with_keyfile(kdbx3(), v1.as_bytes())), KEY);

    assert_eq!(
        suffix(with_keyfile(kdb(16), v2)),
        hex::encode(Sha256::digest(v2)),
        "KeePass 1.x has no XML key files"
    );

    let namespaced = String::from_utf8(v2.to_vec()).unwrap().replace(
        "<KeyFile>",
        r#"<KeyFile xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">"#,
    );
    assert_eq!(
        suffix(with_keyfile(kdbx3(), namespaced.as_bytes())),
        KEY,
        "keepass2john misses a namespaced root and hashes the file; KeePass reads <Data>"
    );

    let tampered = String::from_utf8(v2.to_vec())
        .unwrap()
        .replace("50BD7B21", "00000000");
    assert!(matches!(
        john(&with_keyfile(kdbx3(), tampered.as_bytes())),
        Err(extract::ExtractError::Invalid(reason)) if reason.contains("hash")
    ));
}

#[test]
fn broken_xml_key_files_are_refused() {
    for broken in [
        "<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>not base64!</Data></Key></KeyFile>",
        "<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>",
        "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>4C772D15 ZZ</Data></Key></KeyFile>",
        "<KeyFile><Meta><Version>3.0</Version></Meta><Key><Data>AAAA</Data></Key></KeyFile>",
        "<KeyFile><Key><Data>AAAA</Data></Key></KeyFile>",
    ] {
        assert!(
            matches!(
                john(&with_keyfile(kdbx3(), broken.as_bytes())),
                Err(extract::ExtractError::Invalid(_))
            ),
            "{broken}"
        );
    }
    let other_xml = b"<?xml version=\"1.0\"?><Settings><Theme/></Settings>";
    assert_eq!(
        john(&with_keyfile(kdbx3(), other_xml))
            .unwrap()
            .rsplit('*')
            .next()
            .unwrap(),
        hex::encode(Sha256::digest(other_xml)),
        "XML that is not a key file is hashed like any other file"
    );
}

#[test]
fn kdb_key_file_uses_the_same_rules() {
    let hash = john(&with_keyfile(kdb(16), KEY.to_uppercase().as_bytes())).unwrap();
    assert!(hash.ends_with(&format!("*1*64*{KEY}")), "{hash}");
}

#[test]
fn kdb_content_must_be_whole_cipher_blocks() {
    let hash = john(&Artifact::from_bytes("db", kdb(32))).unwrap();
    assert!(hash.contains("*1*32*"), "{hash}");
    for len in [0, 15, 17] {
        assert!(
            matches!(
                john(&Artifact::from_bytes("db", kdb(len))),
                Err(extract::ExtractError::Invalid(_))
            ),
            "{len} content bytes"
        );
    }
}

#[test]
fn kdbx3_header_fields_must_have_their_sizes() {
    assert!(john(&Artifact::from_bytes("db", kdbx3_with(7, &[0x33; 16]))).is_ok());
    for (field, len) in [(4, 16), (5, 31), (7, 12), (9, 16)] {
        let data = kdbx3_with(field, &vec![0x42; len]);
        assert!(
            matches!(
                john(&Artifact::from_bytes("db", data.clone())),
                Err(extract::ExtractError::Invalid(_))
            ),
            "field {field} with {len} bytes"
        );
        assert!(
            !matches!(
                extract::by_slug("keepass")
                    .unwrap()
                    .probe(&Artifact::from_bytes("db", data)),
                Probe::Yes(_)
            ),
            "field {field} with {len} bytes"
        );
    }
}

#[test]
fn kdbx3_cipher_selects_the_crackers() {
    let twofish = [
        0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34,
        0x6c,
    ];
    let chacha = [
        0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5,
        0x9a,
    ];
    let modes = |data: Vec<u8>| {
        let extractor = extract::by_slug("keepass").unwrap();
        extract::run(extractor, &Artifact::from_bytes("db", data)).unwrap()[0].modes()
    };

    assert!(modes(kdbx3()).contains(&Mode::Hashcat(13400)));
    assert!(
        matches!(
            john(&Artifact::from_bytes("db", kdbx3_with(2, &twofish))),
            Err(extract::ExtractError::Unsupported(_))
        ),
        "John reads Twofish only in KeePass 1.x databases"
    );

    let mut data = kdbx3_with(2, &chacha);
    let iv = data
        .windows(3)
        .position(|window| window == [7, 16, 0])
        .unwrap();
    data.splice(iv..iv + 3 + 16, [7u8, 12, 0].into_iter().chain([0x33; 12]));
    assert_eq!(modes(data), vec![Mode::John("KeePass")]);
}
