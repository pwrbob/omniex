//! Apple DMG encrcdsa v2 extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{Mode, RenderOptions, Tool};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/apple-dmg-v2-3des")
        .join(name)
}

fn artifact() -> Artifact {
    Artifact::from_bytes("sample.dmg", std::fs::read(fixture("sample.dmg")).unwrap())
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn dmg_probe_recognizes_encrypted_images() {
    let extractor = extract::by_slug("apple-dmg-v2-3des").expect("DMG extractor");
    assert!(matches!(
        extractor.probe(&artifact()),
        Probe::Yes(reason) if reason == "Apple DMG encrcdsa header"
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("lazy", b"not a dmg".to_vec())),
        Probe::No
    );
}

#[test]
fn dmg_extracts_the_legacy_john_serialization() {
    let extractor = extract::by_slug("apple-dmg-v2-3des").expect("DMG extractor");
    let hashes = extractor.extract(&artifact()).expect("extract");
    assert_eq!(hashes.len(), 1);
    assert_eq!(
        hashes[0]
            .render(&RenderOptions {
                tool: Tool::John,
                ..RenderOptions::default()
            })
            .unwrap(),
        std::fs::read_to_string(fixture("sample.hash"))
            .unwrap()
            .trim_end()
    );
    assert!(hashes[0].modes().contains(&Mode::John("dmg")));
}

#[test]
fn dmg_auto_detects_and_reports_json() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("sample.dmg"))
        .args(["--tool", "john"])
        .output()
        .unwrap();
    assert!(auto.status.success());

    let json = omniex()
        .arg("extract")
        .arg("--all")
        .arg(fixture("sample.dmg"))
        .args(["--tool", "john", "--format", "json"])
        .output()
        .unwrap();
    assert!(json.status.success());
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["results"][0]["type"], "apple-dmg-v2-3des");
}

#[test]
fn dmg_rejects_truncated_and_oversized_parameters() {
    let extractor = extract::by_slug("apple-dmg-v2-3des").expect("DMG extractor");
    let data = std::fs::read(fixture("sample.dmg")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..100].to_vec()))
            .is_err()
    );
    let mut bad_salt = data.clone();
    bad_salt[108..112].copy_from_slice(&40u32.to_be_bytes());
    assert!(
        extractor
            .extract(&Artifact::from_bytes("salt", bad_salt))
            .is_err()
    );
}

/// Builds an encrcdsa v2 image whose key table lists `keys` as
/// `(header type, password header bytes)`, each stored after the table.
fn v2_image(keys: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let table_end = 76 + 20 * keys.len();
    let mut headers = Vec::new();
    let mut pointers = Vec::new();
    for (kind, header) in keys {
        let offset = table_end + 32 + headers.len();
        pointers.extend_from_slice(&kind.to_be_bytes());
        pointers.extend_from_slice(&0u32.to_be_bytes());
        pointers.extend_from_slice(&(offset as u32).to_be_bytes());
        pointers.extend_from_slice(&0u32.to_be_bytes());
        pointers.extend_from_slice(&(header.len() as u32).to_be_bytes());
        headers.extend_from_slice(header);
    }
    let data_offset: u64 = 4096;
    let mut image = b"encrcdsa".to_vec();
    image.extend_from_slice(&2u32.to_be_bytes());
    image.resize(56, 0);
    image.extend_from_slice(&8192u64.to_be_bytes());
    image.extend_from_slice(&data_offset.to_be_bytes());
    image.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    image.extend_from_slice(&pointers);
    image.resize(table_end + 32, 0);
    image.extend_from_slice(&headers);
    image.resize(data_offset as usize, 0);
    image.extend(std::iter::repeat_n(0x5a, 8192));
    image
}

fn password_header(iterations: u32, salt: &[u8], keyblob: &[u8]) -> Vec<u8> {
    let mut header = vec![0; 104];
    header[8..12].copy_from_slice(&iterations.to_be_bytes());
    header[12..16].copy_from_slice(&(salt.len() as u32).to_be_bytes());
    header[16..16 + salt.len()].copy_from_slice(salt);
    header[48..52].copy_from_slice(&32u32.to_be_bytes());
    header[52..84].copy_from_slice(&[0x1f; 32]);
    header[84..88].copy_from_slice(&192u32.to_be_bytes());
    header[88..92].copy_from_slice(&0x11u32.to_be_bytes());
    header[100..104].copy_from_slice(&(keyblob.len() as u32).to_be_bytes());
    header.extend_from_slice(keyblob);
    header
}

#[test]
fn dmg_follows_the_key_table_to_the_password_header() {
    let extractor = extract::by_slug("apple-dmg-v2-3des").expect("dmg extractor");
    let salt = [0xa5; 20];
    let keyblob = [0xc3; 48];
    let other = vec![0xee; 200];
    let image = v2_image(&[(2, other), (1, password_header(250_000, &salt, &keyblob))]);
    let values = extractor
        .extract(&Artifact::from_bytes("multi.dmg", image))
        .expect("password key after a certificate key");
    let hash = values[0]
        .render(&RenderOptions {
            tool: Tool::John,
            ..RenderOptions::default()
        })
        .unwrap();
    assert!(
        hash.starts_with(&format!(
            "$dmg$2*20*{}*32*{}*48*{}*",
            hex::encode(salt),
            "1f".repeat(32),
            hex::encode(keyblob)
        )),
        "{hash}"
    );
    assert!(hash.ends_with("*250000"), "{hash}");

    let no_password = v2_image(&[(2, vec![0xee; 200])]);
    assert!(matches!(
        extractor.extract(&Artifact::from_bytes("cert.dmg", no_password)),
        Err(extract::ExtractError::Unsupported(_))
    ));
    for (salt_len, keyblob_len) in [(21, 48), (20, 129)] {
        let image = v2_image(&[(
            1,
            password_header(1000, &vec![1; salt_len], &vec![2; keyblob_len]),
        )]);
        assert!(
            matches!(
                extractor.extract(&Artifact::from_bytes("big.dmg", image)),
                Err(extract::ExtractError::Unsupported(_))
            ),
            "salt {salt_len}, key blob {keyblob_len}"
        );
    }
}

#[test]
fn dmg_v2_3des_refuses_key_blobs_john_cannot_unwrap() {
    let extractor = extract::by_slug("apple-dmg-v2-3des").expect("dmg extractor");
    let mut header = password_header(1000, &[0xa5; 20], &[0xc3; 64]);
    header[88..92].copy_from_slice(&0x8000_0001u32.to_be_bytes());
    let image = v2_image(&[(1, header)]);
    assert!(matches!(
        extractor.extract(&Artifact::from_bytes("aes.dmg", image)),
        Err(omniex::extract::ExtractError::Unsupported(message)) if message.contains("0x80000001")
    ));
}
