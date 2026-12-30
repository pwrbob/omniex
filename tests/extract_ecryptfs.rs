//! eCryptfs version 2 wrapped-passphrase extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{Mode, RenderOptions};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/ecryptfs")
        .join(name)
}

fn artifact() -> Artifact {
    Artifact::from_bytes(
        "wrapped-passphrase",
        std::fs::read(fixture("wrapped-passphrase")).unwrap(),
    )
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn ecryptfs_probe_requires_version_two_and_a_signature() {
    let extractor = extract::by_slug("ecryptfs").expect("eCryptfs extractor");
    assert!(matches!(
        extractor.probe(&artifact()),
        Probe::Yes(reason) if reason == "eCryptfs version 2 wrapped passphrase"
    ));
    assert!(matches!(
        extractor.probe(&Artifact::from_bytes("v1", b"abcdef1234567890".to_vec())),
        Probe::Maybe(_)
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("short", b":\x02".to_vec())),
        Probe::No
    );
}

#[test]
fn ecryptfs_extracts_the_wrapped_passphrase() {
    let extractor = extract::by_slug("ecryptfs").expect("eCryptfs extractor");
    let hashes = extractor.extract(&artifact()).expect("extract");
    assert_eq!(hashes.len(), 1);
    assert_eq!(
        hashes[0].render(&RenderOptions::default()).unwrap(),
        std::fs::read_to_string(fixture("wrapped-passphrase.hash"))
            .unwrap()
            .trim_end()
    );
    assert!(hashes[0].modes().contains(&Mode::Hashcat(12200)));
    assert!(hashes[0].modes().contains(&Mode::John("eCryptfs")));
}

#[test]
fn ecryptfs_auto_detects_and_reports_json() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("wrapped-passphrase"))
        .output()
        .unwrap();
    assert!(auto.status.success());

    let json = omniex()
        .arg("extract")
        .arg("--all")
        .arg(fixture("wrapped-passphrase"))
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(json.status.success());
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["results"][0]["type"], "ecryptfs");
}

#[test]
fn ecryptfs_rejects_bad_signature_hex() {
    let extractor = extract::by_slug("ecryptfs").expect("eCryptfs extractor");
    let mut data = std::fs::read(fixture("wrapped-passphrase")).unwrap();
    data[10..26].copy_from_slice(b"zzzzzzzzzzzzzzzz");
    assert!(
        extractor
            .extract(&Artifact::from_bytes("bad", data))
            .is_err()
    );
}

#[test]
fn ecryptfs_version_one_reads_the_signature_and_an_ecryptfsrc_salt() {
    let extractor = extract::by_slug("ecryptfs").expect("eCryptfs extractor");
    let mut wrapped = b"0123456789abcdef".to_vec();
    wrapped.extend_from_slice(&[0x9c; 32]);
    let hash = |artifact: &Artifact| {
        extractor.extract(artifact).unwrap()[0]
            .render(&RenderOptions::default())
            .unwrap()
    };

    let plain = Artifact::from_bytes("wrapped-passphrase", wrapped.clone());
    assert_eq!(
        hash(&plain),
        "$ecryptfs$0$1$0011223344556677$0123456789abcdef",
        "a v1 file is the signature followed by the wrapped passphrase"
    );
    assert!(
        matches!(extractor.probe(&plain), Probe::Maybe(_)),
        "v1 has no signature"
    );

    let rc = |text: &str| {
        Artifact::from_bytes("wrapped-passphrase", wrapped.clone()).with_member(
            "ecryptfsrc",
            extract::MemorySource::from(text.as_bytes().to_vec()),
        )
    };
    assert_eq!(
        hash(&rc("key=passphrase\nsalt=a1b2c3d4e5f60718ffff\n")),
        "$ecryptfs$0$1$a1b2c3d4e5f60718$0123456789abcdef"
    );
    assert_eq!(
        hash(&rc("key=passphrase\n")),
        "$ecryptfs$0$1$0011223344556677$0123456789abcdef"
    );
    assert!(matches!(
        extractor.extract(&rc("salt=xyz\n")),
        Err(extract::ExtractError::Invalid(_))
    ));
}
