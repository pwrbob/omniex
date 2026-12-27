//! Monero key-file and 1Password agilekeychain extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{Mode, RenderOptions, Tool};

fn fixture(kind: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(kind)
        .join(name)
}

fn artifact(kind: &str, name: &str) -> Artifact {
    Artifact::from_bytes(
        name,
        std::fs::read(fixture(kind, name)).expect("read artifact"),
    )
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn agile_onepassword_probe_requires_a_key_list() {
    let extractor = extract::by_slug("onepassword-agile").expect("1Password extractor");
    assert!(matches!(
        extractor.probe(&artifact("onepassword-agile", "encryptionKeys.js")),
        Probe::Yes(reason) if reason == "1Password agilekeychain key list"
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("bad.json", b"{\"list\":[]}".to_vec())),
        Probe::No
    );
}

#[test]
fn agile_onepassword_extracts_every_key_for_both_tools() {
    for (tool, expected) in [("hashcat", "onepassword.hash"), ("john", "agile.hash")] {
        let output = omniex()
            .args(["extract", "--tool", tool])
            .arg(fixture("onepassword-agile", "encryptionKeys.js"))
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout.trim_end().lines().count(), 2);
        assert_eq!(
            stdout.trim_end(),
            std::fs::read_to_string(fixture("onepassword-agile", expected))
                .unwrap()
                .trim_end()
        );
    }
}

#[test]
fn agile_onepassword_rejects_malformed_key_data() {
    let extractor = extract::by_slug("onepassword-agile").expect("agile extractor");
    assert!(
        extractor
            .extract(&Artifact::from_bytes(
                "missing",
                b"{\"list\":[{\"data\":\"!!!\"}]}".to_vec()
            ))
            .is_err()
    );
    assert!(
        extractor
            .extract(&Artifact::from_bytes("text", b"not json".to_vec()))
            .is_err()
    );
    assert!(
        extractor
            .extract(&Artifact::from_bytes("empty", b"{\"list\":[]}".to_vec()))
            .is_err()
    );
}

#[test]
fn monero_probe_uses_the_key_file_extension() {
    let extractor = extract::by_slug("monero").expect("Monero extractor");
    assert!(!extractor.exact());
    assert!(matches!(
        extractor.probe(&artifact("monero", "wallet.keys")),
        Probe::Maybe(reason) if reason.contains("extension")
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("wallet.bin", vec![1, 2, 3])),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty.keys", Vec::new())),
        Probe::No
    );
}

#[test]
fn monero_extracts_the_key_file_for_john() {
    let extractor = extract::by_slug("monero").expect("Monero extractor");
    let hashes = extractor
        .extract(&artifact("monero", "wallet.keys"))
        .expect("extract");
    assert_eq!(hashes.len(), 1);
    assert_eq!(
        hashes[0]
            .render(&RenderOptions {
                tool: Tool::John,
                ..RenderOptions::default()
            })
            .unwrap(),
        std::fs::read_to_string(fixture("monero", "wallet.hash"))
            .unwrap()
            .trim_end()
    );
    assert!(hashes[0].modes().contains(&Mode::John("Monero")));
}

#[test]
fn monero_requires_an_explicit_type() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("monero", "wallet.keys"))
        .output()
        .unwrap();
    assert_eq!(auto.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&auto.stderr).contains("has no reliable signature"));

    let explicit = omniex()
        .args(["extract", "--type", "monero", "--tool", "john"])
        .arg(fixture("monero", "wallet.keys"))
        .output()
        .unwrap();
    assert!(explicit.status.success());
}

#[test]
fn agile_extraction_needs_salted_1040_byte_keys() {
    use base64::Engine;
    let key = |data: &[u8], iterations: u32| {
        let encoded = base64::engine::general_purpose::STANDARD.encode(data);
        format!(
            "{{\"list\":[{{\"identifier\":\"A\",\"level\":\"SL5\",\"data\":\"{encoded}\\u0000\",\"validation\":\"\",\"iterations\":{iterations}}}]}}"
        )
    };
    let salted = |len: usize| {
        let mut data = b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08".to_vec();
        data.extend(std::iter::repeat_n(0x42, len));
        data
    };
    let extractor = extract::by_slug("onepassword-agile").expect("agile extractor");
    let artifact = |text: String| Artifact::from_bytes("encryptionKeys.js", text.into_bytes());

    let good = artifact(key(&salted(1040), 25_000));
    assert_eq!(extractor.extract(&good).unwrap().len(), 1);
    assert!(matches!(extractor.probe(&good), Probe::Yes(_)));

    for unusable in [
        key(&[0x42; 1040], 1000),
        key(&salted(1024), 1000),
        key(&salted(0), 1000),
    ] {
        let unusable = artifact(unusable);
        assert_eq!(extractor.probe(&unusable), Probe::No);
        assert!(matches!(
            extractor.extract(&unusable),
            Err(extract::ExtractError::Unsupported(_))
        ));
    }

    assert!(extractor.extract(&artifact(key(&salted(1040), 0))).is_err());
}
