//! Dashlane and BKS extraction.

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

fn john(value: &dyn omniex::HashValue) -> String {
    value
        .render(&RenderOptions {
            tool: Tool::John,
            ..RenderOptions::default()
        })
        .unwrap()
}

#[test]
fn dashlane_probe_looks_for_the_vault_and_not_the_name() {
    let extractor = extract::by_slug("dashlane").expect("Dashlane extractor");
    assert!(matches!(
        extractor.probe(&artifact("dashlane", "sample.dash")),
        Probe::Yes(reason) if reason == "Dashlane `KWC3` vault"
    ));
    assert!(matches!(
        extractor.probe(&artifact("dashlane", "sample.aes")),
        Probe::Yes(_)
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("other.aes", vec![7; 256])),
        Probe::No
    );
    let text = b"Data BEGIN\nU29tZSBvdGhlciBiYXNlNjQgdGV4dCB0aGF0IGlzIG5vdCBhIHZhdWx0\n";
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("text", text.to_vec())),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("data.bin", vec![0; 256])),
        Probe::No
    );
}

#[test]
fn dashlane_extracts_aes_and_secure_archives() {
    let extractor = extract::by_slug("dashlane").expect("Dashlane extractor");
    for (file, expected) in [
        ("sample.aes", "sample.aes.hash"),
        ("sample.dash", "sample.dash.hash"),
    ] {
        let hashes = extractor
            .extract(&artifact("dashlane", file))
            .expect("extract");
        assert_eq!(hashes.len(), 1);
        assert_eq!(
            john(hashes[0].as_ref()),
            std::fs::read_to_string(fixture("dashlane", expected))
                .unwrap()
                .trim_end()
        );
        assert!(hashes[0].modes().contains(&Mode::John("dashlane")));
    }
}

#[test]
fn dashlane_vaults_auto_detect() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("dashlane", "sample.dash"))
        .args(["--tool", "john"])
        .output()
        .unwrap();
    assert!(auto.status.success());

    let aes = omniex()
        .arg("extract")
        .arg(fixture("dashlane", "sample.aes"))
        .args(["--tool", "john"])
        .output()
        .unwrap();
    assert!(aes.status.success());
}

#[test]
fn dashlane_rejects_short_and_incomplete_data() {
    let extractor = extract::by_slug("dashlane").expect("Dashlane extractor");
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short.aes", vec![0; 31]))
            .is_err()
    );
    assert!(
        extractor
            .extract(&Artifact::from_bytes(
                "broken.dash",
                b"Data BEGIN\n!!!\nData END\n".to_vec()
            ))
            .is_err()
    );
}

#[test]
fn bks_probe_requires_a_complete_keystore() {
    let extractor = extract::by_slug("bks").expect("BKS extractor");
    for name in ["empty-v1.bks", "empty-v2.bks", "store-v2.bks", "store.uber"] {
        assert!(matches!(
            extractor.probe(&artifact("bks", name)),
            Probe::Yes(reason) if reason == "Bouncy Castle keystore structure"
        ));
    }
    let store = std::fs::read(fixture("bks", "store-v2.bks")).unwrap();
    let mut trailing = store.clone();
    trailing.push(0);
    let mut iterations = store.clone();
    iterations[28..32].copy_from_slice(&0xffff_ff00u32.to_be_bytes());
    for data in [trailing, iterations] {
        assert_eq!(
            extractor.probe(&Artifact::from_bytes("other", data)),
            Probe::No
        );
    }
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("bad", vec![0, 0, 0, 9])),
        Probe::No
    );
}

#[test]
fn bks_extracts_every_kind() {
    let extractor = extract::by_slug("bks").expect("BKS extractor");
    for (name, expected) in [
        ("empty-v1.bks", "empty-v1.hash"),
        ("empty-v2.bks", "empty-v2.hash"),
        ("store-v2.bks", "store-v2.hash"),
        ("store.uber", "uber.hash"),
    ] {
        let hashes = extractor.extract(&artifact("bks", name)).expect("extract");
        assert_eq!(hashes.len(), 1);
        assert_eq!(
            john(hashes[0].as_ref()),
            std::fs::read_to_string(fixture("bks", expected))
                .unwrap()
                .trim_end()
        );
        assert!(hashes[0].modes().contains(&Mode::John("BKS")));
    }
}

#[test]
fn bks_auto_detects_and_rejects_truncation() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("bks", "store-v2.bks"))
        .args(["--tool", "john"])
        .output()
        .unwrap();
    assert!(auto.status.success());

    let extractor = extract::by_slug("bks").expect("BKS extractor");
    let data = std::fs::read(fixture("bks", "store-v2.bks")).unwrap();
    for len in [4, 8, data.len() - 1] {
        assert!(
            extractor
                .extract(&Artifact::from_bytes("truncated", data[..len].to_vec()))
                .is_err()
        );
    }
}
