//! Legacy KDE KWallet extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{Mode, RenderOptions, Tool};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/kwallet")
        .join(name)
}

fn artifact() -> Artifact {
    Artifact::from_bytes("legacy.kwl", std::fs::read(fixture("legacy.kwl")).unwrap())
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn kwallet_probe_requires_the_magic_and_legacy_layout() {
    let extractor = extract::by_slug("kwallet").expect("KWallet extractor");
    assert!(matches!(
        extractor.probe(&artifact()),
        Probe::Yes(reason) if reason == "legacy KWallet file"
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("bad", b"not a wallet".to_vec())),
        Probe::No
    );

    let mut modern = std::fs::read(fixture("legacy.kwl")).unwrap();
    modern[13] = 1;
    assert!(matches!(
        extractor.probe(&Artifact::from_bytes("modern", modern)),
        Probe::Maybe(reason) if reason.contains(".salt")
    ));
}

#[test]
fn kwallet_extracts_the_legacy_payload() {
    let extractor = extract::by_slug("kwallet").expect("KWallet extractor");
    let hashes = extractor.extract(&artifact()).expect("extract");
    assert_eq!(hashes.len(), 1);
    assert_eq!(
        hashes[0]
            .render(&RenderOptions {
                tool: Tool::John,
                ..RenderOptions::default()
            })
            .unwrap(),
        std::fs::read_to_string(fixture("legacy.hash"))
            .unwrap()
            .trim_end()
    );
    assert!(hashes[0].modes().contains(&Mode::Hashcat(36410)));
    assert!(hashes[0].modes().contains(&Mode::John("kwallet")));
}

#[test]
fn kwallet_auto_detects_and_reports_json() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("legacy.kwl"))
        .args(["--tool", "john"])
        .output()
        .unwrap();
    assert!(auto.status.success());

    let json = omniex()
        .arg("extract")
        .arg("--all")
        .arg(fixture("legacy.kwl"))
        .args(["--tool", "john", "--format", "json"])
        .output()
        .unwrap();
    assert!(json.status.success());
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["results"][0]["type"], "kwallet");
}

#[test]
fn kwallet_rejects_truncated_and_invalid_sizes() {
    let extractor = extract::by_slug("kwallet").expect("KWallet extractor");
    let data = std::fs::read(fixture("legacy.kwl")).unwrap();
    for len in [12, 16, 20, data.len() - 1] {
        assert!(
            extractor
                .extract(&Artifact::from_bytes("short", data[..len].to_vec()))
                .is_err()
        );
    }
}

#[test]
fn kwallet_extracts_a_modern_salted_wallet_with_its_sidecar() {
    let output = omniex()
        .arg("extract")
        .arg(fixture("modern.kwl"))
        .args(["--type", "kwallet", "--tool", "john"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim_end(),
        std::fs::read_to_string(fixture("modern.hash"))
            .unwrap()
            .trim_end()
    );
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(fixture("modern.kwl"), dir.join("wallet.kwl")).unwrap();
    dir
}

#[test]
fn kwallet_reports_the_attached_sidecar() {
    omniex()
        .arg("extract")
        .arg(fixture("modern.kwl"))
        .args(["--type", "kwallet", "--tool", "john"])
        .assert()
        .success()
        .stderr(predicates::str::contains("modern.salt as companion `salt`"));
}

#[cfg(unix)]
#[test]
fn kwallet_does_not_attach_a_symlinked_sidecar() {
    let dir = scratch("kwallet-symlinked-salt");
    std::os::unix::fs::symlink(fixture("modern.salt"), dir.join("wallet.salt")).unwrap();

    let (artifact, notices) = Artifact::open_file(&dir.join("wallet.kwl")).unwrap();
    assert!(artifact.member("salt").is_none());
    assert_eq!(notices.len(), 1);
    assert!(
        notices[0]
            .skipped
            .as_deref()
            .unwrap()
            .contains("symbolic link")
    );

    omniex()
        .arg("extract")
        .arg(dir.join("wallet.kwl"))
        .args(["--type", "kwallet"])
        .assert()
        .failure()
        .stdout("")
        .stderr(predicates::str::contains("symbolic links are not attached"))
        .stderr(predicates::str::contains("missing KWallet .salt sidecar"));

    omniex()
        .arg("extract")
        .arg(dir.join("wallet.kwl"))
        .args(["--type", "kwallet", "--tool", "john", "--companion"])
        .arg(format!("salt={}", dir.join("wallet.salt").display()))
        .assert()
        .success()
        .stdout(std::fs::read_to_string(fixture("modern.hash")).unwrap());
}

#[test]
fn kwallet_does_not_attach_an_oversized_sidecar() {
    let dir = scratch("kwallet-oversized-salt");
    let salt = dir.join("wallet.salt");
    let file = std::fs::File::create(&salt).unwrap();
    file.set_len(extract::IMPLICIT_COMPANION_LIMIT + 1).unwrap();

    let (artifact, notices) = Artifact::open_file(&dir.join("wallet.kwl")).unwrap();
    assert!(artifact.member("salt").is_none());
    assert!(notices[0].skipped.as_deref().unwrap().contains("limit"));

    file.set_len(extract::IMPLICIT_COMPANION_LIMIT).unwrap();
    let (artifact, notices) = Artifact::open_file(&dir.join("wallet.kwl")).unwrap();
    assert!(artifact.member("salt").is_some());
    assert_eq!(notices[0].skipped, None);
}

#[cfg(unix)]
#[test]
fn kwallet_does_not_attach_a_fifo_sidecar() {
    let dir = scratch("kwallet-fifo-salt");
    let status = std::process::Command::new("mkfifo")
        .arg(dir.join("wallet.salt"))
        .status()
        .unwrap();
    assert!(status.success());

    omniex()
        .arg("extract")
        .arg(dir.join("wallet.kwl"))
        .args(["--type", "kwallet"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .failure()
        .stderr(predicates::str::contains("not a regular file"))
        .stderr(predicates::str::contains("missing KWallet .salt sidecar"));
}

#[test]
fn kwallet_explicit_companion_replaces_the_implicit_sidecar() {
    let dir = scratch("kwallet-explicit-salt");
    std::fs::write(dir.join("wallet.salt"), b"wrong").unwrap();
    let artifact = Artifact::from_file(&dir.join("wallet.kwl"))
        .unwrap()
        .with_member(
            "salt",
            extract::FileSource::open(&fixture("modern.salt")).unwrap(),
        );
    assert_eq!(artifact.members().len(), 2);
    assert_eq!(
        artifact.member("salt").unwrap().len(),
        std::fs::metadata(fixture("modern.salt")).unwrap().len()
    );
}
