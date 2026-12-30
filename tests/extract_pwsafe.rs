//! Password Safe v3 extraction for hashcat and John.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{RenderOptions, Tool};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/pwsafe-v3")
        .join(name)
}

fn artifact() -> Artifact {
    Artifact::from_bytes(
        "sample.psafe3",
        std::fs::read(fixture("sample.psafe3")).expect("read database"),
    )
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

fn extracted(artifact: &Artifact, tool: Tool) -> Vec<String> {
    let options = RenderOptions {
        tool,
        ..RenderOptions::default()
    };
    extract::run(extract::by_slug("pwsafe").unwrap(), artifact)
        .expect("extract")
        .iter()
        .filter_map(|hash| hash.render(&options).ok())
        .collect()
}

fn expected(name: &str) -> Vec<String> {
    vec![
        std::fs::read_to_string(fixture(name))
            .unwrap()
            .trim_end()
            .to_owned(),
    ]
}

#[test]
fn pwsafe_probe_requires_the_magic_and_the_verification_hash() {
    let extractor = extract::by_slug("pwsafe").expect("pwsafe extractor");
    assert!(matches!(extractor.probe(&artifact()), Probe::Yes(_)));
    for data in [&b"NOPE"[..], b"PWS3", b""] {
        assert_eq!(
            extractor.probe(&Artifact::from_bytes("bad", data.to_vec())),
            Probe::No
        );
    }
}

#[test]
fn pwsafe_renders_one_hash_for_each_tool() {
    assert_eq!(
        extracted(&artifact(), Tool::Hashcat),
        expected("sample.v3.hash")
    );
    assert_eq!(
        extracted(&artifact(), Tool::John),
        expected("sample.john.hash")
    );
}

#[test]
fn pwsafe_is_detected_without_a_type() {
    for (tool, name) in [("hashcat", "sample.v3.hash"), ("john", "sample.john.hash")] {
        let output = omniex()
            .arg("extract")
            .args(["--tool", tool])
            .arg(fixture("sample.psafe3"))
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim_end(),
            expected(name)[0]
        );
    }
}

#[test]
fn a_small_pwsafe_database_is_only_for_john() {
    let data = std::fs::read(fixture("sample.psafe3")).unwrap();
    let small = Artifact::from_bytes("small.psafe3", data[..280].to_vec());
    assert_eq!(extracted(&small, Tool::John), expected("sample.john.hash"));
    assert!(extracted(&small, Tool::Hashcat).is_empty());
    let cut = Artifact::from_bytes("cut.psafe3", data[..71].to_vec());
    assert!(extract::by_slug("pwsafe").unwrap().extract(&cut).is_err());
}
