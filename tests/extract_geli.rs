//! FreeBSD GELI metadata extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{Mode, RenderOptions, Tool};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/geli")
        .join(name)
}

fn artifact() -> Artifact {
    Artifact::from_bytes("sample.img", std::fs::read(fixture("sample.img")).unwrap())
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn geli_probe_requires_metadata_in_the_last_kibibyte() {
    let extractor = extract::by_slug("geli").expect("GELI extractor");
    assert!(matches!(
        extractor.probe(&artifact()),
        Probe::Yes(reason) if reason == "GELI metadata"
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", vec![0; 4096])),
        Probe::No
    );
}

#[test]
fn geli_extracts_metadata_fields() {
    let extractor = extract::by_slug("geli").expect("GELI extractor");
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
    assert!(hashes[0].modes().contains(&Mode::Hashcat(38700)));
    assert!(hashes[0].modes().contains(&Mode::John("geli")));
}

#[test]
fn geli_auto_detects_and_reports_json() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("sample.img"))
        .output()
        .unwrap();
    assert!(auto.status.success());

    let json = omniex()
        .arg("extract")
        .arg("--all")
        .arg(fixture("sample.img"))
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(json.status.success());
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["results"][0]["type"], "geli");
}

#[test]
fn geli_rejects_unsupported_and_truncated_metadata() {
    let extractor = extract::by_slug("geli").expect("GELI extractor");
    let data = std::fs::read(fixture("sample.img")).unwrap();

    let mut bad_ealgo = data.clone();
    bad_ealgo[3584 + 24] = 99;
    assert!(
        extractor
            .extract(&Artifact::from_bytes("bad", bad_ealgo))
            .is_err()
    );

    let truncated = data[..3700].to_vec();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", truncated))
            .is_err()
    );
}

/// The fixture's metadata with `edit` applied and its MD5 recomputed.
fn metadata(edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let data = std::fs::read(fixture("sample.img")).unwrap();
    let mut sector = data[3584..4096].to_vec();
    edit(&mut sector);
    let mut hasher = pgp::crypto::hash::HashAlgorithm::MD5.new_hasher().unwrap();
    hasher.update(&sector[..495]);
    sector[495..511].copy_from_slice(&hasher.finish());
    sector
}

#[test]
fn geli_finds_the_metadata_wherever_geli_writes_it() {
    let extractor = extract::by_slug("geli").expect("GELI extractor");
    let expected = extractor.extract(&artifact()).unwrap()[0]
        .render(&RenderOptions::default())
        .unwrap();
    let render = |data: Vec<u8>| {
        extractor
            .extract(&Artifact::from_bytes("disk", data))
            .map(|values| values[0].render(&RenderOptions::default()).unwrap())
    };

    let mut four_k = vec![0u8; 16 * 4096];
    let start = four_k.len() - 4096;
    four_k[start..start + 512].copy_from_slice(&metadata(|_| {}));
    assert_eq!(render(four_k).unwrap(), expected, "4 KiB sector provider");

    let mut backup = metadata(|_| {});
    backup.resize(512, 0);
    assert_eq!(render(backup).unwrap(), expected, "geli backup file");

    let mut damaged = metadata(|_| {});
    damaged[100] ^= 1;
    assert!(matches!(
        extractor.extract(&Artifact::from_bytes("disk", damaged)),
        Err(extract::ExtractError::Invalid(reason)) if reason.contains("MD5")
    ));

    let keyfile_only = metadata(|sector| sector[43..47].copy_from_slice(&(-1i32).to_le_bytes()));
    let no_keys = metadata(|sector| sector[42] = 0);
    for refused in [keyfile_only, no_keys] {
        assert!(matches!(
            extractor.extract(&Artifact::from_bytes("disk", refused)),
            Err(extract::ExtractError::Unsupported(_))
        ));
    }

    let camellia = metadata(|sector| sector[24..26].copy_from_slice(&21u16.to_le_bytes()));
    assert!(render(camellia).unwrap().starts_with("$geli$0$7$21$"));
}
