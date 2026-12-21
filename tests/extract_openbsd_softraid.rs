//! OpenBSD softraid crypto extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{Mode, RenderOptions, Tool};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/openbsd-softraid")
        .join(name)
}

fn artifact(name: &str) -> Artifact {
    Artifact::from_bytes(name, std::fs::read(fixture(name)).unwrap())
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn softraid_probe_requires_the_raid_type_and_layout() {
    let extractor = extract::by_slug("openbsd-softraid").expect("softraid extractor");
    for name in ["pbkdf2.img", "bcrypt.img"] {
        assert!(matches!(
            extractor.probe(&artifact(name)),
            Probe::Yes(reason) if reason == "OpenBSD softraid crypto metadata"
        ));
    }
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", vec![0; 4096])),
        Probe::No
    );
}

#[test]
fn softraid_extracts_both_kdfs() {
    let extractor = extract::by_slug("openbsd-softraid").expect("softraid extractor");
    for (name, mode) in [
        ("pbkdf2.img", Mode::Hashcat(38800)),
        ("bcrypt.img", Mode::Hashcat(38810)),
    ] {
        let hashes = extractor.extract(&artifact(name)).expect("extract");
        assert_eq!(hashes.len(), 1);
        assert_eq!(
            hashes[0]
                .render(&RenderOptions {
                    tool: Tool::John,
                    ..RenderOptions::default()
                })
                .unwrap(),
            std::fs::read_to_string(fixture(&name.replace(".img", ".hash")))
                .unwrap()
                .trim_end()
        );
        assert!(hashes[0].modes().contains(&mode));
    }
}

#[test]
fn softraid_auto_detects_and_reports_json() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("pbkdf2.img"))
        .output()
        .unwrap();
    assert!(auto.status.success());

    let json = omniex()
        .arg("extract")
        .arg("--all")
        .arg(fixture("pbkdf2.img"))
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(json.status.success());
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["results"][0]["type"], "openbsd-softraid");
}

#[test]
fn softraid_rejects_invalid_type_kdf_and_truncation() {
    let extractor = extract::by_slug("openbsd-softraid").expect("softraid extractor");
    let data = std::fs::read(fixture("pbkdf2.img")).unwrap();

    let mut wrong_type = data.clone();
    wrong_type[72] = b'X';
    assert!(
        extractor
            .extract(&Artifact::from_bytes("type", wrong_type))
            .is_err()
    );

    let mut wrong_kdf = data.clone();
    wrong_kdf[2416..2420].copy_from_slice(&9u32.to_le_bytes());
    assert!(
        extractor
            .extract(&Artifact::from_bytes("kdf", wrong_kdf))
            .is_err()
    );

    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..2000].to_vec()))
            .is_err()
    );
}

fn md5(data: &[u8]) -> Vec<u8> {
    let mut hasher = pgp::crypto::hash::HashAlgorithm::MD5.new_hasher().unwrap();
    hasher.update(data);
    hasher.finish()
}

/// The fixture's metadata block, optionally byte-swapped and edited, with its
/// MD5 recomputed.
fn metadata(big_endian: bool, edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut block = std::fs::read(fixture("pbkdf2.img")).unwrap()[..64 * 512].to_vec();
    edit(&mut block);
    if big_endian {
        for offset in [
            0usize, 8, 12, 32, 36, 40, 44, 48, 52, 260, 264, 284, 288, 292, 2412, 2416, 2420, 2668,
        ] {
            let width = if offset == 0 { 8 } else { 4 };
            block[offset..offset + width].reverse();
        }
    }
    let digest = md5(&block[..96]);
    block[96..112].copy_from_slice(&digest);
    block
}

#[test]
fn softraid_finds_the_passphrase_volume_wherever_the_disk_holds_it() {
    let extractor = extract::by_slug("openbsd-softraid").expect("softraid extractor");
    let render = |data: Vec<u8>| {
        extractor
            .extract(&Artifact::from_bytes("disk.img", data))
            .map(|values| values[0].render(&RenderOptions::default()).unwrap())
    };
    let expected = render(std::fs::read(fixture("pbkdf2.img")).unwrap()).unwrap();

    let key_disk = metadata(false, |block| {
        block[2416..2420].copy_from_slice(&2u32.to_le_bytes())
    });
    let mut disk = vec![0u8; 3 * 1024 * 1024];
    disk[512 * 100..512 * 100 + key_disk.len()].copy_from_slice(&key_disk);
    let volume = metadata(false, |_| {});
    disk[512 * 2000..512 * 2000 + volume.len()].copy_from_slice(&volume);
    assert_eq!(
        render(disk).unwrap(),
        expected,
        "the key disk volume is passed over"
    );

    assert_eq!(
        render(metadata(true, |_| {})).unwrap(),
        expected,
        "big-endian metadata"
    );

    let mut damaged = metadata(false, |_| {});
    damaged[50] ^= 1;
    assert!(
        render(damaged).is_err(),
        "metadata whose MD5 does not match"
    );

    assert!(matches!(
        extractor.extract(&Artifact::from_bytes("keydisk.img", key_disk)),
        Err(extract::ExtractError::Unsupported(reason)) if reason.contains("key disk")
    ));
}
