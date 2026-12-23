//! MultiBit, BitShares, and ADXCSOUF extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Extractor, Probe};
use omniex::{Mode, RenderOptions, Tool};

fn fixture(kind: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(kind)
        .join(name)
}

fn artifact(kind: &str, name: &str) -> Artifact {
    Artifact::from_bytes(name, std::fs::read(fixture(kind, name)).unwrap())
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn multibit_probes_distinguish_key_and_hd_files() {
    let key = extract::by_slug("multibit").expect("MultiBit key extractor");
    assert!(matches!(
        key.probe(&artifact("multibit", "classic.key")),
        Probe::Yes(reason) if reason == "MultiBit Classic key file"
    ));
    let hd = extract::by_slug("multibit-hd").expect("MultiBit HD extractor");
    assert!(matches!(
        hd.probe(&artifact("multibit", "wallet.wallet.aes")),
        Probe::Maybe(reason) if reason.contains("extension")
    ));
    assert!(!hd.exact());
}

#[test]
fn multibit_probe_rejects_a_multibyte_character_at_the_key_boundary() {
    let key = extract::by_slug("multibit").expect("MultiBit key extractor");
    let text = format!("{}\u{e9}{}", "A".repeat(63), "A".repeat(8));
    assert_eq!(
        key.probe(&Artifact::from_bytes("wallet.key", text.into_bytes())),
        Probe::No
    );
}

#[test]
fn multibit_extracts_classic_and_hd_serializations() {
    let key = extract::by_slug("multibit").expect("MultiBit key extractor");
    let hashes = key
        .extract(&artifact("multibit", "classic.key"))
        .expect("extract classic");
    assert_eq!(
        hashes[0].render(&RenderOptions::default()).unwrap(),
        std::fs::read_to_string(fixture("multibit", "classic.hash"))
            .unwrap()
            .trim_end()
    );
    assert!(hashes[0].modes().contains(&Mode::Hashcat(22500)));

    let hd = extract::by_slug("multibit-hd").expect("MultiBit HD extractor");
    let hashes = hd
        .extract(&artifact("multibit", "wallet.wallet.aes"))
        .expect("extract HD");
    assert_eq!(
        hashes[0].render(&RenderOptions::default()).unwrap(),
        std::fs::read_to_string(fixture("multibit", "wallet.hash"))
            .unwrap()
            .trim_end()
    );
}

#[test]
fn bitshares_backup_requires_explicit_type_and_round_trips() {
    let extractor = extract::by_slug("bitshares-payload").expect("BitShares extractor");
    assert!(matches!(
        extractor.probe(&artifact("bitshares-payload", "backup.bin")),
        Probe::Maybe(reason) if reason.contains("signature")
    ));
    assert_eq!(john(extractor, "backup.bin"), expected_lines("backup.hash"));

    let auto = omniex()
        .arg("extract")
        .arg(fixture("bitshares-payload", "backup.bin"))
        .output()
        .unwrap();
    assert_eq!(auto.status.code(), Some(1));
}

#[test]
fn bitshares_sqlite_wallet_yields_every_wallet_key() {
    let extractor = extract::by_slug("bitshares-payload").expect("BitShares extractor");
    assert!(matches!(
        extractor.probe(&artifact("bitshares-payload", "wallet.sqlite")),
        Probe::Yes(reason) if reason.contains("SQLite")
    ));
    assert_eq!(
        john(extractor, "wallet.sqlite"),
        expected_lines("wallet.hash")
    );
}

#[test]
fn bitshares_payload_rejects_what_john_cannot_load() {
    let extractor = extract::by_slug("bitshares-payload").expect("BitShares extractor");
    let backup = std::fs::read(fixture("bitshares-payload", "backup.bin")).unwrap();
    let mut no_key = backup.clone();
    no_key[0] = 0x04;
    let mut too_large = backup.clone();
    too_large.resize(1024 + 16, 0);
    for (name, data) in [
        ("empty", Vec::new()),
        ("short", backup[..33 + 16 * 13].to_vec()),
        ("partial block", backup[..backup.len() - 1].to_vec()),
        ("no public key", no_key),
        ("too large", too_large),
    ] {
        let artifact = Artifact::from_bytes("backup.bin", data);
        assert_eq!(extractor.probe(&artifact), Probe::No, "{name}");
        assert!(extractor.extract(&artifact).is_err(), "{name}");
    }

    let mut keyless = b"SQLite format 3\0".to_vec();
    keyless.resize(4096, 0);
    let keyless = Artifact::from_bytes("wallet.sqlite", keyless);
    assert_eq!(extractor.probe(&keyless), Probe::No);
    assert!(extractor.extract(&keyless).is_err());
}

fn john(extractor: &dyn Extractor, name: &str) -> Vec<String> {
    extractor
        .extract(&artifact("bitshares-payload", name))
        .expect("extract")
        .iter()
        .map(|value| {
            value
                .render(&RenderOptions {
                    tool: Tool::John,
                    ..RenderOptions::default()
                })
                .unwrap()
        })
        .collect()
}

fn expected_lines(name: &str) -> Vec<String> {
    std::fs::read_to_string(fixture("bitshares-payload", name))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn adxcrypt_extracts_all_user_records() {
    let extractor = extract::by_slug("adxcrypt").expect("ADX extractor");
    assert!(!extractor.exact());
    assert!(matches!(
        extractor.probe(&artifact("adxcrypt", "ADXCSOUF.DAT")),
        Probe::Maybe(reason) if reason.contains("ADXCSOUF")
    ));
    let hashes = extractor
        .extract(&artifact("adxcrypt", "ADXCSOUF.DAT"))
        .expect("extract");
    assert_eq!(
        hashes
            .iter()
            .map(|value| {
                value
                    .render(&RenderOptions {
                        tool: Tool::John,
                        ..RenderOptions::default()
                    })
                    .unwrap()
            })
            .collect::<Vec<_>>(),
        std::fs::read_to_string(fixture("adxcrypt", "ADXCSOUF.hash"))
            .unwrap()
            .lines()
            .collect::<Vec<_>>()
    );
}

#[test]
fn adxcrypt_needs_an_explicit_type_and_rejects_unrelated_text() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("adxcrypt", "ADXCSOUF.DAT"))
        .args(["--tool", "john"])
        .output()
        .unwrap();
    assert_eq!(auto.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&auto.stderr).contains("has no reliable signature"));

    let typed = omniex()
        .arg("extract")
        .arg(fixture("adxcrypt", "ADXCSOUF.DAT"))
        .args(["--type", "adxcrypt", "--tool", "john"])
        .output()
        .unwrap();
    assert!(typed.status.success());

    let extractor = extract::by_slug("adxcrypt").expect("ADX extractor");
    assert!(
        extractor
            .extract(&Artifact::from_bytes("plain", b"hello world".to_vec()))
            .is_err()
    );
}

#[test]
fn adxcrypt_matches_the_adxcsouf2john_search() {
    let extractor = extract::by_slug("adxcrypt").expect("ADX extractor");
    let hashes = |data: &[u8]| -> Vec<String> {
        match extractor.extract(&Artifact::from_bytes("ADXCSOUF.DAT", data.to_vec())) {
            Ok(values) => values
                .iter()
                .map(|value| value.describe()[0].value.clone())
                .collect(),
            Err(_) => Vec::new(),
        }
    };

    assert_eq!(
        hashes(b"\x01abcdefghij 12345678\x02"),
        ["12345678"],
        "a user run longer than nine characters still yields its record"
    );
    assert_eq!(
        hashes(b"ab 11111111 abc 22222222abcd 33333333"),
        ["22222222", "33333333"]
    );

    let mut padded = vec![b' '; 200];
    padded.extend_from_slice(b"\x01user01 12345678\x02");
    assert!(
        hashes(&padded).is_empty(),
        "space-padded ADXEPW0F files hold a different record type"
    );
}
