//! Unix password-file extraction for common crypt schemes.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::RenderOptions;
use omniex::extract::{self, Artifact, Probe};

const SLUGS: &[&str] = &[
    "descrypt",
    "md5crypt",
    "apr1",
    "sha256crypt",
    "sha512crypt",
    "yescrypt",
    "bcrypt",
    "bsdi-crypt",
    "sunmd5",
    "sha1crypt",
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/shadow")
        .join(name)
}

fn artifact() -> Artifact {
    Artifact::from_bytes("shadow", std::fs::read(fixture("shadow")).unwrap())
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn shadow_extractors_select_their_hash_scheme() {
    for slug in SLUGS {
        let extractor = extract::by_slug(slug).expect("shadow extractor");
        assert!(
            matches!(extractor.probe(&artifact()), Probe::Yes(_)),
            "{slug}"
        );
        let hashes = extractor.extract(&artifact()).expect("extract");
        assert_eq!(hashes.len(), 1, "{slug}");
        assert_eq!(
            hashes[0].render(&RenderOptions::default()).unwrap(),
            std::fs::read_to_string(fixture(&format!("{slug}.hash")))
                .unwrap()
                .trim_end(),
            "{slug}"
        );
    }
}

#[test]
fn shadow_file_is_ambiguous_and_all_emits_every_scheme() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("shadow"))
        .output()
        .unwrap();
    assert_eq!(auto.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&auto.stderr).contains("ambiguous artifact"));

    let all = omniex()
        .arg("extract")
        .arg("--all")
        .args(["--format", "json"])
        .arg(fixture("shadow"))
        .output()
        .unwrap();
    assert!(all.status.success());
    let value: serde_json::Value = serde_json::from_slice(&all.stdout).unwrap();
    assert_eq!(value["results"].as_array().unwrap().len(), SLUGS.len());
}

#[test]
fn shadow_extractors_ignore_locked_and_unrelated_entries() {
    let input = Artifact::from_bytes("shadow", b"root:*:1:0:99999:7:::\nuser:!:$1$bad\n".to_vec());
    for slug in SLUGS {
        let extractor = extract::by_slug(slug).expect("shadow extractor");
        assert!(extractor.extract(&input).is_err(), "{slug}");
    }
}

const CRYPT: &str = "$1$salt$aaaaaaaaaaaaaaaaaaaaaa";

fn count(slug: &str, data: &[u8]) -> usize {
    let artifact = Artifact::from_bytes("passwd", data.to_vec());
    extract::by_slug(slug)
        .unwrap()
        .extract(&artifact)
        .map_or(0, |values| values.len())
}

#[test]
fn hashes_of_locked_accounts_are_extracted() {
    let lines = format!(
        "a:!{CRYPT}:1:0:99999:7:::\nb:!!{CRYPT}:1:0:99999:7:::\nc:*LOCKED*{CRYPT}:1:0::0:0::/:\n"
    );
    assert_eq!(count("md5crypt", lines.as_bytes()), 3);
}

#[test]
fn only_the_hash_field_must_be_text() {
    let line = [b"bob:", CRYPT.as_bytes(), b":1:1:Bob M\xfcller:/:/bin/sh\n"].concat();
    assert_eq!(count("md5crypt", &line), 1);
}

#[test]
fn a_word_is_no_certain_password_hash() {
    let probe = |text: &str| {
        let artifact = Artifact::from_bytes("text", text.as_bytes().to_vec());
        extract::by_slug("descrypt").unwrap().probe(&artifact)
    };
    assert!(matches!(probe("understanding\n"), Probe::Maybe(_)));
    assert!(matches!(probe("note: understanding\n"), Probe::Maybe(_)));
    for entry in [
        "user:XXGGkY0.abcde:1000:1000:Name:/home/user:/bin/sh\n",
        "user:XXGGkY0.abcde:18000:0:99999:7:::\n",
    ] {
        assert!(matches!(probe(entry), Probe::Yes(_)), "{entry}");
    }
}
