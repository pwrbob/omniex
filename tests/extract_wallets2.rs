//! MetaMask, Exodus, Bisq, and Cardano wallet extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{RenderOptions, Tool};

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

fn expected(kind: &str, name: &str) -> String {
    std::fs::read_to_string(fixture(kind, name))
        .unwrap()
        .trim_end()
        .to_owned()
}

#[test]
fn wallet_probes_are_structural() {
    for (slug, kind, name) in [
        ("metamask", "metamask", "vault.json"),
        ("metamask-mobile", "metamask-mobile", "vault.json"),
        ("exodus", "exodus", "seed.seco"),
        ("bisq", "bisq", "bisq.wallet"),
        ("cardano-byron", "cardano-byron", "secret.key"),
    ] {
        let extractor = extract::by_slug(slug).expect("wallet extractor");
        assert!(matches!(
            extractor.probe(&artifact(kind, name)),
            Probe::Yes(_)
        ));
        assert!(
            matches!(
                extractor.probe(&Artifact::from_bytes("plain", b"not a wallet".to_vec())),
                Probe::No
            ),
            "{slug}"
        );
    }
}

#[test]
fn metamask_desktop_and_mobile_render_their_serializations() {
    let desktop = extract::by_slug("metamask").expect("MetaMask extractor");
    assert_eq!(
        desktop
            .extract(&artifact("metamask", "vault.json"))
            .unwrap()[0]
            .render(&RenderOptions::default())
            .unwrap(),
        expected("metamask", "vault.hash")
    );

    let mobile = extract::by_slug("metamask-mobile").expect("MetaMask mobile extractor");
    assert_eq!(
        mobile
            .extract(&artifact("metamask-mobile", "vault.json"))
            .unwrap()[0]
            .render(&RenderOptions::default())
            .unwrap(),
        expected("metamask-mobile", "vault.hash")
    );

    assert!(
        desktop
            .extract(&artifact("metamask-mobile", "vault.json"))
            .is_err()
    );
    assert!(mobile.extract(&artifact("metamask", "vault.json")).is_err());
}

#[test]
fn exodus_bisq_and_cardano_extract_reference_hashes() {
    let exodus = extract::by_slug("exodus").expect("Exodus extractor");
    assert_eq!(
        exodus.extract(&artifact("exodus", "seed.seco")).unwrap()[0]
            .render(&RenderOptions::default())
            .unwrap(),
        expected("exodus", "seed.hash")
    );

    let bisq = extract::by_slug("bisq").expect("Bisq extractor");
    assert_eq!(
        bisq.extract(&artifact("bisq", "bisq.wallet")).unwrap()[0]
            .render(&RenderOptions::default())
            .unwrap(),
        expected("bisq", "bisq.hash")
    );

    let cardano = extract::by_slug("cardano-byron").expect("Cardano extractor");
    assert_eq!(
        cardano
            .extract(&artifact("cardano-byron", "secret.key"))
            .unwrap()[0]
            .render(&RenderOptions {
                tool: Tool::John,
                ..RenderOptions::default()
            })
            .unwrap(),
        expected("cardano-byron", "secret.hash")
    );
}

#[test]
fn wallet_files_auto_detect_without_type_hints() {
    for (kind, name, format) in [
        ("metamask", "vault.json", "hashcat"),
        ("metamask-mobile", "vault.json", "hashcat"),
        ("exodus", "seed.seco", "hashcat"),
        ("bisq", "bisq.wallet", "hashcat"),
    ] {
        let output = omniex()
            .arg("extract")
            .arg(fixture(kind, name))
            .args(["--tool", format])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{kind}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let output = omniex()
        .arg("extract")
        .arg(fixture("cardano-byron", "secret.key"))
        .args(["--tool", "john"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        expected("cardano-byron", "secret.hash")
    );
}

#[test]
fn truncated_wallets_are_rejected() {
    for (slug, kind, name) in [
        ("metamask", "metamask", "vault.json"),
        ("metamask-mobile", "metamask-mobile", "vault.json"),
        ("exodus", "exodus", "seed.seco"),
        ("bisq", "bisq", "bisq.wallet"),
        ("cardano-byron", "cardano-byron", "secret.key"),
    ] {
        let data = std::fs::read(fixture(kind, name)).unwrap();
        let extractor = extract::by_slug(slug).expect("wallet extractor");
        assert!(
            extractor
                .extract(&Artifact::from_bytes(name, data[..data.len() / 2].to_vec()))
                .is_err(),
            "{slug}"
        );
    }
}

#[test]
fn cardano_keys_must_have_the_encrypted_secret_key_length() {
    let extractor = extract::by_slug("cardano-byron").expect("Cardano extractor");
    let secret = |esk_len: usize| {
        let mut esk = vec![0x58];
        if esk_len > 0xff {
            unreachable!();
        }
        esk.push(esk_len as u8);
        esk.extend(std::iter::repeat_n(0x11, esk_len));
        let mut data = vec![0x84, 0x00, 0x00];
        data.extend_from_slice(&[0x81, 0x82]);
        data.extend_from_slice(&esk);
        data.push(0x40);
        data.push(0x80);
        Artifact::from_bytes("secret.key", data)
    };
    let values = extractor.extract(&secret(128)).unwrap();
    assert_eq!(values.len(), 1);
    for len in [64, 127, 129] {
        assert!(
            matches!(
                extractor.extract(&secret(len)),
                Err(extract::ExtractError::Invalid(_))
            ),
            "{len}-byte key"
        );
    }
}

#[test]
fn metamask_vaults_keep_their_own_iteration_count() {
    use base64::Engine;
    let b64 = |len: usize, fill: u8| {
        base64::engine::general_purpose::STANDARD.encode(
            (0..len)
                .map(|i| fill.wrapping_add(i as u8))
                .collect::<Vec<_>>(),
        )
    };
    let vault = |iterations: Option<u32>| {
        let mut vault = serde_json::json!({
            "data": b64(200, 1),
            "iv": b64(16, 2),
            "salt": b64(32, 3),
        });
        if let Some(iterations) = iterations {
            vault["keyMetadata"] =
                serde_json::json!({"algorithm": "PBKDF2", "params": {"iterations": iterations}});
        }
        let text = serde_json::json!({"vault": vault.to_string()}).to_string();
        Artifact::from_bytes("vault.json", text.into_bytes())
    };
    let extractor = extract::by_slug("metamask").expect("MetaMask extractor");
    let hash = |artifact: Artifact| {
        extractor
            .extract(&artifact)
            .map(|values| values[0].render(&RenderOptions::default()).unwrap())
    };
    assert!(
        hash(vault(Some(600_000)))
            .unwrap()
            .starts_with("$metamask$rounds=600000$")
    );
    assert!(!hash(vault(None)).unwrap().contains("rounds="));
    assert!(!hash(vault(Some(10_000))).unwrap().contains("rounds="));
    assert!(hash(vault(Some(0))).is_err());

    let rendered = hash(vault(Some(600_000))).unwrap();
    let reparsed = omniex::registry::parse(
        omniex::registry::by_slug("metamask").unwrap(),
        &rendered,
        &omniex::ParseOptions::default(),
    )
    .unwrap();
    assert_eq!(
        reparsed.render(&RenderOptions::default()).unwrap(),
        rendered
    );
}
