//! Ethereum, Blockchain, and Electrum wallet extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{Mode, RenderOptions};

fn fixture(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(kind)
        .join("wallet.json")
}

fn artifact(kind: &str) -> Artifact {
    Artifact::from_bytes("wallet.json", std::fs::read(fixture(kind)).unwrap())
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn wallet_probes_select_the_right_variant() {
    for (kind, slug) in [
        ("ethereum-pbkdf2", "ethereum-pbkdf2"),
        ("ethereum-scrypt", "ethereum-scrypt"),
        ("ethereum-presale", "ethereum-presale"),
        ("blockchain", "blockchain"),
        ("electrum", "electrum"),
    ] {
        let extractor = extract::by_slug(slug).expect("wallet extractor");
        assert!(
            matches!(extractor.probe(&artifact(kind)), Probe::Yes(_)),
            "{kind}"
        );
        assert_eq!(
            extractor.probe(&Artifact::from_bytes("bad", b"not json".to_vec())),
            Probe::No
        );
    }
}

#[test]
fn wallet_extractors_match_their_fixtures() {
    for (kind, slug, mode) in [
        ("ethereum-pbkdf2", "ethereum-pbkdf2", Mode::Hashcat(15600)),
        ("ethereum-scrypt", "ethereum-scrypt", Mode::Hashcat(15700)),
        ("ethereum-presale", "ethereum-presale", Mode::Hashcat(16300)),
        ("blockchain", "blockchain", Mode::Hashcat(15200)),
        ("electrum", "electrum", Mode::Hashcat(16600)),
    ] {
        let extractor = extract::by_slug(slug).expect("wallet extractor");
        let hashes = extractor.extract(&artifact(kind)).expect("extract");
        assert_eq!(hashes.len(), 1);
        assert_eq!(
            hashes[0].render(&RenderOptions::default()).unwrap(),
            std::fs::read_to_string(fixture(kind).with_file_name("wallet.hash"))
                .unwrap()
                .trim_end()
        );
        assert!(hashes[0].modes().contains(&mode), "{slug}");
    }
}

#[test]
fn wallet_files_auto_detect_and_report_json() {
    for (kind, slug) in [
        ("ethereum-pbkdf2", "ethereum-pbkdf2"),
        ("ethereum-scrypt", "ethereum-scrypt"),
        ("ethereum-presale", "ethereum-presale"),
        ("blockchain", "blockchain"),
        ("electrum", "electrum"),
    ] {
        let auto = omniex().arg("extract").arg(fixture(kind)).output().unwrap();
        assert!(auto.status.success(), "{kind}");

        let json = omniex()
            .arg("extract")
            .arg("--all")
            .arg(fixture(kind))
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(json.status.success(), "{kind}");
        let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(value["results"][0]["type"], slug);
    }
}

#[test]
fn wallet_extractors_reject_wrong_variants_and_bad_fields() {
    let scrypt = extract::by_slug("ethereum-scrypt").expect("scrypt extractor");
    assert!(scrypt.extract(&artifact("ethereum-pbkdf2")).is_err());
    let pbkdf2 = extract::by_slug("ethereum-pbkdf2").expect("pbkdf2 extractor");
    assert!(pbkdf2.extract(&artifact("ethereum-scrypt")).is_err());
    let electrum = extract::by_slug("electrum").expect("Electrum extractor");
    assert!(
        electrum
            .extract(&Artifact::from_bytes(
                "bad.json",
                b"{\"use_encryption\":false}".to_vec()
            ))
            .is_err()
    );
}

#[test]
fn blockchain_v1_wallets_are_the_encrypted_blob_not_plaintext_json() {
    use base64::Engine;
    let extractor = extract::by_slug("blockchain").expect("blockchain extractor");
    let blob: Vec<u8> = (0u8..48).collect();
    let expected = format!("$blockchain$48${}", hex::encode(&blob));
    let render = |artifact: &Artifact| {
        extractor.extract(artifact).unwrap()[0]
            .render(&RenderOptions {
                tool: omniex::Tool::John,
                ..RenderOptions::default()
            })
            .unwrap()
    };

    let text = base64::engine::general_purpose::STANDARD.encode(&blob);
    let aes_json = Artifact::from_bytes("wallet.aes.json", format!("{text}\n").into_bytes());
    assert_eq!(render(&aes_json), expected);
    assert!(matches!(extractor.probe(&aes_json), Probe::Maybe(_)));

    let raw = Artifact::from_bytes("wallet.bin", blob.clone());
    assert_eq!(render(&raw), expected);
    assert_eq!(extractor.probe(&raw), Probe::No, "raw blobs need --type");

    for unusable in [
        br#"{"guid":"0b3d8b7a-1111-2222-3333-444455556666","sharedKey":"x"}"#.to_vec(),
        blob[..40].to_vec(),
        blob[..16].to_vec(),
    ] {
        let artifact = Artifact::from_bytes("wallet", unusable);
        assert_eq!(extractor.probe(&artifact), Probe::No);
        assert!(extractor.extract(&artifact).is_err());
    }
}

#[test]
fn electrum_reads_every_wallet_layout_electrum2john_does() {
    use base64::Engine;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let extractor = extract::by_slug("electrum").expect("Electrum extractor");
    let hash = |body: String| {
        extractor
            .extract(&Artifact::from_bytes("wallet", body.into_bytes()))
            .map(|values| {
                values[0]
                    .render(&RenderOptions {
                        tool: omniex::Tool::John,
                        ..RenderOptions::default()
                    })
                    .unwrap()
            })
    };
    let iv = [0x11u8; 16];
    let block = [0x22u8; 16];
    let expect = |version: u8| {
        format!(
            "$electrum${version}*{}*{}",
            hex::encode(iv),
            hex::encode(block)
        )
    };
    let seed = [&iv[..], &block[..], &[0x33; 32][..]].concat();
    let xprv = [&iv[..], &block[..], &[0x44; 96][..]].concat();
    let imported = [&[0x55; 48][..], &iv[..], &block[..]].concat();

    let literal = format!(
        "{{'seed_version': 4, 'use_encryption': True, 'seed': '{}', 'labels': {{'a': \"Bob's\"}}}}",
        b64(&seed)
    );
    assert_eq!(
        hash(literal).unwrap(),
        expect(1),
        "Electrum 1.x dict literal"
    );
    assert!(
        hash(format!(
            "{{'seed_version': 4, 'use_encryption': False, 'seed': '{}'}}",
            b64(&seed)
        ))
        .is_err()
    );

    let upgraded = format!(
        r#"{{"wallet_type": "old", "seed_version": 4, "seed": "{}"}}"#,
        b64(&seed)
    );
    assert_eq!(hash(upgraded).unwrap(), expect(1));

    let multisig = format!(
        r#"{{"wallet_type": "2of3", "seed_version": 17, "use_encryption": true, "x1/": {{"type": "hardware"}}, "x2/": {{"type": "bip32", "xprv": "{}"}}}}"#,
        b64(&xprv)
    );
    assert_eq!(hash(multisig).unwrap(), expect(2));

    let keypairs = format!(
        r#"{{"wallet_type": "imported", "seed_version": 17, "use_encryption": true, "keystore": {{"type": "imported", "keypairs": {{"pub": "{}"}}}}}}"#,
        b64(&imported)
    );
    assert_eq!(
        hash(keypairs).unwrap(),
        expect(3),
        "imported keys must not panic"
    );

    let accounts = format!(
        r#"{{"wallet_type": "imported", "seed_version": 11, "use_encryption": true, "accounts": {{"/x": {{"imported": {{"1Addr": ["pub", "{}"]}}}}}}}}"#,
        b64(&imported)
    );
    assert_eq!(hash(accounts).unwrap(), expect(3));

    let ecies = |ciphertext: usize| {
        let mut blob = b"BIE1".to_vec();
        blob.extend_from_slice(&[0x02; 33]);
        blob.extend((0..ciphertext).map(|index| index as u8));
        blob.extend_from_slice(&[0x77; 32]);
        b64(&blob)
    };
    let v4 = hash(ecies(64)).unwrap();
    assert!(
        v4.starts_with(&format!("$electrum$4*{}*42494531", "02".repeat(33))),
        "{v4}"
    );
    assert!(v4.ends_with(&format!("*{}", "77".repeat(32))), "{v4}");
    let v5 = hash(ecies(20_000)).unwrap();
    let fields: Vec<&str> = v5.split('*').collect();
    assert!(v5.starts_with("$electrum$5*"), "{v5}");
    assert_eq!(
        fields[2].len(),
        2048,
        "version 5 keeps the first 1024 ciphertext bytes"
    );
    assert!(fields[2].starts_with("000102"));
}
