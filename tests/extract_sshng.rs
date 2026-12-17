//! SSH private key extraction special cases taken from ssh2john and the
//! hashcat and John SSH formats.

use base64::Engine;
use omniex::extract::{self, Artifact, ExtractError};
use omniex::{Mode, RenderOptions, Tool};

fn openssh(cipher: &str, rounds: u32, private_len: usize) -> Artifact {
    fn string(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }
    let mut kdf = Vec::new();
    string(&mut kdf, &[0x5a; 16]);
    kdf.extend_from_slice(&rounds.to_be_bytes());

    let mut blob = b"openssh-key-v1\0".to_vec();
    string(&mut blob, cipher.as_bytes());
    string(&mut blob, b"bcrypt");
    string(&mut blob, &kdf);
    blob.extend_from_slice(&1u32.to_be_bytes());
    string(&mut blob, &[0x11; 51]);
    string(&mut blob, &vec![0x22; private_len]);

    let body = base64::engine::general_purpose::STANDARD.encode(blob);
    let pem =
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n");
    Artifact::from_bytes("id", pem.into_bytes())
}

fn legacy(label: &str, dek: &str, iv: &str, body_len: usize) -> Artifact {
    let body = base64::engine::general_purpose::STANDARD.encode(vec![0x33; body_len]);
    let pem = format!(
        "-----BEGIN {label} PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: {dek},{iv}\n\n{body}\n-----END {label} PRIVATE KEY-----\n"
    );
    Artifact::from_bytes("key.pem", pem.into_bytes())
}

fn extract(artifact: &Artifact) -> Result<(String, Vec<Mode>), ExtractError> {
    let values = extract::run(extract::by_slug("sshng").unwrap(), artifact)?;
    assert_eq!(values.len(), 1);
    let render = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    Ok((values[0].render(&render).unwrap(), values[0].modes()))
}

fn invalid(artifact: &Artifact) -> bool {
    matches!(extract(artifact), Err(ExtractError::Invalid(_)))
}

#[test]
fn openssh_bcrypt_keys_offer_hashcat_for_both_aes_modes() {
    for (cipher, id) in [("aes256-ctr", 6), ("aes256-cbc", 2)] {
        let (hash, modes) = extract(&openssh(cipher, 16, 160)).unwrap();
        assert!(hash.starts_with(&format!("$sshng${id}$16$")), "{hash}");
        assert!(hash.ends_with("$16$130"), "{hash}");
        assert!(modes.contains(&Mode::Hashcat(36800)), "{cipher}: {modes:?}");
    }
}

#[test]
fn openssh_rejects_zero_rounds_and_partial_blocks() {
    assert!(
        invalid(&openssh("aes256-ctr", 0, 160)),
        "bcrypt_pbkdf needs at least one round"
    );
    assert!(invalid(&openssh("aes256-ctr", 16, 0)));
    assert!(invalid(&openssh("aes256-cbc", 16, 150)));
}

#[test]
fn legacy_ciphers_map_to_the_john_and_hashcat_ids() {
    let iv8 = "0102030405060708";
    let iv16 = "0102030405060708090a0b0c0d0e0f10";
    for (label, dek, iv, id, mode) in [
        ("RSA", "DES-EDE3-CBC", iv8, 0, 22911),
        ("RSA", "DES-CBC", iv8, 6, 22921),
        ("RSA", "AES-128-CBC", iv16, 1, 22931),
        ("EC", "AES-128-CBC", iv16, 3, 22931),
        ("DSA", "AES-192-CBC", iv16, 4, 22941),
        ("EC", "AES-192-CBC", iv16, 4, 22941),
        ("EC", "AES-256-CBC", iv16, 5, 22951),
    ] {
        let (hash, modes) = extract(&legacy(label, dek, iv, 1200)).unwrap();
        assert!(
            hash.starts_with(&format!("$sshng${id}$")),
            "{label} {dek}: {hash}"
        );
        assert!(
            modes.contains(&Mode::Hashcat(mode)),
            "{label} {dek}: {modes:?}"
        );
    }
}

#[test]
fn legacy_iv_and_body_must_fit_the_cipher_block() {
    assert!(invalid(&legacy(
        "RSA",
        "AES-256-CBC",
        "0102030405060708",
        1200
    )));
    assert!(invalid(&legacy(
        "RSA",
        "DES-EDE3-CBC",
        "0102030405060708090a0b0c0d0e0f10",
        1200
    )));
    assert!(invalid(&legacy(
        "RSA",
        "AES-128-CBC",
        "0102030405060708090a0b0c0d0e0f10",
        1201
    )));
    assert!(invalid(&legacy("RSA", "DES-CBC", "0102030405060708", 1204)));
}
