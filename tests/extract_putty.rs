//! PuTTY key extraction special cases taken from putty2john and John's
//! PuTTY format.

use base64::Engine;
use omniex::extract::{self, Artifact, ExtractError};
use omniex::{RenderOptions, Tool};

const MAC: &str = "0123456789abcdef0123456789abcdef01234567";

fn ppk(version: u8, comment: &str, mac_line: &str, private_len: usize) -> Artifact {
    let b64 = |len: usize| base64::engine::general_purpose::STANDARD.encode(vec![0x41; len]);
    let text = format!(
        "PuTTY-User-Key-File-{version}: ssh-rsa\r\nEncryption: aes256-cbc\r\nComment: {comment}\r\nPublic-Lines: 1\r\n{}\r\nPrivate-Lines: 1\r\n{}\r\n{mac_line}\r\n",
        b64(39),
        b64(private_len),
    );
    Artifact::from_bytes("key.ppk", text.into_bytes())
}

fn john(artifact: &Artifact) -> Result<String, ExtractError> {
    let values = extract::run(extract::by_slug("putty").unwrap(), artifact)?;
    assert_eq!(values.len(), 1);
    let render = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    Ok(values[0].render(&render).unwrap())
}

fn invalid(artifact: &Artifact) -> bool {
    matches!(john(artifact), Err(ExtractError::Invalid(_)))
}

#[test]
fn the_comment_is_kept_verbatim_because_the_mac_covers_it() {
    let hash = john(&ppk(2, " padded key  ", &format!("Private-MAC: {MAC}"), 48)).unwrap();
    assert!(
        hash.ends_with("*ssh-rsa*aes256-cbc* padded key  "),
        "{hash:?}"
    );
}

#[test]
fn the_mac_is_forty_hex_digits_rendered_lowercase() {
    let upper = john(&ppk(
        2,
        "c",
        &format!("Private-MAC: {}", MAC.to_uppercase()),
        48,
    ))
    .unwrap();
    assert!(upper.contains(&format!("*{MAC}*")), "{upper}");
    assert!(invalid(&ppk(2, "c", "Private-MAC: 0123", 48)));
    assert!(invalid(&ppk(
        2,
        "c",
        &format!("Private-MAC: {}zz", &MAC[2..]),
        48
    )));
}

#[test]
fn private_hash_is_only_valid_in_version_one_files() {
    let old = john(&ppk(1, "c", &format!("Private-Hash: {MAC}"), 48)).unwrap();
    assert!(old.starts_with("$putty$1*16*0*1*"), "{old}");
    assert!(invalid(&ppk(2, "c", &format!("Private-Hash: {MAC}"), 48)));
}

#[test]
fn the_private_blob_must_be_whole_aes_blocks() {
    assert!(invalid(&ppk(2, "c", &format!("Private-MAC: {MAC}"), 50)));
}

#[test]
fn a_comment_with_the_field_separator_is_refused() {
    let key = ppk(2, "a*b", &format!("Private-MAC: {MAC}"), 48);
    assert!(matches!(john(&key), Err(ExtractError::Unsupported(_))));
}
