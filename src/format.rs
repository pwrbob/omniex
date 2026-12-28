//! Formatting helpers used by generated `describe` implementations.

pub use omniex_core::format::hex;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

/// Formats bytes as standard base64 with padding.
#[must_use]
pub fn base64(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

/// Formats bytes as standard base64 without padding.
#[must_use]
pub fn base64_no_pad(bytes: impl AsRef<[u8]>) -> String {
    STANDARD_NO_PAD.encode(bytes)
}

/// Formats bytes as passlib's adapted base64: the standard alphabet with `.`
/// for `+` and no padding.
#[must_use]
pub fn adapted_base64(bytes: impl AsRef<[u8]>) -> String {
    STANDARD_NO_PAD.encode(bytes).replace('+', ".")
}

/// Formats a crypt(3) line in the format of SHA-crypt.
#[must_use]
pub fn rounds_crypt(tag: &str, rounds: Option<u32>, salt: &str, digest: &str) -> String {
    match rounds {
        Some(rounds) => format!("{tag}rounds={rounds}${salt}${digest}"),
        None => format!("{tag}{salt}${digest}"),
    }
}

/// Formats John's `$dynamic_<number>$<digest>$<salt>`, with a salt that could
/// be misread written as `HEX$` and hexadecimal digits.
#[must_use]
pub fn dynamic_line(number: u32, digest: &str, salt: &[u8]) -> String {
    let plain = salt
        .iter()
        .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'$' | b':'));
    if plain {
        return format!(
            "$dynamic_{number}${digest}${}",
            String::from_utf8_lossy(salt)
        );
    }
    format!("$dynamic_{number}${digest}$HEX${}", hex(salt))
}
