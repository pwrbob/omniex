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
