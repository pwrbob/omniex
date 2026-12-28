//! Limits shared by the NetIQ SSPR types.

use crate::Mode;

/// Longest salt John's `sspr` reads.
const JOHN_MAX_SALT: usize = 1500;

/// Modes of a `$sspr$` hash. hashcat's modules match the iteration count as
/// part of the signature and read salts of one length; John reads any count.
pub(super) fn modes(
    john: impl IntoIterator<Item = Mode>,
    (mode, iterations, salt_len): (u32, u32, usize),
    actual_iterations: u32,
    salt: &str,
) -> Vec<Mode> {
    let base64 = salt
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    let mut modes = Vec::new();
    if actual_iterations == iterations && salt.len() == salt_len && base64 {
        modes.push(Mode::Hashcat(mode));
    }
    if salt.len() <= JOHN_MAX_SALT {
        modes.extend(john);
    }
    modes
}

/// The mode of a PBKDF2 hash, if hashcat loads the iteration count.
pub(super) fn pbkdf2_modes(mode: u32, iterations: u32) -> Vec<Mode> {
    if iterations == 100_000 {
        vec![Mode::Hashcat(mode)]
    } else {
        Vec::new()
    }
}
