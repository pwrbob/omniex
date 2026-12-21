//! Probes must decide from bounded reads.
//!
//! Auto-detection gives each probe a fixed read budget. A probe that reads
//! the whole artifact exceeds it on any large file, so the format is never
//! recognized there, and on unrelated large files the probe reports a
//! spurious "maybe" that clutters every detection message.

use omniex::extract::{self, Artifact, Selection};

/// Deterministic noise that matches no format's signature.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Probes still reading more than their budget; remove each as it is fixed.
const PENDING: &[&str] = &[
    "rar3p",
    "rar3hp",
    "rar5",
    "sevenzip",
    "pdf",
    "office",
    "office2016-sheetprotection",
    "oldoffice",
];

#[test]
fn large_unrelated_input_is_rejected_by_every_probe() {
    let artifact = Artifact::from_bytes("blob.noise", noise(4 << 20));
    let Selection::Unconfirmed(candidates) = extract::select(extract::EXTRACTORS, &artifact) else {
        return;
    };
    // Formats without a signature answer "maybe" for any input of the right
    // shape and require --type; they declare it through `exact`.
    let unexpected: Vec<String> = candidates
        .iter()
        .filter(|candidate| candidate.extractor.exact())
        .filter(|candidate| !PENDING.contains(&candidate.extractor.slug()))
        .map(|candidate| format!("{}: {}", candidate.extractor.slug(), candidate.reason))
        .collect();
    assert!(
        unexpected.is_empty(),
        "probes that do not reject 4 MiB of noise:\n{}",
        unexpected.join("\n")
    );
}
