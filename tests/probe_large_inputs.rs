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
const PENDING: &[&str] = &["pdf", "office", "office2016-sheetprotection", "oldoffice"];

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

fn describe(selection: &Selection) -> String {
    let list = |candidates: &[extract::Candidate]| {
        candidates
            .iter()
            .map(|candidate| format!("{}: {}", candidate.extractor.slug(), candidate.reason))
            .collect::<Vec<_>>()
            .join("; ")
    };
    match selection {
        Selection::Unique(extractor) => format!("unique {}", extractor.slug()),
        Selection::Ambiguous(candidates) => format!("ambiguous: {}", list(candidates)),
        Selection::Unconfirmed(candidates) => format!("unconfirmed: {}", list(candidates)),
        Selection::Unsupported(candidate) => {
            format!("unsupported: {}", list(std::slice::from_ref(candidate)))
        }
        _ => "none".to_owned(),
    }
}

fn fixture(kind: &str, name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/artifacts")
            .join(kind)
            .join(name),
    )
    .unwrap_or_else(|error| panic!("{kind}/{name}: {error}"))
}

/// Builds `stub + fixture + trailer` and requires auto-detection to pick the
/// fixture's extractor, as it does for the fixture alone.
fn detected_when_large(kind: &str, name: &str, slug: &str, stub: usize) {
    detected_when_large_with(kind, name, slug, stub, &[]);
}

fn detected_when_large_with(kind: &str, name: &str, slug: &str, stub: usize, end: &[u8]) {
    let mut data = noise(stub);
    data.extend(fixture(kind, name));
    data.extend(end);
    data.extend(vec![0u8; 3 << 20]);
    let artifact = Artifact::from_bytes(name, data);
    match extract::select(extract::EXTRACTORS, &artifact) {
        Selection::Unique(extractor) => assert_eq!(extractor.slug(), slug, "{kind}/{name}"),
        other => panic!(
            "{kind}/{name} padded past the probe budget: {}",
            describe(&other)
        ),
    }
}

#[test]
fn archives_larger_than_the_probe_budget_are_detected() {
    detected_when_large("sevenzip", "archive.7z", "sevenzip", 0);
    detected_when_large("sevenzip", "archive.7z", "sevenzip", 512 << 10);
    detected_when_large_with("rar5", "archive.rar", "rar5", 512 << 10, &rar5_end());
    detected_when_large("rar3p", "archive.rar", "rar3p", 512 << 10);
    detected_when_large("pst", "checksum-32bit.pst", "pst", 0);
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A RAR5 end-of-archive block: size 3, type 5, no flags, no end flags.
fn rar5_end() -> Vec<u8> {
    let header = [0x03, 0x05, 0x00, 0x00];
    let mut block = crc32(&header).to_le_bytes().to_vec();
    block.extend(header);
    block
}
