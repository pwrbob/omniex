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
    detected_when_large("office", "agile-2013.docx", "office", 0);
    detected_when_large("office", "standard.docx", "office", 0);
    detected_when_large("oldoffice", "word.doc", "oldoffice", 0);
    detected_when_large("oldoffice", "excel.xls", "oldoffice", 0);
}

/// A PDF whose page content pushes the start and the end apart.
#[test]
fn large_encrypted_pdfs_are_detected() {
    for name in [
        "encrypted-r2.pdf",
        "encrypted-r3.pdf",
        "encrypted-aes256.pdf",
    ] {
        let original = fixture("pdf", name);
        let header = original.iter().position(|byte| *byte == b'\n').unwrap() + 1;
        let mut data = original[..header].to_vec();
        for _ in 0..(3 << 20) / 64 {
            data.extend_from_slice(&[b'%'; 63]);
            data.push(b'\n');
        }
        data.extend_from_slice(&original[header..]);
        let artifact = Artifact::from_bytes(name, data);
        match extract::select(extract::EXTRACTORS, &artifact) {
            Selection::Unique(extractor) => assert_eq!(extractor.slug(), "pdf", "{name}"),
            other => panic!("{name}: {}", describe(&other)),
        }
    }
}

/// A workbook whose media make it larger than the probe budget.
#[test]
fn large_protected_workbooks_are_detected() {
    use std::io::{Read, Write};
    let original = fixture("office2016-sheetprotection", "sheets.xlsx");
    let mut input = zip::ZipArchive::new(std::io::Cursor::new(original)).unwrap();
    let mut output = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    output.start_file("xl/media/image1.bin", stored).unwrap();
    output.write_all(&noise(3 << 20)).unwrap();
    for index in 0..input.len() {
        let mut entry = input.by_index(index).unwrap();
        let name = entry.name().unwrap().to_string();
        let mut content = Vec::new();
        entry.read_to_end(&mut content).unwrap();
        output.start_file(name, stored).unwrap();
        output.write_all(&content).unwrap();
    }
    let data = output.finish().unwrap().into_inner();
    let artifact = Artifact::from_bytes("sheets.xlsx", data);
    match extract::select(extract::EXTRACTORS, &artifact) {
        Selection::Unique(extractor) => {
            assert_eq!(extractor.slug(), "office2016-sheetprotection");
        }
        other => panic!("sheets.xlsx: {}", describe(&other)),
    }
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
