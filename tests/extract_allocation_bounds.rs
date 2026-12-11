//! Header lengths taken from hostile artifacts must not size allocations.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, ExtractError, Probe};

fn scratch(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("allocation-bounds")
        .join(name);
    std::fs::create_dir_all(path.parent().expect("scratch directory")).expect("create scratch");
    path
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

fn probe(slug: &str, artifact: &Artifact) -> Probe {
    extract::EXTRACTORS
        .iter()
        .find(|extractor| extractor.slug() == slug)
        .unwrap_or_else(|| panic!("{slug} extractor is registered"))
        .probe(artifact)
}

fn extract_error(slug: &str, artifact: &Artifact) -> ExtractError {
    let extractor = extract::EXTRACTORS
        .iter()
        .find(|extractor| extractor.slug() == slug)
        .unwrap_or_else(|| panic!("{slug} extractor is registered"));
    match extractor.extract(artifact) {
        Ok(_) => panic!("expected {slug} extraction to fail"),
        Err(error) => error,
    }
}

/// A dynamic VDI whose block map claims `u32::MAX` entries (16 GiB).
fn huge_block_map_vdi() -> Vec<u8> {
    let mut data = vec![0u8; 0x400];
    data[0x40..0x44].copy_from_slice(&0xBEDA_107Fu32.to_le_bytes());
    data[0x44..0x48].copy_from_slice(&0x0001_0001u32.to_le_bytes());
    data[0x4c..0x50].copy_from_slice(&1u32.to_le_bytes());
    data[0x154..0x158].copy_from_slice(&0x200u32.to_le_bytes());
    data[0x158..0x15c].copy_from_slice(&0x400u32.to_le_bytes());
    data[0x170..0x178].copy_from_slice(&(1u64 << 40).to_le_bytes());
    data[0x178..0x17c].copy_from_slice(&0x10_0000u32.to_le_bytes());
    data[0x180..0x184].copy_from_slice(&u32::MAX.to_le_bytes());
    data
}

/// A KDBX 4 header whose first field claims a length near `u32::MAX`.
fn huge_field_kdbx4() -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&0x9AA2_D903u32.to_le_bytes());
    data.extend_from_slice(&0xB54B_FB67u32.to_le_bytes());
    data.extend_from_slice(&0x0004_0000u32.to_le_bytes());
    data.push(2);
    data.extend_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    data.extend_from_slice(&[0x31; 64]);
    data
}

/// A QCOW2 image whose L1 entries all reference one 2 MiB L2 table.
fn shared_l2_qcow2() -> Vec<u8> {
    let l1_entries = 1_000_000usize;
    let cluster_size = 1usize << 21;
    let l1_offset = 0x1000usize;
    let l2_offset = (l1_offset + l1_entries * 8).next_multiple_of(cluster_size);
    let mut data = vec![0u8; l2_offset + cluster_size];
    data[..4].copy_from_slice(b"QFI\xfb");
    data[4..8].copy_from_slice(&3u32.to_be_bytes());
    data[20..24].copy_from_slice(&21u32.to_be_bytes());
    data[24..32].copy_from_slice(&(1u64 << 50).to_be_bytes());
    data[36..40].copy_from_slice(&(l1_entries as u32).to_be_bytes());
    data[40..48].copy_from_slice(&(l1_offset as u64).to_be_bytes());
    for entry in data[l1_offset..l1_offset + l1_entries * 8]
        .as_chunks_mut::<8>()
        .0
    {
        *entry = (l2_offset as u64).to_be_bytes();
    }
    data
}

#[test]
fn vdi_with_a_huge_block_map_is_rejected_without_allocating_it() {
    let artifact = Artifact::from_bytes("huge.vdi", huge_block_map_vdi());
    assert_eq!(probe("bitlocker", &artifact), Probe::No);
    assert!(matches!(
        extract_error("bitlocker", &artifact),
        ExtractError::Invalid(_) | ExtractError::Unsupported(_)
    ));
}

#[test]
fn keepass4_header_with_a_huge_field_length_is_rejected() {
    let artifact = Artifact::from_bytes("huge.kdbx", huge_field_kdbx4());
    assert!(matches!(
        probe("keepass4", &artifact),
        Probe::Maybe(reason) if reason.contains("truncated KeePass header")
    ));
    assert!(matches!(
        extract_error("keepass4", &artifact),
        ExtractError::Invalid(_)
    ));
}

#[test]
fn cli_auto_detection_survives_huge_header_lengths() {
    for (name, data) in [
        ("huge.vdi", huge_block_map_vdi()),
        ("huge.kdbx", huge_field_kdbx4()),
        ("shared.qcow2", shared_l2_qcow2()),
    ] {
        let path = scratch(name);
        std::fs::write(&path, data).expect("write artifact");
        let output = omniex()
            .arg("extract")
            .arg(&path)
            .timeout(std::time::Duration::from_secs(60))
            .output()
            .expect("run omniex");
        assert_eq!(
            output.status.code(),
            Some(1),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty(), "{name}");
    }
}

#[test]
fn cli_explicit_type_rejects_huge_header_lengths() {
    for (name, data, slug) in [
        ("typed.vdi", huge_block_map_vdi(), "bitlocker"),
        ("typed.kdbx", huge_field_kdbx4(), "keepass4"),
        ("typed.qcow2", shared_l2_qcow2(), "bitlocker"),
    ] {
        let path = scratch(name);
        std::fs::write(&path, data).expect("write artifact");
        let output = omniex()
            .args(["extract", "--type", slug])
            .arg(&path)
            .timeout(std::time::Duration::from_secs(60))
            .output()
            .expect("run omniex");
        assert_eq!(
            output.status.code(),
            Some(1),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty(), "{name}");
    }
}
