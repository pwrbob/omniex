//! Archives and disk images whose layout differs from the plain fixtures:
//! data in front of an archive, partition schemes, and disk containers.

use std::collections::BTreeSet;
use std::path::Path;

use omniex::extract::{self, Artifact, ExtractError, Probe, Selection};
use omniex::{RenderOptions, Tool};

fn fixture(kind: &str, name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(kind)
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn john(slug: &str, artifact: &Artifact) -> Result<Vec<String>, ExtractError> {
    let options = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    extract::run(extract::by_slug(slug).unwrap(), artifact).map(|values| {
        values
            .iter()
            .map(|value| value.render(&options).unwrap())
            .collect()
    })
}

fn detected(artifact: &Artifact) -> Option<&'static str> {
    match extract::select(extract::EXTRACTORS, artifact) {
        Selection::Unique(extractor) => Some(extractor.slug()),
        _ => None,
    }
}

/// Data in front of an archive that no text or signature search matches.
fn stub(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8).collect()
}

fn archives() -> [(&'static str, &'static str, &'static str); 3] {
    [
        ("sevenzip", "sevenzip", "archive.7z"),
        ("rar5", "rar5", "archive.rar"),
        ("rar3hp", "rar3hp", "archive.rar"),
    ]
}

#[test]
fn archives_after_the_first_mebibyte_are_extracted() {
    for (slug, kind, name) in archives() {
        let plain = Artifact::from_bytes(name, fixture(kind, name));
        let mut data = stub(1_200_000);
        data.extend(fixture(kind, name));
        let moved = Artifact::from_bytes(name, data);
        assert_eq!(john(slug, &moved), john(slug, &plain), "{slug}");
        assert!(!john(slug, &moved).unwrap().is_empty(), "{slug}");
    }
}

#[test]
fn a_signature_in_a_stub_does_not_hide_the_archive() {
    for (slug, kind, name) in archives() {
        let archive = fixture(kind, name);
        let mut data = stub(4096);
        data.extend(&archive[..8]);
        data.extend(stub(4096));
        data.extend(&archive);
        let artifact = Artifact::from_bytes(name, data);
        let plain = Artifact::from_bytes(name, archive);
        assert_eq!(john(slug, &artifact), john(slug, &plain), "{slug}");
    }
}

#[test]
fn prefixed_zip_archives_are_detected() {
    for (slug, name) in [
        ("pkzip", "archive.zip"),
        ("winzip", "aes.zip"),
        ("securezip", "archive.zip"),
    ] {
        let plain = Artifact::from_bytes(name, fixture(slug, name));
        for len in [70_000, 3 << 20] {
            // This fixture has no central directory to find the entry by.
            if slug == "securezip" && len > 1 << 20 {
                continue;
            }
            let mut data = stub(len);
            data.extend(fixture(slug, name));
            let artifact = Artifact::from_bytes(name, data);
            assert_eq!(detected(&artifact), Some(slug), "{slug} after {len} bytes");
            let found = john(slug, &artifact).unwrap();
            assert_eq!(found.len(), john(slug, &plain).unwrap().len(), "{slug}");
        }
    }
}

const GUIDS: [&str; 2] = [
    "3bd66749292ed84a8399f6a339e3d001",
    "3b4da89280dd0e4d9e4eb1e3284eaed8",
];

fn volume() -> Vec<u8> {
    fixture("bitlocker", "recovery.img")
}

/// The volume with another password salt, so that its hash is told apart.
fn other_volume() -> Vec<u8> {
    let mut volume = volume();
    let salt: Vec<u8> = (0..16).rev().collect();
    let places: Vec<usize> = volume
        .windows(16)
        .enumerate()
        .filter(|(_, window)| *window == salt)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(places.len(), 3);
    for place in places {
        volume[place] ^= 0xff;
    }
    volume
}

#[test]
fn bitlocker_volumes_carry_either_guid() {
    let expected = john("bitlocker", &Artifact::from_bytes("volume", volume())).unwrap();
    assert_eq!(expected.len(), 2);
    for guid in GUIDS {
        let mut data = volume();
        data[0xa0..0xb0].copy_from_slice(&hex::decode(guid).unwrap());
        let artifact = Artifact::from_bytes("volume", data);
        assert_eq!(detected(&artifact), Some("bitlocker"), "{guid}");
        assert_eq!(john("bitlocker", &artifact).unwrap(), expected, "{guid}");
    }
    let mut data = volume();
    data[0xa0..0xb0].fill(0x11);
    data[0x38..0x40].fill(0);
    assert!(john("bitlocker", &Artifact::from_bytes("volume", data)).is_err());
}

/// A partition table or extended boot record of `(type, first sector)`.
fn boot_record(entries: &[(u8, u32)]) -> Vec<u8> {
    let mut sector = vec![0; 512];
    for (index, (kind, start)) in entries.iter().enumerate() {
        let entry = &mut sector[446 + index * 16..][..16];
        entry[4] = *kind;
        entry[8..12].copy_from_slice(&start.to_le_bytes());
    }
    sector[510..].copy_from_slice(&[0x55, 0xaa]);
    sector
}

fn place(disk: &mut Vec<u8>, sector: usize, data: &[u8]) {
    let start = sector * 512;
    if disk.len() < start + data.len() {
        disk.resize(start + data.len(), 0);
    }
    disk[start..start + data.len()].copy_from_slice(data);
}

#[test]
fn bitlocker_reads_logical_partitions() {
    let mut disk = Vec::new();
    place(&mut disk, 0, &boot_record(&[(7, 64), (0x0f, 128)]));
    place(&mut disk, 64, &volume());
    place(&mut disk, 128, &boot_record(&[(0x83, 8), (5, 64)]));
    place(&mut disk, 128 + 64, &boot_record(&[(7, 8)]));
    place(&mut disk, 128 + 64 + 8, &other_volume());
    let artifact = Artifact::from_bytes("disk", disk.clone());
    assert_eq!(john("bitlocker", &artifact).unwrap().len(), 3);

    // A record that names itself as the next one ends the walk.
    place(&mut disk, 128 + 64, &boot_record(&[(7, 8), (5, 64)]));
    let artifact = Artifact::from_bytes("disk", disk);
    assert_eq!(john("bitlocker", &artifact).unwrap().len(), 3);
}

#[test]
fn a_deep_scan_adds_to_the_volumes_at_partition_starts() {
    let mut disk = Vec::new();
    place(&mut disk, 0, &boot_record(&[(7, 64)]));
    place(&mut disk, 64, &volume());
    place(&mut disk, 200, &other_volume());
    let shallow = Artifact::from_bytes("disk", disk.clone());
    assert_eq!(john("bitlocker", &shallow).unwrap().len(), 2);
    let deep = Artifact::from_bytes("disk", disk).with_deep(true);
    let found: BTreeSet<_> = john("bitlocker", &deep).unwrap().into_iter().collect();
    assert_eq!(found.len(), 3);
}

/// A dynamic VDI image with the given block map; each block that is not a
/// hole is stored in turn, after `extra` bytes.
fn vdi(blocks: &[Result<Vec<u8>, u32>], block_size: usize, extra: usize) -> Vec<u8> {
    let mut data = vec![0; 0x1000];
    let mut word = |at: usize, value: usize| {
        data[at..at + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
    };
    word(0x40, 0xbeda_107f);
    word(0x44, 0x0001_0001);
    word(0x4c, 1);
    word(0x154, 0x200);
    word(0x158, 0x1000);
    word(0x170, blocks.len() * block_size);
    word(0x178, block_size);
    word(0x17c, extra);
    word(0x180, blocks.len());
    let mut stored = Vec::new();
    for (index, block) in blocks.iter().enumerate() {
        let value = match block {
            Ok(block) => {
                let position = stored.len() / (block_size + extra);
                stored.extend(vec![0xee; extra]);
                stored.extend(block);
                stored.resize((position + 1) * (block_size + extra), 0);
                position
            }
            Err(hole) => *hole as usize,
        };
        word(0x200 + index * 4, value);
    }
    data.extend(stored);
    data
}

#[test]
fn a_deep_scan_passes_the_zero_blocks_of_a_vdi_image() {
    let zeros = Err(0xffff_fffe);
    let blocks = [
        Ok(vec![1; 0x2000]),
        zeros.clone(),
        zeros,
        Err(0xffff_ffff),
        Ok(volume()),
    ];
    let artifact = Artifact::from_bytes("disk.vdi", vdi(&blocks, 0x2000, 0)).with_deep(true);
    assert_eq!(john("bitlocker", &artifact).unwrap().len(), 2);
}

#[test]
fn vdi_blocks_can_have_extra_data() {
    let blocks = [Ok(vec![1; 0x2000]), Ok(volume())];
    let artifact = Artifact::from_bytes("disk.vdi", vdi(&blocks, 0x2000, 512)).with_deep(true);
    assert_eq!(john("bitlocker", &artifact).unwrap().len(), 2);
}

const CLUSTER: usize = 0x1_0000;

/// A QCOW2 version 3 image of `tables` L2 tables of 64 KiB clusters, with the
/// volume in the first cluster.
fn qcow2(tables: usize, features: u64, entry: impl Fn(usize) -> u64) -> Vec<u8> {
    let volume_at = (2 + tables) * CLUSTER;
    let mut data = vec![0; volume_at + CLUSTER];
    let virtual_size = (tables * (CLUSTER / 8) * CLUSTER) as u64;
    data[..4].copy_from_slice(b"QFI\xfb");
    data[4..8].copy_from_slice(&3u32.to_be_bytes());
    data[20..24].copy_from_slice(&16u32.to_be_bytes());
    data[24..32].copy_from_slice(&virtual_size.to_be_bytes());
    data[36..40].copy_from_slice(&u32::try_from(tables).unwrap().to_be_bytes());
    data[40..48].copy_from_slice(&(CLUSTER as u64).to_be_bytes());
    data[72..80].copy_from_slice(&features.to_be_bytes());
    for table in 0..tables {
        let at = (2 + table) * CLUSTER;
        data[CLUSTER + table * 8..][..8].copy_from_slice(&(at as u64).to_be_bytes());
        for index in 0..CLUSTER / 8 {
            let value = match (table, index) {
                (0, 0) => volume_at as u64,
                _ => entry(table * (CLUSTER / 8) + index),
            };
            data[at + index * 8..][..8].copy_from_slice(&value.to_be_bytes());
        }
    }
    let volume = volume();
    data[volume_at..volume_at + volume.len()].copy_from_slice(&volume);
    data
}

#[test]
fn qcow2_images_with_many_l2_tables_are_detected() {
    let artifact = Artifact::from_bytes("disk.qcow2", qcow2(40, 0, |_| 0));
    assert_eq!(detected(&artifact), Some("bitlocker"));
    assert_eq!(john("bitlocker", &artifact).unwrap().len(), 2);
}

#[test]
fn a_deep_scan_skips_zero_clusters_of_a_qcow2_image() {
    let started = std::time::Instant::now();
    // The zero flag, without and with a preallocated cluster.
    for entry in [1, 3 * CLUSTER as u64 | 1] {
        let data = qcow2(32, 0, |_| entry);
        let artifact = Artifact::from_bytes("disk.qcow2", data).with_deep(true);
        assert_eq!(john("bitlocker", &artifact).unwrap().len(), 2);
    }
    assert!(started.elapsed().as_secs() < 30);
}

#[test]
fn unreadable_qcow2_images_say_why() {
    let reason = |data: Vec<u8>, deep: bool| {
        let artifact = Artifact::from_bytes("disk.qcow2", data).with_deep(deep);
        john("bitlocker", &artifact).unwrap_err().to_string()
    };
    for bit in [2, 4] {
        assert!(reason(qcow2(1, 1 << bit, |_| 0), false).contains("extended L2 entries"));
    }
    let mut compressed = qcow2(1, 0, |_| 0);
    compressed[2 * CLUSTER..2 * CLUSTER + 8].copy_from_slice(&(1u64 << 62 | 512).to_be_bytes());
    for deep in [false, true] {
        assert!(reason(compressed.clone(), deep).contains("compressed QCOW2 clusters"));
    }
}

/// An AES ZIP entry that claims more data than a hash can hold.
#[test]
fn an_oversized_winzip_entry_does_not_hide_others() {
    let original = fixture("winzip", "aes.zip");
    let plain = john("winzip", &Artifact::from_bytes("a", original.clone())).unwrap();
    let central = original
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap();
    let end = original
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .unwrap();
    let directory = &original[central..end];
    let mut data = original[..central].to_vec();
    let mut large = directory.to_vec();
    large[20..24].copy_from_slice(&(65u32 << 20).to_le_bytes());
    data.extend(&large);
    data.extend(directory);
    let mut trailer = original[end..].to_vec();
    let entries = u16::from_le_bytes([trailer[10], trailer[11]]) * 2;
    trailer[10..12].copy_from_slice(&entries.to_le_bytes());
    let size = u32::try_from(2 * directory.len()).unwrap();
    trailer[12..16].copy_from_slice(&size.to_le_bytes());
    data.extend(trailer);

    let artifact = Artifact::from_bytes("mixed.zip", data);
    assert!(matches!(
        extract::by_slug("winzip").unwrap().probe(&artifact),
        Probe::Yes(_)
    ));
    assert_eq!(john("winzip", &artifact).unwrap(), plain);
    let skipped = artifact.take_skipped();
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped[0].contains("67108864-byte limit"), "{skipped:?}");
}
