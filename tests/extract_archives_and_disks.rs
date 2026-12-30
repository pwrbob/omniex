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
    for entry in [1, (3 * CLUSTER as u64) | 1] {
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
    compressed[2 * CLUSTER..2 * CLUSTER + 8].copy_from_slice(&((1u64 << 62) | 512).to_be_bytes());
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

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 * (crc & 1))
        })
    })
}

fn vint(mut value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while value > 0x7f {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// A RAR5 file block without data, whose extra area holds an encryption
/// record with the given check value and flags.
fn rar5_file(index: usize, flags: u8, check: [u8; 8], checksum: [u8; 4]) -> Vec<u8> {
    let mut record = vec![1, 0, flags, 15];
    record.extend([index as u8; 16]);
    record.extend([7; 16]);
    if flags & 1 != 0 {
        record.extend(check);
        record.extend(checksum);
    }
    let extra = [vint(record.len()), record].concat();
    let name = format!("directory/file-{index:06}.bin").repeat(4);
    let mut header = vec![2, 1];
    header.extend(vint(extra.len()));
    header.extend([0, 0, 0, 0, 0]);
    header.extend(vint(name.len()));
    header.extend(name.bytes());
    header.extend(extra);
    let sized = [vint(header.len()), header].concat();
    [crc32(&sized).to_le_bytes().to_vec(), sized].concat()
}

/// The first four bytes of the SHA-256 of eight times `0x11`.
const CHECK: ([u8; 8], [u8; 4]) = ([0x11; 8], [0xe6, 0xf4, 0x8a, 0x00]);

fn rar5(files: &[Vec<u8>]) -> Vec<u8> {
    let main = [3, 1, 0, 0];
    let mut data = b"Rar!\x1a\x07\x01\x00".to_vec();
    data.extend(crc32(&main).to_le_bytes());
    data.extend(main);
    data.extend(files.concat());
    data
}

#[test]
fn archives_with_very_many_files_are_detected() {
    let files: Vec<_> = (0..20_000)
        .map(|index| rar5_file(index, 1, CHECK.0, CHECK.1))
        .collect();
    let data = rar5(&files);
    assert!(data.len() > 3 << 20);
    assert_eq!(
        detected(&Artifact::from_bytes("many.rar", data)),
        Some("rar5")
    );

    let file = fixture("rar3p", "archive.rar")[20..].to_vec();
    let end = file.len() - 7;
    let mut data = fixture("rar3p", "archive.rar")[..20].to_vec();
    data.extend(file[..end].repeat(40_000));
    assert!(data.len() > 3 << 20);
    assert_eq!(
        detected(&Artifact::from_bytes("many.rar", data)),
        Some("rar3p")
    );
}

#[test]
fn a_rar5_record_that_cannot_be_tested_does_not_hide_others() {
    let good = rar5_file(1, 1, CHECK.0, CHECK.1);
    for (other, reason) in [
        (
            rar5_file(2, 0, CHECK.0, CHECK.1),
            "without a password check",
        ),
        (rar5_file(2, 1, [0; 8], [0; 4]), "damaged password check"),
    ] {
        let artifact = Artifact::from_bytes("a.rar", rar5(&[other.clone(), good.clone()]));
        assert_eq!(john("rar5", &artifact).unwrap().len(), 1);
        assert!(artifact.take_skipped()[0].contains(reason));
        let only = Artifact::from_bytes("a.rar", rar5(&[other]));
        assert!(
            john("rar5", &only)
                .unwrap_err()
                .to_string()
                .contains(reason)
        );
        assert!(matches!(
            extract::by_slug("rar5").unwrap().probe(&only),
            Probe::Unsupported(_)
        ));
    }
}

/// The RAR3 fixture with other flags and unpacked size in its file header.
fn rar3(flags: u16, unpacked: u32) -> Vec<u8> {
    let mut data = fixture("rar3p", "archive.rar");
    data[20 + 3..20 + 5].copy_from_slice(&flags.to_le_bytes());
    data[20 + 11..20 + 15].copy_from_slice(&unpacked.to_le_bytes());
    data
}

#[test]
fn a_rar3_archive_that_cannot_be_read_does_not_hide_others() {
    let good = rar3(0x8404, 20);
    let marker = good[..7].to_vec();
    let header_encrypted = fixture("rar3hp", "archive.rar");
    for other in [
        marker,
        header_encrypted,
        rar3(0x8406, 20),
        rar3(0x8414, 20),
        rar3(0x8004, 20),
        rar3(0x8404, 0),
    ] {
        let expected = john("rar3p", &Artifact::from_bytes("a.rar", good.clone())).unwrap();
        for data in [
            [other.clone(), good.clone()].concat(),
            [good.clone(), other.clone()].concat(),
        ] {
            let artifact = Artifact::from_bytes("a.rar", data);
            assert_eq!(john("rar3p", &artifact).unwrap(), expected, "{other:02x?}");
            assert_eq!(artifact.take_skipped().len(), 1, "{other:02x?}");
        }
    }
    for (flags, unpacked, reason) in [
        (0x8405, 20, "split over several volumes"),
        (0x8404, 0, "are empty"),
    ] {
        let artifact = Artifact::from_bytes("a.rar", rar3(flags, unpacked));
        let error = john("rar3p", &artifact).unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn rar3_markers_in_a_row_are_walked_once() {
    let archive = rar3(0x8404, 20);
    let mut data = archive[..20].repeat(4000);
    data.extend(&archive[20..]);
    let artifact = Artifact::from_bytes("markers.rar", data);
    assert_eq!(john("rar3p", &artifact).unwrap().len(), 1);
}

#[test]
fn the_end_of_a_header_encrypted_rar3_archive_must_be_known() {
    let archive = fixture("rar3hp", "archive.rar");
    let error = |data: Vec<u8>| {
        john("rar3hp", &Artifact::from_bytes("a.rar", data))
            .unwrap_err()
            .to_string()
    };
    let mut volume = archive.clone();
    volume[7 + 3] |= 1;
    assert!(error(volume).contains("volume"));
    assert!(error([archive.clone(), b"\r\n".to_vec()].concat()).contains("incomplete"));
    assert!(error(archive[..archive.len() - 5].to_vec()).contains("incomplete"));

    // A signed self-extractor: PE32+ with a certificate table at the end.
    let mut signed = vec![0; 512];
    signed[..2].copy_from_slice(b"MZ");
    signed[0x3c] = 0x80;
    signed[0x80..0x84].copy_from_slice(b"PE\0\0");
    signed[0x98..0x9a].copy_from_slice(&[0x0b, 0x02]);
    signed.extend(&archive);
    let padded = signed.len().next_multiple_of(8);
    signed.resize(padded, 0);
    let entry = 0x98 + 112 + 32;
    signed[entry..entry + 4].copy_from_slice(&u32::try_from(padded).unwrap().to_le_bytes());
    signed.extend([0xcc; 100]);
    assert_eq!(
        john("rar3hp", &Artifact::from_bytes("setup.exe", signed)),
        john("rar3hp", &Artifact::from_bytes("a.rar", archive))
    );
}

#[test]
fn a_damaged_winzip_entry_does_not_hide_others() {
    let original = fixture("winzip", "aes.zip");
    let expected = john("winzip", &Artifact::from_bytes("a", original.clone())).unwrap();
    let central = original
        .windows(4)
        .position(|window| window == b"PK\x01\x02")
        .unwrap();
    let entry = &original[..central];

    // Without a directory: a good entry and one cut inside its data, as in a
    // download that broke off, or one whose data is too short.
    let cut = [entry, &entry[..entry.len() - 5]].concat();
    let artifact = Artifact::from_bytes("cut.zip", cut);
    assert_eq!(john("winzip", &artifact).unwrap(), expected);
    assert!(artifact.take_skipped()[0].contains("damaged"));

    // With one: the local header of the first of two entries is gone.
    let mut data = [entry, entry].concat();
    data[..4].fill(0);
    let end = original
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .unwrap();
    let directory = &original[central..end];
    let mut second = directory.to_vec();
    second[42..46].copy_from_slice(&u32::try_from(central).unwrap().to_le_bytes());
    let start = u32::try_from(data.len()).unwrap();
    data.extend(directory);
    data.extend(&second);
    let mut trailer = original[end..].to_vec();
    trailer[8..12].copy_from_slice(&[2, 0, 2, 0]);
    trailer[12..16].copy_from_slice(&u32::try_from(2 * directory.len()).unwrap().to_le_bytes());
    trailer[16..20].copy_from_slice(&start.to_le_bytes());
    data.extend(trailer);
    let artifact = Artifact::from_bytes("damaged.zip", data);
    assert_eq!(john("winzip", &artifact).unwrap(), expected);
    assert!(artifact.take_skipped()[0].contains("damaged"));
}

#[test]
fn a_sidecar_named_after_the_whole_file_comes_first() {
    let directory = std::env::temp_dir().join(format!("omniex-sidecar-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let database = directory.join("db.kdbx");
    std::fs::write(&database, b"database").unwrap();
    std::fs::write(directory.join("db.key"), b"other").unwrap();
    let key = || {
        let artifact = Artifact::from_file(&database).unwrap();
        artifact.member("keyfile").unwrap().read_all().unwrap()
    };
    assert_eq!(key(), b"other");
    std::fs::write(directory.join("db.kdbx.key"), b"own").unwrap();
    assert_eq!(key(), b"own");
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn bitlocker_reads_gpt_disks_with_large_sectors() {
    const SECTOR: usize = 4096;
    let mut disk = vec![0; 8 * SECTOR];
    disk[..512].copy_from_slice(&boot_record(&[(0xee, 1)]));
    disk[SECTOR..SECTOR + 8].copy_from_slice(b"EFI PART");
    disk[SECTOR + 72] = 2;
    disk[SECTOR + 80] = 1;
    disk[SECTOR + 84] = 128;
    disk[2 * SECTOR..2 * SECTOR + 16].fill(1);
    disk[2 * SECTOR + 32] = 8;
    disk.extend(volume());
    let artifact = Artifact::from_bytes("disk.img", disk);
    assert_eq!(john("bitlocker", &artifact).unwrap().len(), 2);
}

#[test]
fn a_suspended_bitlocker_volume_is_named_as_such() {
    // The password protector of every copy becomes a clear key.
    let mut data = volume();
    let password = [0x00, 0x20];
    let mut changed = 0;
    for block in [0x400, 0x1000, 0x1c00] {
        let protection = block + 0x78 - 8 + 8 + 26;
        assert_eq!(data[protection..protection + 2], password);
        data[protection..protection + 2].fill(0);
        changed += 1;
    }
    assert_eq!(changed, 3);
    let artifact = Artifact::from_bytes("volume", data);
    assert_eq!(john("bitlocker", &artifact).unwrap().len(), 1);
    let skipped = artifact.take_skipped();
    assert!(skipped[0].contains("without a password"), "{skipped:?}");
}

#[test]
fn a_vdi_block_that_the_map_repeats_is_searched_once() {
    let mut data = vdi(&vec![Err(0xffff_ffff); 800], 0x10_0000, 0);
    data[0x200..0x200 + 800 * 4].fill(0);
    data.extend(vec![0; 0x10_0000]);
    let started = std::time::Instant::now();
    let artifact = Artifact::from_bytes("disk.vdi", data).with_deep(true);
    assert!(john("bitlocker", &artifact).is_err());
    assert!(started.elapsed().as_secs() < 10);
}
