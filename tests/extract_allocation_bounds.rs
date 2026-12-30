//! Header lengths taken from hostile artifacts must not size allocations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, ExtractError, Probe};

struct PeakAllocator;

thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

fn record(size: usize) {
    let _ = LARGEST.try_with(|largest| largest.set(largest.get().max(size)));
}

unsafe impl GlobalAlloc for PeakAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: PeakAllocator = PeakAllocator;

/// Runs `body` and returns the largest single allocation it made on this thread.
fn largest_allocation(body: impl FnOnce()) -> usize {
    LARGEST.with(|largest| largest.set(0));
    body();
    LARGEST.with(Cell::get)
}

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

/// A new-format OpenPGP packet whose five-octet length claims about 943 MB.
fn huge_new_format_pgp() -> Vec<u8> {
    let mut data = vec![0xfe, 0xff, 0x38, 0x38, 0x39, 0x62];
    data.extend_from_slice(&[0x31; 47]);
    data
}

/// An old-format OpenPGP packet whose four-octet length claims about 984 MB.
fn huge_old_format_pgp() -> Vec<u8> {
    let mut data = vec![0xaa, 0x3a, 0xaa, 0xaa, 0xaa];
    data.extend_from_slice(&[0xaa; 50]);
    data
}

/// The old-format packet inside ASCII armor.
fn huge_armored_pgp() -> Vec<u8> {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(huge_old_format_pgp());
    format!(
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{body}\n-----END PGP PRIVATE KEY BLOCK-----\n"
    )
    .into_bytes()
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
fn pgp_packet_with_a_huge_length_is_rejected_without_allocating_it() {
    for (name, data) in [
        ("new.pgp", huge_new_format_pgp()),
        ("old.pgp", huge_old_format_pgp()),
    ] {
        let artifact = Artifact::from_bytes(name, data);
        let largest = largest_allocation(|| {
            assert_eq!(probe("pgp", &artifact), Probe::No, "{name}");
            assert!(
                matches!(extract_error("pgp", &artifact), ExtractError::Invalid(_)),
                "{name}"
            );
        });
        assert!(largest < 1 << 20, "{name} allocated {largest} bytes");
    }
}

#[test]
fn armored_pgp_packet_with_a_huge_length_is_rejected_without_allocating_it() {
    let artifact = Artifact::from_bytes("huge.asc", huge_armored_pgp());
    let largest = largest_allocation(|| {
        assert!(matches!(
            probe("pgp", &artifact),
            Probe::Maybe(reason) if reason.contains("packet length exceeds the input")
        ));
        assert!(matches!(
            extract_error("pgp", &artifact),
            ExtractError::Invalid(_)
        ));
    });
    assert!(largest < 1 << 20, "allocated {largest} bytes");
}

#[test]
fn cli_auto_detection_survives_huge_header_lengths() {
    for (name, data) in [
        ("huge.vdi", huge_block_map_vdi()),
        ("huge.kdbx", huge_field_kdbx4()),
        ("shared.qcow2", shared_l2_qcow2()),
        ("new.pgp", huge_new_format_pgp()),
        ("old.pgp", huge_old_format_pgp()),
        ("huge.asc", huge_armored_pgp()),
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
        ("typed-new.pgp", huge_new_format_pgp(), "pgp"),
        ("typed-old.pgp", huge_old_format_pgp(), "pgp"),
        ("typed.asc", huge_armored_pgp(), "pgp"),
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

const CFB_FREE: u32 = 0xffff_ffff;
const CFB_END: u32 = 0xffff_fffe;

/// An OLE header with 512-byte sectors, followed by `sectors` zeroed sectors.
fn cfb(sectors: usize) -> Vec<u8> {
    let mut data = vec![0u8; 512 * (sectors + 1)];
    data[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    data[0x1e..0x20].copy_from_slice(&9u16.to_le_bytes());
    data[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
    data[0x3c..0x40].copy_from_slice(&CFB_END.to_le_bytes());
    data[0x44..0x48].copy_from_slice(&CFB_END.to_le_bytes());
    for index in 0..109 {
        let at = 0x4c + index * 4;
        data[at..at + 4].copy_from_slice(&CFB_FREE.to_le_bytes());
    }
    data
}

fn set_u32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// A DIFAT sector that links to itself, with `u32::MAX` DIFAT and FAT sectors.
fn cyclic_difat_cfb() -> Vec<u8> {
    let mut data = cfb(1);
    set_u32(&mut data, 0x2c, u32::MAX);
    set_u32(&mut data, 0x44, 0);
    set_u32(&mut data, 0x48, u32::MAX);
    data
}

/// 109 FAT sectors whose table loops the directory chain on one sector.
fn cyclic_fat_cfb() -> Vec<u8> {
    let fat_sectors = 109;
    let mut data = cfb(fat_sectors + 1);
    let directory = u32::try_from(fat_sectors).expect("sector index");
    set_u32(&mut data, 0x2c, directory);
    set_u32(&mut data, 0x30, directory);
    for sector in 0..fat_sectors {
        set_u32(
            &mut data,
            0x4c + sector * 4,
            u32::try_from(sector).expect("sector index"),
        );
        for entry in 0..128 {
            set_u32(&mut data, 512 * (sector + 1) + entry * 4, CFB_FREE);
        }
    }
    let entry = usize::try_from(directory).expect("sector index");
    set_u32(&mut data, 512 + entry * 4, directory);
    data
}

#[test]
fn ole_chains_that_loop_are_rejected_without_growing() {
    for (name, data) in [
        ("cyclic-difat.doc", cyclic_difat_cfb()),
        ("cyclic-fat.doc", cyclic_fat_cfb()),
    ] {
        let artifact = Artifact::from_bytes(name, data);
        let largest = largest_allocation(|| {
            for slug in ["oldoffice", "office"] {
                assert_eq!(probe(slug, &artifact), Probe::No, "{name} {slug}");
                assert!(
                    matches!(extract_error(slug, &artifact), ExtractError::Invalid(_)),
                    "{name} {slug}"
                );
            }
        });
        assert!(largest < 1 << 20, "{name} allocated {largest} bytes");
    }
}

#[test]
fn pkzip_entry_count_does_not_size_the_mode_scan() {
    use omniex::{ModeCompat, Parse, ParseOptions};

    let input = "$pkzip2$9cc76a16*2e4d*54ea4dbc711026561485bbd191bf300ae2b0c*$/pkzip2$";
    let largest = largest_allocation(|| {
        if let Ok(value) = omniex::types::Pkzip::parse(input, &ParseOptions::default()) {
            let _ = value.modes();
        }
    });
    assert!(largest < 1 << 20, "largest allocation was {largest} bytes");
}

/// An OpenPGP message for a password, with the data in parts of 64 KiB, as
/// `gpg -c` writes it when it does not know the size.
fn symmetric_pgp(length: usize) -> Vec<u8> {
    let mut data = vec![0xc3, 13, 4, 9, 3, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0xe0, 0xd2];
    let body: Vec<u8> = std::iter::once(1)
        .chain((0..length).map(|index| (index % 251) as u8))
        .collect();
    let mut parts = body.chunks(1 << 16).peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_some() {
            data.push(224 + 16);
        } else {
            data.push(255);
            data.extend(u32::try_from(part.len()).unwrap().to_be_bytes());
        }
        data.extend(part);
    }
    data
}

#[test]
fn large_pgp_messages_stay_in_the_artifact() {
    use omniex::{RenderOptions, Tool};

    let options = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let line = |data: Vec<u8>, bound: Option<usize>| {
        let artifact = Artifact::from_bytes("message.gpg", data);
        let mut out = Vec::new();
        let mut streams = false;
        let largest = largest_allocation(|| {
            let hashes = extract::run(extract::by_slug("pgp").unwrap(), &artifact).unwrap();
            assert_eq!(hashes.len(), 1);
            streams = hashes[0].streams();
            if bound.is_some() {
                hashes[0].render_to(&options, &mut std::io::sink()).unwrap();
            }
        });
        if let Some(bound) = bound {
            assert!(largest < bound, "allocated {largest} bytes");
        }
        let hashes = extract::run(extract::by_slug("pgp").unwrap(), &artifact).unwrap();
        hashes[0].render_to(&options, &mut out).unwrap();
        (streams, String::from_utf8(out).unwrap())
    };
    let length = 6 << 20;
    let (streams, large) = line(symmetric_pgp(length), Some(1 << 21));
    assert!(streams);
    let expected: String = (0..length)
        .map(|index| format!("{:02x}", index % 251))
        .collect();
    assert_eq!(
        large,
        format!("$gpg$*0*{length}*{expected}*3*18*8*9*16777216*0102030405060708")
    );

    let (streams, small) = line(symmetric_pgp(100_000), None);
    assert!(!streams);
    assert!(small.contains(&expected[..200_000]));
}

#[test]
fn sqlite_databases_are_read_by_page() {
    let path = "tests/fixtures/artifacts/apple-secure-notes/NoteStore.sqlite";
    let mut data = std::fs::read(path).unwrap();
    let expected = extract::run(
        extract::by_slug("apple-secure-notes").unwrap(),
        &Artifact::from_bytes("NoteStore.sqlite", data.clone()),
    )
    .unwrap()
    .len();
    data.resize(32 << 20, 0);
    let artifact = Artifact::from_bytes("NoteStore.sqlite", data);
    let largest = largest_allocation(|| {
        assert!(matches!(
            probe("apple-secure-notes", &artifact),
            Probe::Yes(_)
        ));
        let hashes = extract::run(extract::by_slug("apple-secure-notes").unwrap(), &artifact);
        assert_eq!(hashes.unwrap().len(), expected);
    });
    assert!(largest < 1 << 20, "allocated {largest} bytes");
}

#[test]
fn many_passwords_of_one_pgp_message_share_its_data() {
    let message = symmetric_pgp(1 << 20);
    let (session, data) = message.split_at(15);
    let artifact = Artifact::from_bytes("message.gpg", [&session.repeat(2000), data].concat());
    let hashes = extract::run(extract::by_slug("pgp").unwrap(), &artifact).unwrap();
    assert_eq!(hashes.len(), 2000);
    assert!(hashes.iter().all(|hash| hash.streams()));
}
