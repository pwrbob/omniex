//! Apple property lists, keybags, keychains and disk images as macOS and
//! iTunes write them, beyond the canonical fixtures.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use omniex::extract::{self, Artifact, ExtractError, Probe, ReadAt};
use omniex::{RenderOptions, Tool};

fn fixture(slug: &str, name: &str) -> Vec<u8> {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(slug)
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn expected(slug: &str, name: &str) -> Vec<String> {
    String::from_utf8(fixture(slug, name))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn artifact(data: impl Into<Vec<u8>>) -> Artifact {
    Artifact::from_bytes("input", data.into())
}

fn probe(slug: &str, artifact: &Artifact) -> Probe {
    extract::by_slug(slug).unwrap().probe(artifact)
}

fn run(slug: &str, artifact: &Artifact) -> Result<Vec<String>, ExtractError> {
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    extract::run(extract::by_slug(slug).unwrap(), artifact).map(|values| {
        values
            .iter()
            .map(|value| {
                value
                    .render(&RenderOptions::default())
                    .or_else(|_| value.render(&john))
                    .unwrap()
            })
            .collect()
    })
}

fn xml(body: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n{body}\n</plist>\n"
    )
    .into_bytes()
}

fn data(bytes: &[u8]) -> String {
    format!("<data>\n\t{}\n\t</data>", STANDARD.encode(bytes))
}

fn pbkdf2_entry(entropy: usize) -> String {
    format!(
        "<key>SALTED-SHA512-PBKDF2</key><dict><key>entropy</key>{}<key>iterations</key><integer>37313</integer><key>salt</key>{}</dict>",
        data(&vec![7; entropy]),
        data(&[9; 32])
    )
}

#[test]
fn macos_password_plists_hold_128_bytes_of_entropy() {
    let line = format!("$ml$37313${}${}", "09".repeat(32), "07".repeat(64));
    let shadow = xml(&format!("<dict>{}</dict>", pbkdf2_entry(128)));
    // A decoded ShadowHashData value, and the account file that holds it.
    let account = xml(&format!(
        "<dict><key>ShadowHashData</key><array>{}</array></dict>",
        data(&shadow)
    ));
    for list in [shadow, account] {
        let artifact = artifact(list);
        assert!(matches!(
            probe("macos-pbkdf2-sha512", &artifact),
            Probe::Yes(_)
        ));
        assert_eq!(
            run("macos-pbkdf2-sha512", &artifact).unwrap(),
            std::slice::from_ref(&line)
        );
        assert_eq!(probe("macos-sha1", &artifact), Probe::No);
    }
    let short = artifact(xml(&format!("<dict>{}</dict>", pbkdf2_entry(63))));
    assert!(matches!(
        probe("macos-pbkdf2-sha512", &short),
        Probe::Maybe(reason) if reason.contains("at least 64 bytes")
    ));
}

#[test]
fn a_mac_accounts_nt_hash_is_named() {
    let list = artifact(xml(&format!(
        "<dict><key>SMB-NT</key>{}{}</dict>",
        data(&[1; 16]),
        pbkdf2_entry(128)
    )));
    assert_eq!(run("macos-pbkdf2-sha512", &list).unwrap().len(), 1);
    let skipped = list.take_skipped();
    assert_eq!(skipped.len(), 1);
    assert!(skipped[0].contains("SMB-NT"), "{skipped:?}");
}

#[test]
fn macos_10_4_shadow_files_are_read() {
    let sha1 = "474379622587c9a2b8a2f0a1c35ddb0e76f8a4c2a1b2c3d4";
    let file = |nt_lm: &str| {
        format!(
            "{nt_lm}{}{sha1}{}\n",
            "0".repeat(104),
            "0".repeat(1240 - 216)
        )
    };
    let plain = artifact(file(&"0".repeat(64)));
    assert!(matches!(probe("macos-sha1", &plain), Probe::Yes(_)));
    assert_eq!(run("macos-sha1", &plain).unwrap(), [sha1]);
    assert!(plain.take_skipped().is_empty());

    let windows = artifact(file(&"1".repeat(64)));
    assert_eq!(run("macos-sha1", &windows).unwrap(), [sha1]);
    assert!(windows.take_skipped()[0].contains("NT and LM"));

    // A file whose CRAM-MD5 value is 16 bytes shorter.
    let short = format!("{}{sha1}{}", "0".repeat(136), "0".repeat(1208 - 184));
    assert_eq!(run("macos-sha1", &artifact(short)).unwrap(), [sha1]);
    assert_eq!(probe("macos-sha1", &artifact("0".repeat(1240))), Probe::No);
}

/// Arrays that each name the next one twice, as a binary property list.
fn nested_plist(depth: u8) -> Vec<u8> {
    let mut list = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for index in 0..depth {
        offsets.push(list.len() as u8);
        list.extend([0xa2, index + 1, index + 1]);
    }
    offsets.push(list.len() as u8);
    list.push(0x09);
    let table = list.len() as u64;
    list.extend(&offsets);
    list.extend([0; 6]);
    list.extend([1, 1]);
    list.extend(u64::from(depth + 1).to_be_bytes());
    list.extend(0_u64.to_be_bytes());
    list.extend(table.to_be_bytes());
    list
}

#[test]
fn shared_plist_objects_do_not_exhaust_memory() {
    let bomb = artifact(nested_plist(40));
    let start = Instant::now();
    for slug in ["macos-sha1", "macos-sha512", "macos-pbkdf2-sha512"] {
        let error = run(slug, &bomb).unwrap_err().to_string();
        assert!(error.contains("too many values"), "{error}");
    }
    assert!(start.elapsed() < Duration::from_secs(20));
}

fn record(tag: &[u8; 4], value: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend(u32::try_from(value.len()).unwrap().to_be_bytes());
    out.extend(value);
    out
}

/// A keybag in the order iTunes writes it (John's sample `Manifest.plist`).
fn keybag(kind: u32, fill: u8) -> Vec<u8> {
    let number = |value: u32| value.to_be_bytes();
    [
        record(b"VERS", &number(3)),
        record(b"TYPE", &number(kind)),
        record(b"UUID", &[1; 16]),
        record(b"HMCK", &[2; 40]),
        record(b"WRAP", &number(0)),
        record(b"SALT", &[fill; 20]),
        record(b"ITER", &number(10_000)),
        record(b"UUID", &[4; 16]),
        record(b"CLAS", &number(1)),
        record(b"WRAP", &number(3)),
        record(b"KTYP", &number(0)),
        record(b"WPKY", &[5; 40]),
    ]
    .concat()
}

fn itunes_line(fill: &str) -> String {
    format!(
        "$itunes_backup$*9*{}*10000*{}**",
        "05".repeat(40),
        fill.repeat(20)
    )
}

fn manifest(encrypted: bool, keybag: &[u8]) -> Vec<u8> {
    xml(&format!(
        "<dict><key>BackupKeyBag</key>{}<key>IsEncrypted</key><{encrypted}/></dict>",
        data(keybag)
    ))
}

fn uid_key(artifact: Artifact) -> Artifact {
    artifact.with_member("uid-key", extract::MemorySource::new(vec![0x0a; 16]))
}

#[test]
fn xml_manifests_are_read() {
    let backup = artifact(manifest(true, &keybag(1, 3)));
    assert!(matches!(probe("itunes-backup", &backup), Probe::Yes(_)));
    assert_eq!(run("itunes-backup", &backup).unwrap(), [itunes_line("03")]);

    let system = uid_key(artifact(manifest(true, &keybag(0, 3))));
    assert!(matches!(probe("iphone-passcode", &system), Probe::Yes(_)));
    assert_eq!(run("iphone-passcode", &system).unwrap().len(), 1);
}

#[test]
fn backups_without_a_password_are_reported() {
    let list = artifact(manifest(false, &keybag(1, 3)));
    assert!(matches!(
        probe("itunes-backup", &list),
        Probe::Unsupported(reason) if reason.contains("not encrypted")
    ));
    assert!(run("itunes-backup", &list).is_err());
}

#[test]
fn the_keybag_type_selects_the_extractor() {
    for (kind, itunes, iphone) in [(1, true, false), (0, false, true), (2, false, true)] {
        let list = artifact([b"bplist00".to_vec(), keybag(kind, 3)].concat());
        assert_eq!(
            matches!(probe("itunes-backup", &list), Probe::Yes(_)),
            itunes,
            "{kind}"
        );
        assert_eq!(
            matches!(probe("iphone-passcode", &list), Probe::Yes(_)),
            iphone,
            "{kind}"
        );
    }
}

#[test]
fn a_damaged_keybag_does_not_hide_the_next() {
    let good = keybag(1, 6);
    let mut cut = keybag(1, 3);
    cut.truncate(cut.len() - 60);
    cut.resize(1024, 0);
    let both = artifact([b"bplist00".to_vec(), cut, good].concat());
    assert_eq!(run("itunes-backup", &both).unwrap(), [itunes_line("06")]);
    assert_eq!(both.take_skipped().len(), 1);

    let mut unusable = keybag(0, 3);
    unusable.truncate(unusable.len() - 60);
    let both = uid_key(artifact([unusable, keybag(0, 6)].concat()));
    assert_eq!(run("iphone-passcode", &both).unwrap().len(), 1);
    assert_eq!(both.take_skipped().len(), 1);
}

#[test]
fn keybags_in_large_files_are_detected() {
    let selected = |slug: &str, data: Vec<u8>| {
        // Detection, unlike a direct probe, applies the read budget.
        matches!(
            extract::select(&[extract::by_slug(slug).unwrap()], &artifact(data)),
            extract::Selection::Unique(_)
        )
    };
    for size in [1_048_513, 1_900_000, 4_000_000] {
        let mut list = [b"bplist00".to_vec(), keybag(1, 3)].concat();
        list.resize(size, 0);
        assert!(selected("itunes-backup", list), "{size}");
        let mut system = keybag(0, 3);
        system.resize(size, 0);
        assert!(selected("iphone-passcode", system), "{size}");
    }
}

#[test]
fn ordinary_words_are_not_keybags() {
    let text = artifact("VERSION 1.0\nSALTED butter and VERSatile tools\n");
    assert_eq!(probe("iphone-passcode", &text), Probe::No);
    assert_eq!(probe("itunes-backup", &text), Probe::No);
}

/// Counts the reads, which do not depend on the speed of the machine.
struct Counted {
    data: Vec<u8>,
    reads: Arc<AtomicUsize>,
}

impl ReadAt for Counted {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let rest = &self.data[(offset as usize).min(self.data.len())..];
        let count = rest.len().min(out.len());
        out[..count].copy_from_slice(&rest[..count]);
        Ok(count)
    }
}

#[test]
fn repeated_keybag_headers_do_not_stall_the_scan() {
    const HEADERS: usize = 8_000;
    let reads = Arc::new(AtomicUsize::new(0));
    let headers = Counted {
        data: record(b"VERS", &3_u32.to_be_bytes()).repeat(HEADERS),
        reads: Arc::clone(&reads),
    };
    assert!(run("iphone-passcode", &Artifact::new("input", headers)).is_err());
    let reads = reads.load(Ordering::Relaxed);
    assert!(reads < 10 * HEADERS, "{reads} reads");
}

#[test]
fn a_raw_uid_key_may_end_in_white_space() {
    let bag = uid_key(artifact(keybag(0, 3)));
    let lines = run("iphone-passcode", &bag).unwrap();
    assert!(lines[0].starts_with(&format!("$uido${}$", "0a".repeat(16))));
}

#[test]
fn keychains_of_every_version_are_read() {
    let file = fixture("apple-keychain", "login.keychain");
    let version = file
        .windows(4)
        .position(|w| w == [0xfa, 0xde, 7, 0x11])
        .unwrap()
        + 4;
    for number in [0x100_u32, 0x101, 0x200] {
        let mut file = file.clone();
        file[version..version + 4].copy_from_slice(&number.to_be_bytes());
        assert_eq!(
            run("apple-keychain", &artifact(file)).unwrap(),
            expected("apple-keychain", "login.hash")
        );
    }
    let mut file = file.clone();
    file[version..version + 4].copy_from_slice(&0x300_u32.to_be_bytes());
    assert!(matches!(
        probe("apple-keychain", &artifact(file)),
        Probe::Maybe(reason) if reason.contains("version 0x300")
    ));
}

#[test]
fn a_cut_keychain_gives_no_made_up_hash() {
    let file = fixture("apple-keychain", "login.keychain");
    let blob = file
        .windows(4)
        .position(|w| w == [0xfa, 0xde, 7, 0x11])
        .unwrap();
    let mut key_blob = file[blob..].to_vec();
    key_blob[8..12].copy_from_slice(&0x60_u32.to_be_bytes());
    // A key blob, which starts with the same magic, before a cut database blob.
    let mut cut = file[..file.len() - 30].to_vec();
    cut.splice(blob - 24..blob - 24, []);
    let joined = [key_blob, cut].concat();
    assert!(run("apple-keychain", &artifact(joined)).is_err());
}

#[test]
fn every_keychain_of_a_file_is_read() {
    let first = fixture("apple-keychain", "login.keychain");
    let mut second = first.clone();
    let iv = second
        .windows(8)
        .position(|w| w == [0x66, 0, 0x1a, 0xd4, 0xe0, 0x49, 0x8d, 0xc7]);
    second[iv.unwrap()] = 0x67;
    let both = artifact([first.clone(), second].concat());
    assert_eq!(run("apple-keychain", &both).unwrap().len(), 2);

    let damaged = artifact([first[..first.len() / 2].to_vec(), first].concat());
    assert_eq!(run("apple-keychain", &damaged).unwrap().len(), 1);
    assert_eq!(damaged.take_skipped().len(), 1);
}

#[test]
fn aes_disk_images_may_have_a_second_key() {
    let image = fixture("apple-dmg-v2-aes", "aes.dmg");
    let header = image[96..96 + 104 + 64].to_vec();
    let mut two = image.clone();
    two[72..76].copy_from_slice(&2_u32.to_be_bytes());
    // The first key belongs to a certificate, the second to the password.
    let password = u32::try_from(image.len()).unwrap();
    let pointer = |kind: u32, offset: u32| {
        [kind, 0, offset, 0, 168]
            .iter()
            .flat_map(|word| word.to_be_bytes())
            .collect::<Vec<_>>()
    };
    two[76..96].copy_from_slice(&pointer(2, 200));
    two[96..116].copy_from_slice(&pointer(1, password));
    two.extend(header);
    assert_eq!(
        run("apple-dmg-v2-aes", &artifact(two)).unwrap(),
        expected("apple-dmg-v2-aes", "aes.hash")
    );
}
