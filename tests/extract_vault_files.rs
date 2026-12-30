//! Backups, keystores, encrypted databases and volumes: damaged records
//! beside good ones, and files that only look like the format.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use omniex::extract::{
    self, Artifact, ExtractError, ExtractOptions, MemorySource, Probe, Selection,
};
use omniex::{Mode, RenderOptions, Tool};

fn fixture(path: &str) -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/artifacts");
    std::fs::read(root.join(path)).unwrap()
}

fn file(name: &str, data: impl Into<Vec<u8>>) -> Artifact {
    Artifact::from_bytes(name, data.into())
}

fn options(artifact: Artifact, options: &[(&str, &str)]) -> Artifact {
    let mut set = ExtractOptions::new();
    for (name, value) in options {
        assert!(set.set(*name, Some((*value).to_owned())));
    }
    artifact.with_options(set)
}

/// The hashes in the form of whichever tool has one, and the notes.
fn run(slug: &str, artifact: &Artifact) -> Result<(Vec<String>, Vec<String>), ExtractError> {
    let _ = artifact.take_skipped();
    let hashes = extract::run(extract::by_slug(slug).unwrap(), artifact)?
        .iter()
        .map(|value| {
            [Tool::Hashcat, Tool::John]
                .into_iter()
                .find_map(|tool| {
                    let options = RenderOptions {
                        tool,
                        ..RenderOptions::default()
                    };
                    value.render(&options).ok()
                })
                .unwrap()
        })
        .collect();
    Ok((hashes, artifact.take_skipped()))
}

fn hashes(slug: &str, artifact: &Artifact) -> Vec<String> {
    let (hashes, notes) = run(slug, artifact).unwrap();
    assert!(notes.is_empty(), "{slug}: {notes:?}");
    hashes
}

fn error(slug: &str, artifact: &Artifact) -> String {
    run(slug, artifact).unwrap_err().to_string()
}

fn probe(slug: &str, artifact: &Artifact) -> Probe {
    extract::by_slug(slug).unwrap().probe(artifact)
}

fn modes(slug: &str, hash: &str) -> Vec<Mode> {
    let descriptor = omniex::registry::by_slug(slug).unwrap();
    omniex::registry::parse(descriptor, hash, &omniex::ParseOptions::default())
        .unwrap()
        .modes()
}

/// Bytes that look like ciphertext and are the same in every run.
fn random(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

#[test]
fn veeam_blocks_need_random_data_behind_their_lengths() {
    let good = fixture("veeam/sample.vbk");
    let lengths = [0x60, 0, 0, 0, 0x10, 0, 0, 0, 0x40, 0, 0, 0];
    let mut table = lengths.to_vec();
    table.resize(4096, 0);
    assert_eq!(probe("veeam", &file("libtable.so", table)), Probe::No);

    let cut = file("backup.vbk", [&good, &lengths[..], &random(50)].concat());
    let (found, notes) = run("veeam", &cut).unwrap();
    assert_eq!(found, hashes("veeam", &file("backup.vbk", good)));
    assert!(notes[0].contains("cut off"), "{notes:?}");
}

#[test]
fn android_backups_are_found_behind_other_lines_and_records() {
    let good = fixture("android-backup/sample.ab");
    let expected = hashes("android-backup", &file("backup.ab", good.clone()));

    let xiaomi = [b"MIUI BACKUP\n2\ncom.example.app App\n-1\n0\n", &good[..]].concat();
    let xiaomi = file("app.bak", xiaomi);
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &xiaomi),
        Selection::Unique(extractor) if extractor.slug() == "android-backup"
    ));
    assert_eq!(hashes("android-backup", &xiaomi), expected);

    let plain = b"ANDROID BACKUP\n5\n1\nnone\nsome compressed data\n1\n2\n3\n4\n5\n";
    let both = file("two.ab", [&plain[..], &good].concat());
    let (found, notes) = run("android-backup", &both).unwrap();
    assert_eq!(found, expected);
    assert!(notes[0].contains("not encrypted"), "{notes:?}");
    assert!(matches!(
        probe("android-backup", &file("plain.ab", plain.to_vec())),
        Probe::Unsupported(reason) if reason.contains("not encrypted")
    ));
}

/// A JKS store with `count` private key entries of one byte each.
fn jks(count: u32) -> Vec<u8> {
    let mut data = Vec::new();
    for value in [0xfeed_feedu32, 2, count] {
        data.extend_from_slice(&value.to_be_bytes());
    }
    for _ in 0..count {
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&[0, 1, b'k']);
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&1u32.to_be_bytes());
        data.push(7);
        data.extend_from_slice(&0u32.to_be_bytes());
    }
    data.extend_from_slice(&[9; 20]);
    data
}

#[test]
fn a_keystore_with_many_keys_does_not_fill_the_memory() {
    let store = file("many.jks", jks(20_000));
    let values = extract::by_slug("keystore")
        .unwrap()
        .extract(&store)
        .unwrap();
    assert!((2..100).contains(&values.len()), "{}", values.len());
    assert!(store.take_skipped()[0].contains("private keys"));
    assert_eq!(hashes("keystore", &file("few.jks", jks(20))).len(), 21);
}

#[test]
fn signal_values_are_taken_by_their_names() {
    let text = String::from_utf8(fixture("signal/SecureSMS-Preferences.xml")).unwrap();
    let expected = hashes("signal", &file("prefs.xml", text.clone()));
    let other = "<map><boolean name=\"other\" value=\"false\" />\
                 <int name=\"pref_local_number_count\" value=\"3\" />";
    let artifact = file("prefs.xml", text.replace("<map>", other));
    assert_eq!(hashes("signal", &artifact), expected);
    // Signal itself takes 100 when the count is not there.
    let without = text.replace("passphrase_iterations", "some_other_number");
    let found = hashes("signal", &file("prefs.xml", without));
    assert!(found[0].starts_with("$signal$1$100$"), "{found:?}");
    let message = error("signal", &file("signal.backup", random(4096)));
    assert!(message.contains("not backups"), "{message}");
}

#[test]
fn hostile_xml_is_not_parsed_by_signal() {
    let mut nested = String::from("<map>master_secret");
    for index in 0..2000 {
        nested.push_str(&format!("<a xmlns:n{index}=\"u\">"));
    }
    let mut attributes = String::from("<map>master_secret<a");
    for index in 0..100_000 {
        attributes.push_str(&format!(" a{index}=\"\""));
    }
    for text in [nested, attributes + "/></map>"] {
        assert_eq!(probe("signal", &file("hostile.xml", text)), Probe::No);
    }
}

#[test]
fn encrypted_databases_are_not_plain_ones() {
    let mut plain = b"SQLite format 3\0".to_vec();
    plain.extend(random(4096 - 16));
    for (slug, name) in [
        ("strip", "a.db"),
        ("enpass", "a.enpassdb"),
        ("sqlcipher", "a.db"),
    ] {
        let artifact = file(name, plain.clone());
        assert_eq!(probe(slug, &artifact), Probe::No, "{slug}");
        assert!(run(slug, &artifact).is_err(), "{slug}");
        let artifact = file(name, random(4096));
        assert!(matches!(probe(slug, &artifact), Probe::Maybe(_)), "{slug}");
    }
    let wallet = file("vault.walletx", random(4096));
    assert!(matches!(probe("enpass", &wallet), Probe::Maybe(_)));
}

#[test]
fn sqlcipher_parameters_are_options() {
    let database = || file("a.db", random(4096));
    let preset = options(database(), &[("preset", "1")]);
    let expected = hashes("sqlcipher", &preset);
    assert!(
        expected[0].starts_with("SQLCIPHER*1*64000*"),
        "{expected:?}"
    );
    let values = options(database(), &[("type", "1"), ("iterations", "64000")]);
    assert_eq!(hashes("sqlcipher", &values), expected);
    let companion = database().with_member(
        "sqlcipher-preset",
        MemorySource::from(b"\xef\xbb\xbf1\n".to_vec()),
    );
    assert_eq!(hashes("sqlcipher", &companion), expected);
    assert!(error("sqlcipher", &database()).contains("--opt preset=1"));
    let known = extract::by_slug("sqlcipher").unwrap().options();
    assert!(
        ["preset", "type", "iterations"]
            .iter()
            .all(|name| known.iter().any(|option| option.name == *name))
    );
}

#[test]
fn volume_headers_must_look_encrypted() {
    let prose = "A line of plain English text, as every document has many. ".repeat(100);
    let boot = [
        b"\xeb\x52\x90NTFS    \0\x02\x08\0\0".to_vec(),
        prose.as_bytes()[..2000].to_vec(),
        vec![0; 4096],
    ]
    .concat();
    for slug in ["truecrypt", "veracrypt", "diskcryptor"] {
        for data in [prose.as_bytes(), &boot] {
            let artifact = file("disk.img", data);
            assert_eq!(probe(slug, &artifact), Probe::No, "{slug}");
            assert!(error(slug, &artifact).contains("--opt offset="), "{slug}");
        }
        let disk = [boot.clone(), random(4096)].concat();
        let offset = boot.len().to_string();
        let disk = options(file("disk.img", disk), &[("offset", &offset)]);
        assert_eq!(
            hashes(slug, &disk),
            hashes(slug, &file("partition.img", random(4096))),
            "{slug}"
        );
    }
    let prose = file("letter.txt", prose);
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &prose),
        Selection::None
    ));
}

/// A disk image of 512-byte sectors with a GUID partition table.
fn gpt(partition: &[u8]) -> Vec<u8> {
    const SECTOR: usize = 512;
    let sectors = partition.len().div_ceil(SECTOR);
    let mut disk = vec![0; (40 + sectors + 40) * SECTOR];
    disk[446 + 4] = 0xee;
    disk[446 + 8] = 1;
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);
    disk[512..520].copy_from_slice(b"EFI PART");
    disk[512 + 72] = 2;
    disk[512 + 80] = 128;
    disk[512 + 84] = 128;
    let entry = 1024 + 128;
    disk[entry..entry + 16].fill(0x51);
    disk[entry + 32] = 40;
    disk[entry + 40..entry + 48].copy_from_slice(&(40 + sectors as u64 - 1).to_le_bytes());
    disk[40 * SECTOR..40 * SECTOR + partition.len()].copy_from_slice(partition);
    disk
}

#[test]
fn geli_providers_are_found_in_partitions() {
    let provider = fixture("geli/sample.img");
    let expected = hashes("geli", &file("provider.img", provider.clone()));
    let mut mbr = gpt(&provider);
    let disk = file("disk.img", mbr.clone());
    assert!(matches!(probe("geli", &disk), Probe::Yes(_)));
    assert_eq!(hashes("geli", &disk), expected);

    mbr[512..520].fill(0);
    mbr[446 + 4] = 0xa5;
    mbr[446 + 8] = 40;
    let sectors = provider.len().div_ceil(512) as u32;
    mbr[446 + 12..446 + 16].copy_from_slice(&sectors.to_le_bytes());
    assert_eq!(hashes("geli", &file("disk.img", mbr)), expected);
}

#[test]
fn lpcli_reads_companions_saved_by_windows_editors() {
    let verify = || file("verify", fixture("lpcli/verify.bin"));
    let with = |username: Vec<u8>, iterations: &[u8]| {
        verify()
            .with_member("username", MemorySource::from(username))
            .with_member("iterations", MemorySource::from(iterations.to_vec()))
    };
    let expected = hashes("lpcli", &with(b"user@example.com".to_vec(), b"1234"));
    let utf16: Vec<u8> = "\u{feff}user@example.com\r\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    for username in [b"\xef\xbb\xbfuser@example.com\n".to_vec(), utf16] {
        assert_eq!(hashes("lpcli", &with(username, b"1234\n")), expected);
    }
    let message = error("lpcli", &with(b"user@example.com".to_vec(), b"100,100"));
    assert!(
        message.contains("invalid") && message.contains("100,100"),
        "{message}"
    );
    let message = error("lpcli", &with(vec![0xff, 0x41, 0x80], b"1234"));
    assert!(message.contains("neither UTF-8"), "{message}");

    let long = format!("{}@example.com", "a".repeat(21));
    assert_eq!(hashes("lpcli", &with(long[1..].into(), b"1234")).len(), 1);
    assert!(error("lpcli", &with(long.into(), b"1234")).contains("limits"));
}

#[test]
fn flask_cookies_that_no_tool_reads_are_reported() {
    let cookie = |payload: &str| {
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(payload),
            URL_SAFE_NO_PAD.encode([0x65, 0x4b, 0x1c, 0x2d]),
            URL_SAFE_NO_PAD.encode([7; 20])
        )
    };
    let short = cookie(r#"{"user":1}"#);
    let long = cookie(&format!(r#"{{"_id":"{}"}}"#, "a".repeat(150)));
    let mut packed = vec![0x78, 0x9c];
    packed.extend(random(60));
    let compressed = format!(
        ".{}{}",
        URL_SAFE_NO_PAD.encode(packed),
        &short[short.find('.').unwrap()..]
    );

    for (left_out, reason) in [(&long, "does not read"), (&compressed, "compressed")] {
        let alone = file("cookie.txt", left_out.as_str());
        assert!(matches!(
            probe("flask-session", &alone),
            Probe::Unsupported(_)
        ));
        assert!(error("flask-session", &alone).contains(reason));
        let both = file(
            "cookies.txt",
            format!("session={short}\nsession={left_out}\n"),
        );
        let (found, notes) = run("flask-session", &both).unwrap();
        assert_eq!(found, [short.as_str()]);
        assert!(notes[0].contains(reason), "{notes:?}");
    }
}

#[test]
fn known_hosts_markers_and_comments_do_not_hide_entries() {
    let token = format!(
        "|1|{}|{}",
        STANDARD.encode([1; 20]),
        STANDARD.encode([2; 20])
    );
    let other = token.replace("AQEB", "AwMD");
    let mut data = format!("{token} ssh-ed25519 AAAA comment ").into_bytes();
    data.extend_from_slice(b"caf\xe9\n");
    data.extend_from_slice(format!("@revoked {other} ssh-rsa AAAA\n").as_bytes());
    let artifact = file("known_hosts", data);
    assert!(matches!(probe("known-hosts", &artifact), Probe::Yes(_)));
    assert_eq!(hashes("known-hosts", &artifact).len(), 2);
}

#[test]
fn xca_is_named_only_when_its_password_was_seen() {
    let mut large = b"SQLite format 3\0\x10\0".to_vec();
    large.resize(3 << 20, b'x');
    match extract::select(extract::EXTRACTORS, &file("large.db", large)) {
        Selection::None => {}
        Selection::Unconfirmed(candidates) => assert!(
            candidates
                .iter()
                .all(|candidate| candidate.extractor.slug() != "xca")
        ),
        _ => panic!("a plain database was recognized"),
    }
}

#[test]
fn modes_follow_the_limits_of_the_loaders() {
    let rar = |length: usize| {
        let hash = format!(
            "$RAR3$*1*{}*{}*{length}*{length}*33*{}*35",
            "0a".repeat(8),
            "0b".repeat(4),
            "0c".repeat(length)
        );
        modes("rar3p", &hash)
    };
    assert!(rar(327_520).contains(&Mode::Hashcat(23800)));
    assert_eq!(rar(327_536), [Mode::John("rar")]);

    let recovery = |kind: u8| {
        let hash = format!(
            "$bitlocker${kind}$16${}$1048576$12${}$60${}",
            "0a".repeat(16),
            "0b".repeat(12),
            "0c".repeat(60)
        );
        modes("bitlocker", &hash)
    };
    assert_eq!(recovery(0), [Mode::John("BitLocker")]);
    for kind in [2, 3] {
        assert_eq!(recovery(kind), [Mode::John("BitLocker-opencl")]);
    }
}

#[test]
fn java_key_aliases_are_cut_to_what_hashcat_reads() {
    let value = omniex::types::JksPrivateKey {
        checksum: [1; 20],
        iv: [2; 20],
        encrypted_key: vec![3; 32],
        der1: [0x30],
        der2: [4; 14],
        alias: format!("*{}", "\u{e9}".repeat(40)),
    };
    let hash = omniex::Render::render(&value, &RenderOptions::default()).unwrap();
    let alias = hash.rsplit('*').next().unwrap();
    assert_eq!(alias, "\u{e9}".repeat(32));
    assert_eq!(hash.matches('*').count(), 6);
    assert_eq!(modes("jks-private-key", &hash), [Mode::Hashcat(15500)]);
}

#[test]
fn bitwarden_reads_both_iteration_counts() {
    let hash = |server: &str| {
        format!(
            "$bitwarden$2*100000*{server}*{}*{}",
            STANDARD.encode("user@example.com"),
            STANDARD.encode([5; 32])
        )
    };
    assert_eq!(
        modes("bitwarden-master-hash", &hash("300")),
        [Mode::Hashcat(23400)]
    );
    let descriptor = omniex::registry::by_slug("bitwarden-master-hash").unwrap();
    let options = omniex::ParseOptions::default();
    assert!(omniex::registry::parse(descriptor, &hash("0"), &options).is_err());
}
