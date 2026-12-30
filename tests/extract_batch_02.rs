//! Extraction tests for RAR5, 7-Zip, Office, and sheet protection artifacts.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::RenderOptions;
use omniex::extract::{self, Artifact, Probe};

fn fixture(directory: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(directory)
        .join(name)
}

fn artifact(directory: &str, name: &str) -> Artifact {
    Artifact::from_bytes(name, std::fs::read(fixture(directory, name)).unwrap())
}

fn expected_hashes(directory: &str, name: &str) -> Vec<String> {
    std::fs::read_to_string(fixture(directory, name))
        .unwrap()
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

fn extracted(slug: &str, directory: &str, name: &str) -> Vec<String> {
    let extractor = extract::by_slug(slug).expect("extractor is registered");
    extractor
        .extract(&artifact(directory, name))
        .expect("extract")
        .iter()
        .map(|hash| hash.render(&RenderOptions::default()).unwrap())
        .collect()
}

#[test]
fn rar5_extracts_every_file_record() {
    assert_eq!(
        extracted("rar5", "rar5", "archive.rar"),
        expected_hashes("rar5", "archive.hash")
    );
    assert_eq!(
        extracted("rar5", "rar5", "header.rar"),
        expected_hashes("rar5", "header.hash")
    );
}

#[test]
fn rar5_probe_and_negative_inputs() {
    let extractor = extract::by_slug("rar5").expect("RAR5 extractor");
    assert!(matches!(
        extractor.probe(&artifact("rar5", "archive.rar")),
        Probe::Yes(reason) if reason.contains("RAR5")
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", Vec::new())),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("text", b"not a rar".to_vec())),
        Probe::No
    );
    let data = std::fs::read(fixture("rar5", "archive.rar")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..40].to_vec()))
            .is_err()
    );
}

#[test]
fn sevenzip_extracts_the_aes_stream() {
    assert_eq!(
        extracted("sevenzip", "sevenzip", "archive.7z"),
        expected_hashes("sevenzip", "archive.hash")
    );
    assert_eq!(
        extracted("sevenzip", "sevenzip", "header.7z"),
        expected_hashes("sevenzip", "header.hash")
    );
    assert_eq!(
        extracted("sevenzip", "sevenzip", "compressed.7z"),
        expected_hashes("sevenzip", "compressed.hash")
    );
}

#[test]
fn sevenzip_rejects_header_ranges_that_overflow() {
    let extractor = extract::by_slug("sevenzip").expect("7-Zip extractor");
    for (offset, size) in [(u64::MAX - 8, 0), (0, u64::MAX - 8)] {
        let mut data = std::fs::read(fixture("sevenzip", "archive.7z")).unwrap();
        data[12..20].copy_from_slice(&offset.to_le_bytes());
        data[20..28].copy_from_slice(&size.to_le_bytes());
        let data = Artifact::from_bytes("overflow.7z", data);
        assert_eq!(extractor.probe(&data), Probe::No);
        assert!(extractor.extract(&data).is_err());
    }
}

#[test]
fn sevenzip_probe_and_negative_inputs() {
    let extractor = extract::by_slug("sevenzip").expect("7-Zip extractor");
    assert!(matches!(
        extractor.probe(&artifact("sevenzip", "archive.7z")),
        Probe::Yes(reason) if reason.contains("7-Zip")
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", Vec::new())),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("bad", b"7z\xbc\xaf\x27\x1c".to_vec())),
        Probe::No
    );
    let data = std::fs::read(fixture("sevenzip", "archive.7z")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..32].to_vec()))
            .is_err()
    );
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 * (crc & 1))
        })
    })
}

fn sevenzip_with_encoded_header(coder: &[u8], unpack_size: &[u8], packed: &[u8]) -> Vec<u8> {
    let mut header = vec![0x17, 0x06, 0x00, 0x01, 0x09];
    let size = u16::try_from(packed.len()).unwrap();
    assert!(size < 0x4000);
    header.extend([0x80 | (size >> 8) as u8, size as u8]);
    header.extend([0x00, 0x07, 0x0b, 0x01, 0x00, 0x01]);
    header.extend_from_slice(coder);
    header.push(0x0c);
    header.extend_from_slice(unpack_size);
    header.extend([0x00, 0x00]);

    let mut data = b"7z\xbc\xaf\x27\x1c\x00\x04\x00\x00\x00\x00".to_vec();
    data.extend((packed.len() as u64).to_le_bytes());
    data.extend((header.len() as u64).to_le_bytes());
    data.extend([0; 4]);
    let checksum = crc32(&data[12..]).to_le_bytes();
    data[8..12].copy_from_slice(&checksum);
    data.extend_from_slice(packed);
    data.extend(header);
    data
}

#[test]
fn sevenzip_rejects_oversized_encoded_headers() {
    let extractor = extract::by_slug("sevenzip").expect("7-Zip extractor");
    let mut huge = vec![0xff];
    huge.extend((1u64 << 40).to_le_bytes());
    let lzma = [0x23, 0x03, 0x01, 0x01, 0x05, 0x5d, 0x00, 0x00, 0x00, 0x7f];
    let lzma2 = [0x21, 0x21, 0x01, 0x18];
    let mut chunks = Vec::new();
    for _ in 0..33 {
        chunks.extend([0xbf, 0xff, 0xff, 0x00, 0x00, 0x00]);
    }
    chunks.push(0x00);

    for (name, data) in [
        ("lzma", sevenzip_with_encoded_header(&lzma, &huge, &[0; 16])),
        (
            "lzma2",
            sevenzip_with_encoded_header(&lzma2, &huge, &[0; 16]),
        ),
        (
            "lzma2 chunks",
            sevenzip_with_encoded_header(&lzma2, &[0x10], &chunks),
        ),
    ] {
        let artifact = Artifact::from_bytes(name, data);
        assert_eq!(extractor.probe(&artifact), Probe::No, "{name}");
        let error = extractor
            .extract(&artifact)
            .err()
            .expect("rejected")
            .to_string();
        assert!(
            error.contains(&format!("exceeds {} bytes", 64 * 1024 * 1024)),
            "{name}: {error}"
        );
    }
}

#[test]
fn oldoffice_extracts_word_and_excel_verifiers() {
    assert_eq!(
        extracted("oldoffice", "oldoffice", "word.doc"),
        expected_hashes("oldoffice", "word.hash")
    );
    assert_eq!(
        extracted("oldoffice", "oldoffice", "excel.xls"),
        expected_hashes("oldoffice", "excel.hash")
    );
}

#[test]
fn oldoffice_probe_and_negative_inputs() {
    let extractor = extract::by_slug("oldoffice").expect("old Office extractor");
    assert!(matches!(
        extractor.probe(&artifact("oldoffice", "word.doc")),
        Probe::Yes(reason) if reason.contains("Office")
    ));
    assert_eq!(
        extractor.probe(&artifact("office", "standard.docx")),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", Vec::new())),
        Probe::No
    );
    let data = std::fs::read(fixture("oldoffice", "word.doc")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..600].to_vec()))
            .is_err()
    );
}

#[test]
fn office_extracts_standard_and_agile_verifiers() {
    assert_eq!(
        extracted("office", "office", "standard.docx"),
        expected_hashes("office", "standard.hash")
    );
    assert_eq!(
        extracted("office", "office", "agile-2010.docx"),
        expected_hashes("office", "agile-2010.hash")
    );
    assert_eq!(
        extracted("office", "office", "agile-2013.docx"),
        expected_hashes("office", "agile-2013.hash")
    );
}

#[test]
fn office_probe_and_negative_inputs() {
    let extractor = extract::by_slug("office").expect("Office extractor");
    assert!(matches!(
        extractor.probe(&artifact("office", "standard.docx")),
        Probe::Yes(reason) if reason.contains("EncryptionInfo")
    ));
    assert_eq!(
        extractor.probe(&artifact("oldoffice", "word.doc")),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", Vec::new())),
        Probe::No
    );
    let data = std::fs::read(fixture("office", "agile-2010.docx")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..700].to_vec()))
            .is_err()
    );
}

#[test]
fn office_short_standard_encryption_header_is_rejected() {
    let extractor = extract::by_slug("office").expect("Office extractor");
    let data = std::fs::read(fixture("office", "standard.docx")).unwrap();
    let name: Vec<u8> = "EncryptionInfo"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let entry = data
        .windows(name.len())
        .position(|window| window == name)
        .expect("EncryptionInfo directory entry");
    for size in [8u32, 12, 40, 43, 44] {
        let mut truncated = data.clone();
        truncated[entry + 120..entry + 124].copy_from_slice(&size.to_le_bytes());
        let artifact = Artifact::from_bytes("short-header.docx", truncated);
        extractor.probe(&artifact);
        assert!(extractor.extract(&artifact).is_err(), "size {size}");
    }
}

#[test]
fn sheet_protection_extracts_every_worksheet() {
    assert_eq!(
        extracted(
            "office2016-sheetprotection",
            "office2016-sheetprotection",
            "sheets.xlsx"
        ),
        expected_hashes("office2016-sheetprotection", "sheets.hash")
    );
}

#[test]
fn sheet_protection_probe_and_negative_inputs() {
    let extractor =
        extract::by_slug("office2016-sheetprotection").expect("sheet protection extractor");
    assert!(matches!(
        extractor.probe(&artifact(
            "office2016-sheetprotection",
            "sheets.xlsx"
        )),
        Probe::Yes(reason) if reason.contains("protection")
    ));
    assert_eq!(
        extractor.probe(&artifact("office", "standard.docx")),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", Vec::new())),
        Probe::No
    );
    let data = std::fs::read(fixture("office2016-sheetprotection", "sheets.xlsx")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..64].to_vec()))
            .is_err()
    );
}

#[test]
fn sheet_protection_streams_large_worksheets() {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    let source = std::fs::read(fixture("office2016-sheetprotection", "sheets.xlsx")).unwrap();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(source)).unwrap();
    let mut sheet = String::new();
    std::io::Read::read_to_string(
        &mut archive.by_name("xl/worksheets/sheet1.xml").unwrap(),
        &mut sheet,
    )
    .unwrap();
    let split = sheet.find("<sheetProtection").unwrap();
    let mut xml = sheet.as_bytes()[..split].to_vec();
    xml.resize(xml.len() + 16 * 1024 * 1024, b' ');
    xml.extend_from_slice(&sheet.as_bytes()[split..]);

    let mut data = std::io::Cursor::new(Vec::new());
    let mut zip = zip::ZipWriter::new(&mut data);
    zip.start_file("xl/worksheets/sheet1.xml", SimpleFileOptions::default())
        .unwrap();
    zip.write_all(&xml).unwrap();
    zip.finish().unwrap();
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("large-sheet.xlsx");
    std::fs::write(&path, data.into_inner()).unwrap();

    let output = omniex().arg("extract").arg(&path).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().lines().next(),
        expected_hashes("office2016-sheetprotection", "sheets.hash")
            .first()
            .map(String::as_str)
    );
}

#[test]
fn cli_auto_detects_and_selects_by_type() {
    for (directory, name, slug) in [
        ("rar5", "header.rar", "rar5"),
        ("sevenzip", "archive.7z", "sevenzip"),
        ("oldoffice", "word.doc", "oldoffice"),
        ("office", "standard.docx", "office"),
        (
            "office2016-sheetprotection",
            "sheets.xlsx",
            "office2016-sheetprotection",
        ),
    ] {
        let auto = omniex()
            .arg("extract")
            .arg(fixture(directory, name))
            .output()
            .unwrap();
        assert!(auto.status.success(), "{directory}/{name}: {auto:?}");

        let typed = omniex()
            .arg("extract")
            .arg("--type")
            .arg(slug)
            .arg(fixture(directory, name))
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(typed.status.success(), "{directory}/{name}: {typed:?}");
        let value: serde_json::Value = serde_json::from_slice(&typed.stdout).unwrap();
        assert_eq!(value["results"][0]["type"], slug);

        let all = omniex()
            .arg("extract")
            .arg("--all")
            .arg(fixture(directory, name))
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(all.status.success(), "{directory}/{name}: {all:?}");
        let value: serde_json::Value = serde_json::from_slice(&all.stdout).unwrap();
        assert!(
            value["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["type"] == slug)
        );
    }
}

#[test]
fn cli_rejects_wrong_type_and_empty_input() {
    let wrong = omniex()
        .arg("extract")
        .arg("--type")
        .arg("office")
        .arg(fixture("rar5", "archive.rar"))
        .output()
        .unwrap();
    assert!(!wrong.status.success());

    let empty = omniex()
        .arg("extract")
        .arg("--type")
        .arg("rar5")
        .arg(fixture("rar5", "manifest.toml"))
        .output()
        .unwrap();
    assert!(!empty.status.success());
}

#[test]
fn apple_keychain_extracts_the_database_blob() {
    assert_eq!(
        extracted("apple-keychain", "apple-keychain", "login.keychain"),
        expected_hashes("apple-keychain", "login.hash")
    );
}

#[test]
fn apple_keychain_probe_and_negative_inputs() {
    let extractor = extract::by_slug("apple-keychain").expect("Apple keychain extractor");
    assert!(matches!(
        extractor.probe(&artifact("apple-keychain", "login.keychain")),
        Probe::Yes(reason) if reason.contains("keychain")
    ));
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", Vec::new())),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("text", b"not a keychain".to_vec())),
        Probe::No
    );
    let data = std::fs::read(fixture("apple-keychain", "login.keychain")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..80].to_vec()))
            .is_err()
    );
    assert!(
        extractor
            .extract(&Artifact::from_bytes(
                "truncated",
                data[..data.len() - 60].to_vec()
            ))
            .is_err()
    );
}

#[test]
fn apple_secure_notes_extracts_every_protected_note() {
    assert_eq!(
        extracted(
            "apple-secure-notes",
            "apple-secure-notes",
            "NoteStore.sqlite"
        ),
        expected_hashes("apple-secure-notes", "NoteStore.hash")
    );
}

#[test]
fn apple_secure_notes_probe_and_negative_inputs() {
    let extractor = extract::by_slug("apple-secure-notes").expect("Apple Notes extractor");
    assert!(matches!(
        extractor.probe(&artifact("apple-secure-notes", "NoteStore.sqlite")),
        Probe::Yes(reason) if reason.contains("Notes")
    ));
    assert_eq!(
        extractor.probe(&artifact("apple-secure-notes", "empty.sqlite")),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("empty", Vec::new())),
        Probe::No
    );
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("text", b"not a database".to_vec())),
        Probe::No
    );
    assert!(
        extractor
            .extract(&artifact("apple-secure-notes", "empty.sqlite"))
            .is_err()
    );
    let data = std::fs::read(fixture("apple-secure-notes", "NoteStore.sqlite")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("short", data[..512].to_vec()))
            .is_err()
    );
}

#[test]
fn macos_shadow_hash_plists_extract() {
    assert_eq!(
        extracted("macos-sha1", "macos-sha1", "user.plist"),
        expected_hashes("macos-sha1", "user.hash")
    );
    assert_eq!(
        extracted("macos-sha512", "macos-sha512", "user.plist"),
        expected_hashes("macos-sha512", "user.hash")
    );
    assert_eq!(
        extracted("macos-pbkdf2-sha512", "macos-pbkdf2-sha512", "user.plist"),
        expected_hashes("macos-pbkdf2-sha512", "user.hash")
    );
}

#[test]
fn macos_shadow_hash_probe_and_negative_inputs() {
    for (slug, directory) in [
        ("macos-sha1", "macos-sha1"),
        ("macos-sha512", "macos-sha512"),
        ("macos-pbkdf2-sha512", "macos-pbkdf2-sha512"),
    ] {
        let extractor = extract::by_slug(slug).expect("macOS extractor");
        assert!(matches!(
            extractor.probe(&artifact(directory, "user.plist")),
            Probe::Yes(reason) if reason.contains("macOS")
        ));
        assert_eq!(
            extractor.probe(&Artifact::from_bytes("empty", Vec::new())),
            Probe::No
        );
        assert_eq!(
            extractor.probe(&Artifact::from_bytes("text", b"not a plist".to_vec())),
            Probe::No
        );
        let data = std::fs::read(fixture(directory, "user.plist")).unwrap();
        assert!(
            extractor
                .extract(&Artifact::from_bytes("short", data[..32].to_vec()))
                .is_err()
        );
    }

    assert_eq!(
        extract::by_slug("macos-sha1")
            .unwrap()
            .probe(&artifact("macos-sha512", "user.plist")),
        Probe::No
    );
    assert_eq!(
        extract::by_slug("macos-pbkdf2-sha512")
            .unwrap()
            .probe(&artifact("macos-sha512", "user.plist")),
        Probe::No
    );
}

#[test]
fn apple_cli_auto_detects_and_selects_by_type() {
    for (directory, name, slug) in [
        ("apple-keychain", "login.keychain", "apple-keychain"),
        (
            "apple-secure-notes",
            "NoteStore.sqlite",
            "apple-secure-notes",
        ),
        ("macos-sha1", "user.plist", "macos-sha1"),
        ("macos-sha512", "user.plist", "macos-sha512"),
        ("macos-pbkdf2-sha512", "user.plist", "macos-pbkdf2-sha512"),
    ] {
        let auto = omniex()
            .arg("extract")
            .arg(fixture(directory, name))
            .output()
            .unwrap();
        assert!(auto.status.success(), "{directory}/{name}: {auto:?}");

        let typed = omniex()
            .arg("extract")
            .arg("--type")
            .arg(slug)
            .arg(fixture(directory, name))
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(typed.status.success(), "{directory}/{name}: {typed:?}");
        let value: serde_json::Value = serde_json::from_slice(&typed.stdout).unwrap();
        assert_eq!(value["results"][0]["type"], slug);

        let all = omniex()
            .arg("extract")
            .arg("--all")
            .arg(fixture(directory, name))
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert!(all.status.success(), "{directory}/{name}: {all:?}");
        let value: serde_json::Value = serde_json::from_slice(&all.stdout).unwrap();
        assert!(
            value["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["type"] == slug)
        );
    }
}

#[test]
fn apple_cli_rejects_wrong_type_and_empty_input() {
    let wrong = omniex()
        .arg("extract")
        .arg("--type")
        .arg("macos-sha1")
        .arg(fixture("macos-sha512", "user.plist"))
        .output()
        .unwrap();
    assert!(!wrong.status.success());

    let empty = omniex()
        .arg("extract")
        .arg("--type")
        .arg("apple-keychain")
        .arg(fixture("apple-keychain", "manifest.toml"))
        .output()
        .unwrap();
    assert!(!empty.status.success());
}

#[test]
fn sevenzip_encodes_filters_and_each_folders_own_first_file() {
    let extracted = |_: &str, directory: &str, name: &str| -> Vec<String> {
        extract::by_slug("sevenzip")
            .unwrap()
            .extract(&artifact(directory, name))
            .unwrap()
            .iter()
            .map(|hash| {
                hash.render(&RenderOptions {
                    tool: omniex::Tool::John,
                    ..RenderOptions::default()
                })
                .unwrap()
            })
            .collect()
    };
    for name in ["bcj", "delta", "multi"] {
        assert_eq!(
            extracted("sevenzip", "sevenzip", &format!("{name}.7z")),
            expected_hashes("sevenzip", &format!("{name}.hash")),
            "{name}"
        );
    }
    let bcj = extracted("sevenzip", "sevenzip", "bcj.7z");
    assert!(
        bcj[0].starts_with("$7z$18$"),
        "BCJ (1 << 4) over LZMA2 (2): {}",
        bcj[0]
    );
    let delta = extracted("sevenzip", "sevenzip", "delta.7z");
    assert!(
        delta[0].starts_with("$7z$130$"),
        "Delta is John's preprocessor 8: {}",
        delta[0]
    );

    let multi = extracted("sevenzip", "sevenzip", "multi.7z");
    let crc_len = |hash: &str| hash.rsplit('$').nth(1).unwrap().to_owned();
    assert_eq!(crc_len(&multi[0]), (25 * 4).to_string());
    assert_eq!(
        crc_len(&multi[1]),
        (34 * 5).to_string(),
        "the second folder's first file"
    );

    let extractor = extract::by_slug("sevenzip").unwrap();
    let values = extractor.extract(&artifact("sevenzip", "bcj.7z")).unwrap();
    assert!(
        values[0]
            .modes()
            .iter()
            .all(|mode| !matches!(mode, omniex::Mode::Hashcat(_)))
    );
    let values = extractor
        .extract(&artifact("sevenzip", "multi.7z"))
        .unwrap();
    assert!(values[0].modes().contains(&omniex::Mode::Hashcat(11600)));
}

fn workbook(parts: &[(&str, String)]) -> Artifact {
    use std::io::Write;
    let mut data = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut data);
        for (name, xml) in parts {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(xml.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
    }
    Artifact::from_bytes("book.xlsx", data.into_inner())
}

fn protected(element: &str, prefix: &str, algorithm: &str, salt: &str) -> String {
    let name = |name: &str| {
        if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}{}{}", name[..1].to_uppercase(), &name[1..])
        }
    };
    format!(
        "<root><{element} {}=\"{algorithm}\" {}=\"{}==\" {}=\"{salt}\" {}=\"100000\"/></root>",
        name("algorithmName"),
        name("hashValue"),
        "A".repeat(86),
        name("saltValue"),
        name("spinCount"),
    )
}

const SHEET_SALT: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

#[test]
fn every_excel_protection_password_is_read() {
    let extractor = extract::by_slug("office2016-sheetprotection").unwrap();
    for (part, element, prefix) in [
        ("xl/worksheets/sheet1.xml", "sheetProtection", ""),
        ("xl/worksheets/sheet1.xml", "protectedRange", ""),
        ("xl/chartsheets/sheet1.xml", "sheetProtection", ""),
        ("xl/macrosheets/sheet1.xml", "xm:sheetProtection", ""),
        ("xl/dialogsheets/sheet1.xml", "sheetProtection", ""),
        ("xl/workbook.xml", "workbookProtection", "workbook"),
        ("xl/workbook.xml", "workbookProtection", "revisions"),
        ("xl/workbook.xml", "fileSharing", ""),
    ] {
        let book = workbook(&[(part, protected(element, prefix, "SHA-512", SHEET_SALT))]);
        assert!(
            matches!(extractor.probe(&book), Probe::Yes(_)),
            "{part} {element} {prefix}"
        );
        assert_eq!(extractor.extract(&book).unwrap().len(), 1);
    }
}

#[test]
fn unreadable_protection_does_not_hide_other_sheets() {
    let extractor = extract::by_slug("office2016-sheetprotection").unwrap();
    let sheet = |algorithm, salt| protected("sheetProtection", "", algorithm, salt);
    let book = workbook(&[
        ("xl/worksheets/sheet1.xml", sheet("SHA-512", "AAAAAAAAAAA=")),
        ("xl/worksheets/sheet2.xml", sheet("SHA-256", SHEET_SALT)),
        ("xl/worksheets/sheet3.xml", sheet("SHA-512", SHEET_SALT)),
    ]);
    assert_eq!(extractor.extract(&book).unwrap().len(), 1);
    assert_eq!(
        book.take_skipped(),
        [
            "a protection password in xl/worksheets/sheet1.xml: Office protection salt must be 16 bytes",
            "a protection password in xl/worksheets/sheet2.xml, which uses SHA-256 instead of SHA-512",
        ]
    );

    let other = workbook(&[("xl/worksheets/sheet1.xml", sheet("SHA-256", SHEET_SALT))]);
    assert!(matches!(
        extractor.probe(&other),
        Probe::Unsupported(reason) if reason.contains("SHA-256")
    ));
    let binary = workbook(&[("xl/worksheets/sheet1.bin", String::new())]);
    let error = extractor.extract(&binary).err().unwrap().to_string();
    assert!(error.contains(".xlsb"), "{error}");
}
