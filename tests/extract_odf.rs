//! Encrypted OpenDocument package extraction.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, Probe};
use omniex::{Mode, RenderOptions};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/odf")
        .join(name)
}

fn artifact() -> Artifact {
    Artifact::from_bytes("sample.odt", std::fs::read(fixture("sample.odt")).unwrap())
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn odf_probe_requires_an_encrypted_manifest() {
    let extractor = extract::by_slug("odf").expect("ODF extractor");
    assert!(matches!(
        extractor.probe(&artifact()),
        Probe::Yes(reason) if reason == "encrypted OpenDocument manifest"
    ));
    let plain = scratch_zip("plain.odt", "<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"><manifest:file-entry manifest:full-path=\"content.xml\"/></manifest:manifest>".as_bytes());
    assert_eq!(
        extractor.probe(&Artifact::from_bytes("plain.odt", plain)),
        Probe::No
    );
}

fn scratch_zip(name: &str, manifest: &[u8]) -> Vec<u8> {
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    let _ = name;
    let mut data = Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut data);
        zip.start_file("META-INF/manifest.xml", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(manifest).unwrap();
        zip.start_file("content.xml", SimpleFileOptions::default())
            .unwrap();
        zip.write_all(&[7; 1040]).unwrap();
        zip.finish().unwrap();
    }
    data.into_inner()
}

#[test]
fn odf_extracts_the_package_hash() {
    let extractor = extract::by_slug("odf").expect("ODF extractor");
    let hashes = extractor.extract(&artifact()).expect("extract");
    assert_eq!(hashes.len(), 1);
    assert_eq!(
        hashes[0].render(&RenderOptions::default()).unwrap(),
        std::fs::read_to_string(fixture("sample.hash"))
            .unwrap()
            .trim_end()
    );
    assert!(hashes[0].modes().contains(&Mode::Hashcat(18400)));
    assert!(hashes[0].modes().contains(&Mode::John("ODF")));
}

#[test]
fn odf_uses_the_content_entry_encryption_parameters() {
    let manifest = br#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
 <manifest:file-entry manifest:full-path="meta.xml">
  <manifest:encryption-data manifest:checksum="AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" manifest:checksum-type="SHA256" manifest:algorithm-name="aes256-cbc" manifest:initialisation-vector="AAECAwQFBgcICQoLDA0ODw==" manifest:salt="AAAAAAAAAAAAAAAAAAAAAA==" manifest:iteration-count="1" manifest:key-size="32" manifest:start-key-generation-name="SHA256"/>
 </manifest:file-entry>
 <manifest:file-entry manifest:full-path="content.xml">
  <manifest:encryption-data manifest:checksum="AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" manifest:checksum-type="SHA256" manifest:algorithm-name="aes256-cbc" manifest:initialisation-vector="AAECAwQFBgcICQoLDA0ODw==" manifest:salt="AAECAwQFBgcICQoLDA0ODw==" manifest:iteration-count="10240" manifest:key-size="32" manifest:start-key-generation-name="SHA256"/>
 </manifest:file-entry>
</manifest:manifest>"#;
    let extractor = extract::by_slug("odf").expect("ODF extractor");
    let hashes = extractor
        .extract(&Artifact::from_bytes(
            "multi-entry.odt",
            scratch_zip("multi-entry.odt", manifest),
        ))
        .expect("extract");
    let rendered = hashes[0].render(&RenderOptions::default()).unwrap();
    assert!(rendered.contains("*10240*32*"), "{rendered}");
    assert!(rendered.contains("*16*000102030405060708090a0b0c0d0e0f*"));
}

#[test]
fn odf_auto_detects_and_reports_json() {
    let auto = omniex()
        .arg("extract")
        .arg(fixture("sample.odt"))
        .output()
        .unwrap();
    assert!(auto.status.success());

    let json = omniex()
        .arg("extract")
        .arg("--all")
        .arg(fixture("sample.odt"))
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(json.status.success());
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["results"][0]["type"], "odf");
}

#[test]
fn odf_rejects_unsupported_and_plain_packages() {
    let extractor = extract::by_slug("odf").expect("ODF extractor");
    let data = std::fs::read(fixture("sample.odt")).unwrap();
    assert!(
        extractor
            .extract(&Artifact::from_bytes("bad", data[..50].to_vec()))
            .is_err()
    );
    let plain = scratch_zip("plain.odt", "<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\"/>".as_bytes());
    assert!(
        extractor
            .extract(&Artifact::from_bytes("plain.odt", plain))
            .is_err()
    );
}

const CHECKSUM: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const IV: &str = "AQEBAQEBAQE=";
const SALT: &str = "AgICAgICAgICAgICAgICAg==";

fn package(members: &[(&str, usize, &str)]) -> Artifact {
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    let stored = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let entries: String = members
        .iter()
        .map(|(name, _, data)| {
            format!(
                "<manifest:file-entry manifest:media-type=\"text/xml\" manifest:full-path=\"{name}\">{data}</manifest:file-entry>"
            )
        })
        .collect();
    let manifest = format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE manifest:manifest PUBLIC \"-//OpenOffice.org//DTD Manifest 1.0//EN\" \"Manifest.dtd\">\n<manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\">{entries}</manifest:manifest>"
    );
    let mut data = Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut data);
        for (name, size, _) in members {
            zip.start_file(*name, stored).unwrap();
            zip.write_all(&vec![7; *size]).unwrap();
        }
        zip.start_file("META-INF/manifest.xml", stored).unwrap();
        zip.write_all(manifest.as_bytes()).unwrap();
        zip.finish().unwrap();
    }
    Artifact::from_bytes("document.odt", data.into_inner())
}

/// What OpenOffice.org 2 and 3 write: no start key generation, no key size.
fn blowfish(cipher: &str, checksum_type: &str) -> String {
    format!(
        "<manifest:encryption-data {checksum_type} manifest:checksum=\"{CHECKSUM}\"><manifest:algorithm manifest:algorithm-name=\"{cipher}\" manifest:initialisation-vector=\"{IV}\"/><manifest:key-derivation manifest:key-derivation-name=\"PBKDF2\" manifest:iteration-count=\"1024\" manifest:salt=\"{SALT}\"/></manifest:encryption-data>"
    )
}

fn line(artifact: &Artifact) -> Result<String, String> {
    extract::by_slug("odf")
        .unwrap()
        .extract(artifact)
        .map(|hashes| {
            hashes[0]
                .render(&RenderOptions {
                    tool: omniex::Tool::John,
                    ..RenderOptions::default()
                })
                .unwrap()
        })
        .map_err(|error| error.to_string())
}

#[test]
fn odf_defaults_are_those_of_the_old_formats() {
    let sha1 = "manifest:checksum-type=\"SHA1/1K\"";
    for (cipher, checksum) in [
        ("Blowfish CFB", sha1),
        ("Blowfish CFB", ""),
        (
            "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0#blowfish",
            sha1,
        ),
    ] {
        let artifact = package(&[("content.xml", 1024, &blowfish(cipher, checksum))]);
        assert!(
            line(&artifact)
                .unwrap()
                .starts_with(&format!("$odf$*0*0*1024*16*{}*8*", "00".repeat(20)))
        );
        assert!(matches!(
            extract::by_slug("odf").unwrap().probe(&artifact),
            Probe::Yes(_)
        ));
    }
}

#[test]
fn odf_takes_a_member_the_tools_can_check() {
    let data = blowfish("Blowfish CFB", "");
    let other = data.replace(SALT, "AwMDAwMDAwMDAwMDAwMDAw==");
    let artifact = package(&[("content.xml", 1023, &data), ("styles.xml", 1024, &other)]);
    let hash = line(&artifact).unwrap();
    assert!(
        hash.contains(&format!("*16*{}*", "03".repeat(16))),
        "{hash}"
    );

    let short = package(&[("content.xml", 1023, &data)]);
    assert!(line(&short).unwrap_err().contains("at least 1024 bytes"));
    assert!(matches!(
        extract::by_slug("odf").unwrap().probe(&short),
        Probe::Unsupported(_)
    ));
}

#[test]
fn odf_never_mixes_two_members() {
    let data = blowfish("Blowfish CFB", "");
    let artifact = package(&[
        ("content.xml", 2000, ""),
        ("Basic/Standard/Module1.xml", 1100, &data),
    ]);
    let hash = line(&artifact).unwrap();
    assert!(hash.ends_with(&"07".repeat(1024)), "the module's own data");
    let small = package(&[
        ("content.xml", 2000, ""),
        ("Basic/Standard/Module1.xml", 100, &data),
    ]);
    assert!(line(&small).is_err());
}

#[test]
fn odf_names_the_reason_for_recognized_documents() {
    let pgp = blowfish("Blowfish CFB", "").replace("\"PBKDF2\"", "\"PGP\"");
    let extractor = extract::by_slug("odf").unwrap();
    assert!(matches!(
        extractor.probe(&package(&[("content.xml", 2000, &pgp)])),
        Probe::Unsupported(reason) if reason.contains("OpenPGP")
    ));
    assert!(matches!(
        extractor.probe(&package(&[("encrypted-package", 2000, "")])),
        Probe::Unsupported(reason) if reason.contains("encrypted ODF package")
    ));
    let broken = blowfish("Blowfish CFB", "").replace("1024", "many");
    assert!(matches!(
        extractor.probe(&package(&[("content.xml", 2000, &broken)])),
        Probe::Maybe(reason) if reason.contains("iteration-count")
    ));
}

#[test]
fn odf_documents_over_the_probe_budget_are_detected() {
    let data = blowfish("Blowfish CFB", "");
    let artifact = package(&[
        ("Pictures/a.png", 3 << 20, ""),
        ("content.xml", 2000, &data),
    ]);
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &artifact),
        extract::Selection::Unique(extractor) if extractor.slug() == "odf"
    ));
}
