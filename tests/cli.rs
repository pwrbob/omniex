//! CLI behavior tests.

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

const MD5_HASH: &str = "8743b52063cd84097a65d1633f5c74f5";
const SALTED_MD5_HASH: &str = "3d83c8e717ff0e7ecfe187f088d69954:343141";

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

#[test]
fn parse_prints_the_rendered_hash() {
    omniex()
        .args(["parse", MD5_HASH, "--type", "md5", "--format", "hash"])
        .assert()
        .success()
        .stdout(format!("{MD5_HASH}\n"))
        .stderr("");
}

#[test]
fn parse_supports_john_format() {
    omniex()
        .args([
            "parse", MD5_HASH, "--type", "md5", "--tool", "john", "--format", "hash",
        ])
        .assert()
        .success()
        .stdout(format!("{MD5_HASH}\n"));
}

#[test]
fn parse_selects_a_type_by_slug() {
    omniex()
        .args([
            "parse",
            SALTED_MD5_HASH,
            "--type",
            "salted-md5",
            "--format",
            "hash",
        ])
        .assert()
        .success()
        .stdout(format!("{SALTED_MD5_HASH}\n"));
}

#[test]
fn parse_rejects_an_unknown_type_as_usage_error() {
    omniex()
        .args(["parse", MD5_HASH, "--type", "nope"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown hash type `nope`"));
}

#[test]
fn parse_reports_a_bad_hash() {
    omniex()
        .args(["parse", "not-a-hash"])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("no hash type matched"));
}

#[test]
fn parse_json_has_the_pinned_shape() {
    let output = omniex()
        .args(["parse", MD5_HASH, "--type", "md5", "--format", "json"])
        .output()
        .expect("command runs");
    assert!(output.status.success());

    let value: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(value["command"], "parse");
    assert_eq!(value["tool"], "hashcat");
    assert!(value["omniex_version"].as_str().is_some());
    let entries = value["results"].as_array().expect("results array");
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry["type"], "md5");
    assert_eq!(entry["line"], 1);
    assert_eq!(entry["input"], MD5_HASH);
    assert_eq!(entry["hash"], MD5_HASH);
    assert_eq!(entry["fields"][0]["name"], "digest");
    assert_eq!(entry["fields"][0]["role"], "digest");
    assert_eq!(entry["fields"][0]["encoding"], "hex");
    assert_eq!(entry["fields"][0]["value"], MD5_HASH);
}

#[test]
fn parse_accepts_john_input_and_renders_for_hashcat() {
    omniex()
        .args([
            "parse",
            "4684:YjDBNr.A0AN7DA8s",
            "--type",
            "cisco-asa",
            "--format",
            "hash",
            "--tool",
            "hashcat",
        ])
        .assert()
        .success()
        .stdout("YjDBNr.A0AN7DA8s:4684\n");
}

#[test]
fn parse_verbose_reports_fields() {
    omniex()
        .args(["parse", MD5_HASH, "--type", "md5"])
        .assert()
        .success()
        .stdout(predicate::str::contains("MD5 (md5)"))
        .stdout(predicate::str::contains("Hashcat"))
        .stdout(predicate::str::contains("Fields"))
        .stdout(predicate::str::contains("digest"))
        .stdout(predicate::str::contains("16-byte MD5 digest"));
}

#[test]
fn parse_verbose_truncates_long_values_unless_full_is_requested() {
    omniex()
        .env("COLUMNS", "40")
        .args(["parse", MD5_HASH, "--type", "md5"])
        .assert()
        .success()
        .stdout(predicate::str::contains(" ... "))
        .stdout(predicate::str::contains(MD5_HASH).not());

    omniex()
        .env("COLUMNS", "120")
        .args(["parse", MD5_HASH, "--type", "md5", "--full"])
        .assert()
        .success()
        .stdout(predicate::str::contains(MD5_HASH));
}

#[test]
fn parse_reads_a_hash_list_from_stdin() {
    omniex()
        .args(["parse", "--type", "md5", "--format", "hash"])
        .write_stdin(format!("{MD5_HASH}\n\n{MD5_HASH}\n"))
        .assert()
        .success()
        .stdout(format!("{MD5_HASH}\n{MD5_HASH}\n"));
}

#[test]
fn parse_reports_the_line_number_and_writes_no_partial_output() {
    omniex()
        .args(["parse", "--type", "md5", "--format", "hash"])
        .write_stdin(format!("{MD5_HASH}\nbad\n"))
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("line 2:"));
}

#[test]
fn identify_lists_the_matching_type() {
    omniex()
        .args(["identify", MD5_HASH])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("Input: {MD5_HASH}")))
        .stdout(predicate::str::contains("Slug"))
        .stdout(predicate::str::contains("md4"))
        .stdout(predicate::str::contains("MD4"))
        .stdout(predicate::str::contains("900"))
        .stdout(predicate::str::contains("Raw-MD4"))
        .stdout(predicate::str::contains("─"));
}

#[test]
fn identify_fails_when_nothing_matches() {
    omniex()
        .args(["identify", "not-a-hash"])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("no hash type matched"));
}

#[test]
fn extract_supports_human_output_and_validates_full() {
    let artifact = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/dpapi/masterkey.bin");

    omniex()
        .args(["extract", "--type", "dpapi"])
        .arg(&artifact)
        .args(["--format", "human"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Artifact:"))
        .stdout(predicate::str::contains("Fields"));

    omniex()
        .args(["extract", "--type", "dpapi"])
        .arg(&artifact)
        .args(["--format", "json", "--full"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--full requires --format human"));
}

#[test]
fn extract_reports_irm_protected_office_documents() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/office/agile-2010.docx");
    let mut data = std::fs::read(source).expect("read fixture");
    let needle = "EncryptionInfo"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let replacement = "EncryptionInfX"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let offset = data
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("EncryptionInfo directory entry");
    data[offset..offset + needle.len()].copy_from_slice(&replacement);

    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("irm.docx");
    std::fs::write(&path, data).expect("write fixture");

    omniex()
        .arg("extract")
        .arg(&path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "Information Rights Management (IRM/Purview)",
        ))
        .stderr(predicate::str::contains("irm.docx").not());
}

#[test]
fn extract_reports_certificate_encrypted_pdfs() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("pubsec.pdf");
    std::fs::write(
        &path,
        b"%PDF-1.7\n1 0 obj\n<< /Filter /Adobe.PubSec /SubFilter /adbe.pkcs7.s5 /V 5 /R 6 /Recipients [ ] >>\nendobj\ntrailer\n<< /Encrypt 1 0 R /ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>] >>\n%%EOF\n",
    )
    .expect("write fixture");

    omniex()
        .arg("extract")
        .arg(&path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "certificate encryption (Adobe.PubSec)",
        ))
        .stderr(predicate::str::contains("pubsec.pdf").not());
}

#[test]
fn extract_reports_that_no_extractor_exists() {
    omniex()
        .args(["extract", "artifact.bin", "--type", "chacha20"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no extractor is registered"));
}

#[test]
fn missing_input_is_a_usage_error() {
    omniex()
        .args(["parse", "--type", "md5"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("provide a hash"));
}

#[test]
fn removed_hc_version_option_is_a_usage_error() {
    omniex()
        .args(["parse", MD5_HASH, "--hc-version", "8.0.0"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unexpected argument"));
}

#[test]
fn types_lists_available_hash_types() {
    omniex()
        .arg("types")
        .assert()
        .success()
        .stdout(predicate::str::contains("Hash types ("))
        .stdout(predicate::str::contains("Slug"))
        .stdout(predicate::str::contains("md4"))
        .stdout(predicate::str::contains("MD4"))
        .stdout(predicate::str::contains("900"))
        .stdout(predicate::str::contains("Raw-MD4"))
        .stdout(predicate::str::contains("salted-md5"))
        .stdout(predicate::str::contains("Salted MD5"))
        .stdout(predicate::str::contains("phpass"));
}

#[test]
fn types_json_is_an_array_of_descriptors() {
    let output = omniex()
        .args(["types", "--json"])
        .output()
        .expect("command runs");
    assert!(output.status.success());

    let value: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let entries = value.as_array().expect("array");
    assert!(entries.len() >= 20);
    assert_eq!(entries[0]["slug"], "md4");
    assert!(entries[0]["fields"].is_array());
    assert!(entries[0]["hashcat"].is_array());
    assert!(entries[0]["john"].is_array());
}

#[test]
fn identify_json_is_an_array_of_matches() {
    let output = omniex()
        .args(["identify", MD5_HASH, "--json"])
        .output()
        .expect("command runs");
    assert!(output.status.success());

    let value: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let entries = value.as_array().expect("array");
    assert!(entries.len() >= 3);
    assert_eq!(entries[0]["line"], 1);
    assert_eq!(entries[0]["input"], MD5_HASH);
    assert_eq!(entries[0]["slug"], "md4");
    assert_eq!(entries[0]["hashcat"], serde_json::json!([900]));
    assert_eq!(entries[0]["john"], serde_json::json!(["Raw-MD4"]));
    assert_eq!(entries[0]["ambiguous"], true);
}

#[test]
fn identify_json_lists_the_library_matches_in_order() {
    for input in [MD5_HASH, "$1$38652870$DUjsu4TTlTsOe/xxZ05uf/"] {
        let output = omniex()
            .args(["identify", input, "--json"])
            .output()
            .expect("command runs");
        assert!(output.status.success());

        let value: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        let cli = value
            .as_array()
            .expect("array")
            .iter()
            .map(|entry| entry["slug"].as_str().expect("slug").to_owned())
            .collect::<Vec<_>>();
        let library = omniex::registry::identify(input, &omniex::ParseOptions::default())
            .iter()
            .map(|found| found.descriptor.slug.to_owned())
            .collect::<Vec<_>>();
        assert_eq!(cli, library, "{input}");
    }
}

#[test]
fn identify_flags_ambiguous_input() {
    let output = omniex()
        .args(["identify", "6d4988f143dc3870"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("hash types match this input"), "{text}");

    let single = omniex()
        .args(["identify", MD5_HASH, "--json"])
        .output()
        .unwrap();
    assert!(single.status.success());
    let value: Value = serde_json::from_slice(&single.stdout).unwrap();
    assert_eq!(value[0]["ambiguous"], true);

    let unique = omniex()
        .args(["identify", "$1$38652870$DUjsu4TTlTsOe/xxZ05uf/"])
        .output()
        .unwrap();
    if unique.status.success() {
        assert!(!String::from_utf8_lossy(&unique.stdout).contains("hash types match"));
    }
}

#[test]
fn human_tables_have_one_rule_and_no_tabs() {
    let output = omniex().arg("types").output().expect("command runs");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(!stdout.contains('\t'));
    assert_eq!(
        stdout.lines().filter(|line| line.starts_with('─')).count(),
        1
    );
    assert!(stdout.lines().any(|line| line.starts_with("Slug")));
    assert!(!stdout.lines().any(|line| line.starts_with("SLUG")));
}

#[test]
fn long_mode_lists_wrap_to_the_terminal_width() {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "60");
    let output = command.arg("types").output().expect("command runs");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(stdout.lines().all(|line| line.chars().count() <= 60));
}

#[test]
fn parse_reports_ambiguity_between_md4_and_md5() {
    omniex()
        .args(["parse", MD5_HASH])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("ambiguous hash type"))
        .stderr(predicate::str::contains("md4"))
        .stderr(predicate::str::contains("md5"));
}

#[test]
fn parse_json_is_an_array_for_multiple_inputs() {
    let output = omniex()
        .args(["parse", "--type", "md5", "--format", "json"])
        .write_stdin(format!("{MD5_HASH}\n{MD5_HASH}\n"))
        .output()
        .expect("command runs");
    assert!(output.status.success());

    let value: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let entries = value["results"].as_array().expect("results array");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["line"], 1);
    assert_eq!(entries[1]["line"], 2);
}

#[test]
fn show_reports_one_type_without_a_hash() {
    omniex()
        .args(["show", "oracle-h"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Oracle H (oracle-h)"))
        .stdout(predicate::str::contains("Hashcat: 3100 / John: oracle"))
        .stdout(predicate::str::contains("digest"))
        .stdout(predicate::str::contains("salt"))
        .stdout(predicate::str::contains(
            "User name (at most 30 characters)",
        ));
}

#[test]
fn show_json_is_one_descriptor_object() {
    let output = omniex()
        .args(["show", "oracle-h", "--json"])
        .output()
        .expect("command runs");
    assert!(output.status.success());

    let value: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert!(value.is_object());
    assert_eq!(value["slug"], "oracle-h");
    assert_eq!(value["hashcat"], serde_json::json!([3100]));
    assert_eq!(value["fields"][0]["name"], "digest");
    assert_eq!(value["fields"][1]["name"], "username");
}

#[test]
fn show_rejects_an_unknown_type_as_usage_error() {
    omniex()
        .args(["show", "not-a-type"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown hash type"));
}

#[test]
fn parse_reads_files_with_crlf_line_endings() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("crlf-hashes.txt");
    std::fs::write(&path, format!("{MD5_HASH}\r\n\r\n{MD5_HASH}\r\n")).expect("write fixture");

    omniex()
        .args(["parse", "--type", "md5", "--file"])
        .arg(&path)
        .args(["--format", "hash"])
        .assert()
        .success()
        .stdout(format!("{MD5_HASH}\n{MD5_HASH}\n"));
}

#[test]
fn identify_json_reports_only_modes_valid_for_the_value() {
    let digest = "0".repeat(32);
    let salt = "a".repeat(300);
    let hash = format!("{digest}:{salt}");
    let output = omniex()
        .args(["identify", "--json", &hash])
        .output()
        .expect("command runs");
    assert!(output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let entry = &value.as_array().expect("array")[0];
    assert_eq!(entry["slug"], "salted-md5");
    assert_eq!(entry["hashcat"], serde_json::json!([]));
}

#[test]
fn parse_rejects_rendering_for_an_unsupported_tool() {
    omniex()
        .args([
            "parse",
            SALTED_MD5_HASH,
            "--type",
            "salted-md5",
            "--tool",
            "john",
            "--format",
            "hash",
        ])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("no compatible John format"));
}

fn hostile_artifact(slug: &str, file: &str, needle: &str, replacement: &str) -> std::path::PathBuf {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(slug)
        .join(file);
    let text = std::fs::read_to_string(source).expect("read fixture");
    assert!(text.contains(needle), "fixture contains `{needle}`");
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("hostile-{file}"));
    std::fs::write(&path, text.replacen(needle, replacement, 1)).expect("write fixture");
    path
}

#[test]
fn extract_rejects_control_characters_from_artifact_text() {
    let cases = [
        // The export's other user is extracted.
        (
            "clipperz",
            hostile_artifact(
                "clipperz",
                "sample.html",
                "alice@example.com",
                "alice\x1b]0;PWNED\x07\x1b[2J\nINJECTED$dummy$",
            ),
            "skipped 1 hashes with a control character",
            true,
        ),
        (
            "putty",
            hostile_artifact(
                "putty",
                "key.ppk",
                "Comment: omniex-test",
                "Comment: x\x1b]8;;file//evil.example/\x07click\x1b]8;;\x07\x1b[1A\x1b[2K",
            ),
            "contains control character U+001B",
            false,
        ),
    ];

    for (slug, path, message, others) in &cases {
        for detected in [false, true] {
            for format in ["hash", "json", "human"] {
                let mut command = omniex();
                command.arg("extract").arg(path);
                if !detected {
                    command.args(["--type", slug]);
                }
                let output = command
                    .args(["--format", format, "--tool", "john"])
                    .output()
                    .expect("run omniex");
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert_eq!(
                    output.status.success(),
                    *others,
                    "{slug} {format}: {stderr}"
                );
                assert_eq!(!stdout.is_empty(), *others, "{slug} {format}: {stdout}");
                assert!(!stdout.contains("PWNED") && !stdout.contains("INJECTED"));
                assert!(stderr.contains(message), "{slug} {format}: {stderr}");
                assert!(!stderr.contains('\x1b'), "{slug} {format}: raw escape");
                assert_eq!(stderr.lines().count(), 1, "{slug} {format}: {stderr}");
            }
        }
    }
}

#[test]
fn extract_escapes_control_characters_in_the_artifact_path() {
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("hostile-paths");
    std::fs::create_dir_all(&directory).expect("create directory");

    let unknown = directory.join("evil\x1b]0;title\x07\x1b[2J\nline.zzz");
    std::fs::write(&unknown, b"not a recognized artifact").expect("write artifact");
    let output = omniex()
        .arg("extract")
        .arg(&unknown)
        .output()
        .expect("run omniex");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains(r"evil\u{1b}]0;title\u{7}\u{1b}[2J\nline.zzz"),
        "{stderr}"
    );
    assert!(!stderr.contains(['\x1b', '\x07']));
    assert_eq!(stderr.lines().count(), 1, "{stderr}");

    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/dpapi/masterkey.bin");
    let masterkey = directory.join("key\x1b[31m\u{9b}2J.bin");
    std::fs::copy(source, &masterkey).expect("copy artifact");
    let output = omniex()
        .args(["extract", "--type", "dpapi"])
        .arg(&masterkey)
        .args(["--format", "human"])
        .output()
        .expect("run omniex");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    assert!(output.status.success());
    assert!(stdout.contains(r"key\u{1b}[31m\u{9b}2J.bin"), "{stdout}");
    assert!(!stdout.contains(['\x1b', '\u{9b}']));
}

#[test]
fn parse_escapes_control_characters_and_never_renders_them() {
    let input = "3d83c8e717ff0e7ecfe187f088d69954:a\x1b[2Jb";

    omniex()
        .args(["parse", input, "--type", "salted-md5", "--format", "hash"])
        .assert()
        .code(1)
        .stdout("")
        .stderr("omniex: serialization contains control character U+001B at byte 34\n");

    let output = omniex()
        .args(["parse", input, "--type", "salted-md5"])
        .output()
        .expect("run omniex");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    assert!(output.status.success());
    assert!(stdout.contains(r"a\u{1b}[2Jb"), "{stdout}");
    assert!(!stdout.contains('\x1b'));

    omniex()
        .args(["parse", "nothing\x1b[2J"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(r"nothing\u{1b}[2J"))
        .stderr(predicate::str::contains("\x1b").not());
}

#[cfg(unix)]
#[test]
fn extract_rejects_fifo_inputs_without_blocking() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-fifo");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("input.bin");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    let timeout = std::time::Duration::from_secs(30);

    omniex()
        .arg("extract")
        .arg(&fifo)
        .timeout(timeout)
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("not a regular file"));

    let companion = format!("salt={}", fifo.display());
    omniex()
        .args([
            "extract",
            "Cargo.toml",
            "--type",
            "kwallet",
            "--companion",
            &companion,
        ])
        .timeout(timeout)
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot read companion"))
        .stderr(predicate::str::contains("not a regular file"));
}

#[test]
fn extract_rejects_a_directory_input() {
    omniex()
        .args(["extract", "src"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not a regular file"));
}

#[test]
fn extract_survives_reversed_json_braces_during_auto_detection() {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("reversed-braces.txt");
    std::fs::write(&path, "note } then {").unwrap();
    omniex()
        .arg("extract")
        .arg(&path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no extractor recognized"))
        .stderr(predicate::str::contains("panicked").not());
}

/// An export with a DPAPI record of a size only John reads, and optionally one
/// that both tools read.
fn dpapi_export(name: &str, with_good: bool) -> std::path::PathBuf {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let line = |digits: usize| {
        format!(
            "$DPAPImk$1*1*S-1-5-21-2*des3*sha1*12900*{}*{digits}*{}\n",
            "1".repeat(32),
            "2".repeat(digits)
        )
    };
    let good = if with_good { line(208) } else { String::new() };
    std::fs::write(&path, line(224) + &good).expect("write export");
    path
}

#[test]
fn a_hash_the_tool_does_not_read_does_not_hide_the_next() {
    let mixed = dpapi_export("mixed-dpapi.txt", true);
    let only = dpapi_export("john-only-dpapi.txt", false);
    for format in ["hash", "json", "human"] {
        omniex()
            .args([
                "extract", "--type", "dpapi", "--tool", "hashcat", "--format", format,
            ])
            .arg(&mixed)
            .assert()
            .success()
            .stdout(predicate::str::contains("$DPAPImk$").count(1))
            .stderr(predicate::str::contains(
                "left out 1 `dpapi` hash: no compatible hashcat mode for this value",
            ));
        omniex()
            .args([
                "extract", "--type", "dpapi", "--tool", "hashcat", "--format", format,
            ])
            .arg(&only)
            .assert()
            .code(1)
            .stdout("")
            .stderr(predicate::str::contains(
                "cannot render extracted `dpapi` hash: no compatible hashcat mode for this value",
            ));
    }
}

#[test]
fn human_extraction_follows_the_tool() {
    let dump = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("as400-human.txt");
    std::fs::write(&dump, "$as400$des$*OPEN3*EC76FC0DEF5B0A83\n").expect("write dump");
    omniex()
        .args([
            "extract",
            "--type",
            "as400-des",
            "--tool",
            "john",
            "--format",
            "human",
        ])
        .arg(&dump)
        .assert()
        .success()
        .stdout(predicate::str::contains("$as400des$OPEN3*EC76FC0DEF5B0A83"));
}

#[test]
fn unknown_companions_are_usage_errors() {
    let database = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/pdf/encrypted-r3.pdf");
    let keyfile = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md");
    for (slug, companion, message) in [
        (
            "keepass",
            format!("keyfle={}", keyfile.display()),
            "keepass does not accept `--companion keyfle`; supported companions: keyfile",
        ),
        (
            "pdf",
            format!("keyfile={}", keyfile.display()),
            "pdf does not accept `--companion keyfile`; it takes no companions",
        ),
        (
            "pdf",
            "keyfile".to_owned(),
            "companion must be NAME=PATH, got `keyfile`",
        ),
    ] {
        omniex()
            .args(["extract", "--type", slug, "--companion", &companion])
            .arg(&database)
            .assert()
            .code(2)
            .stderr(predicate::str::contains(message));
    }
    omniex()
        .args([
            "extract",
            "--companion",
            &format!("salt={}", keyfile.display()),
        ])
        .arg(&database)
        .assert()
        .code(2);
}

#[test]
fn full_output_of_a_long_value_is_fast_and_complete() {
    let data = "0123456789abcdef".repeat(1000);
    let line = format!("$pkzip2$1*1*2*0*1f40*1f40*eda7a8de*0*28*8*1f40*eda7*5096*{data}*$/pkzip2$");
    let start = std::time::Instant::now();
    let output = omniex()
        .args(["parse", "--type", "pkzip", "--full", &line])
        .output()
        .expect("omniex runs");
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let digits = text.bytes().filter(u8::is_ascii_hexdigit).count();
    assert!(
        digits > 2 * data.len(),
        "both the input and the field are complete"
    );
    assert!(text.lines().all(|line| line.chars().count() <= 120));
}
