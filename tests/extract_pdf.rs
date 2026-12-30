//! PDF encryption dictionaries as real writers produce them. The parameter
//! rules follow ISO 32000 and `pdf2john`, and one line of every shape was
//! cracked by hand while the extractor was written.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use omniex::extract::{self, Artifact, ExtractError, Probe, ReadAt, Selection};
use omniex::{HashValue, Mode, RenderOptions, Tool};

const ID: &str = "000102030405060708090a0b0c0d0e0f";
const OTHER_ID: &str = "6465666768696a6b6c6d6e6f70717273";
const OWNER: &str = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
const USER: &str = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf00000000000000000000000000000000";
const RC4_FILTER: &str = "/CF << /StdCF << /CFM /V2 /Length 16 >> >>";

fn document(dictionary: &str, id: Option<&str>) -> String {
    let id = id.map_or(String::new(), |id| format!("/ID [<{id}> <{id}>]"));
    format!(
        "%PDF-1.6\n5 0 obj\n<< {dictionary} >>\nendobj\ntrailer\n<< /Size 6 /Root 1 0 R /Encrypt 5 0 R {id} >>\nstartxref\n0\n%%EOF\n"
    )
}

fn standard(version: &str, extra: &str) -> String {
    format!("/Filter /Standard {version} /P -44 /O <{OWNER}> /U <{USER}> {extra}")
}

fn artifact(document: impl Into<Vec<u8>>) -> Artifact {
    Artifact::from_bytes("doc.pdf", document.into())
}

fn values(artifact: &Artifact) -> Result<Vec<Box<dyn HashValue>>, ExtractError> {
    extract::run(extract::by_slug("pdf").unwrap(), artifact)
}

fn lines(document: impl Into<Vec<u8>>) -> Vec<String> {
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    values(&artifact(document))
        .expect("a hash is extracted")
        .iter()
        .map(|value| value.render(&john).unwrap())
        .collect()
}

fn line(prefix: &str, id: &str) -> String {
    format!(
        "$pdf${prefix}*-44*1*{}*{id}*32*{USER}*32*{OWNER}",
        id.len() / 2
    )
}

#[test]
fn version_4_uses_128_bits_unless_a_named_filter_says_otherwise() {
    for extra in [
        "/StmF /Identity /StrF /Identity /EFF /StdCF",
        "/StmF /Identity /StrF /StdCF",
        "/Length 40 /StmF /StdCF",
        "/Length 256 /StmF /StdCF",
        "/Length 16 /StmF /StdCF",
    ] {
        let dictionary = standard("/V 4 /R 4", &format!("{extra} {RC4_FILTER}"));
        assert_eq!(
            lines(document(&dictionary, Some(ID))),
            [line("4*4*128", ID)],
            "{extra}"
        );
    }
    for (length, bits) in [("5", 40), ("40", 40), ("128", 128), ("0", 128)] {
        let extra = format!("/StmF /StdCF /CF << /StdCF << /CFM /V2 /Length {length} >> >>");
        assert_eq!(
            lines(document(&standard("/V 4 /R 4", &extra), Some(ID))),
            [line(&format!("4*4*{bits}"), ID)],
            "{length}"
        );
    }
}

#[test]
fn a_huge_negative_filter_length_does_not_overflow() {
    let extra = "/StmF /StdCF /CF << /StdCF << /CFM /V2 /Length -9223372036854775808 >> >>";
    assert_eq!(
        lines(document(&standard("/V 4 /R 4", extra), Some(ID))),
        [line("4*4*128", ID)]
    );
}

#[test]
fn versions_1_and_5_and_revision_2_fix_the_key_length() {
    for (version, extra, prefix) in [
        ("/V 1 /R 2", "/Length 128", "1*2*40"),
        ("/V 2 /R 2", "/Length 128", "2*2*40"),
        ("/V 1 /R 3", "", "1*3*40"),
        ("/V 4 /R 3", "", "4*3*128"),
    ] {
        assert_eq!(
            lines(document(&standard(version, extra), Some(ID))),
            [line(prefix, ID)],
            "{version}"
        );
    }

    let long = "11".repeat(48);
    let key = "22".repeat(32);
    let aes = format!(
        "/Filter /Standard /V 5 /R 6 /P -44 /O <{long}> /U <{long}> /OE <{key}> /UE <{key}>"
    );
    for id in [Some(ID), None] {
        let artifact = artifact(document(&aes, id));
        let values = values(&artifact).unwrap();
        assert!(values[0].modes().contains(&Mode::Hashcat(10700)));
    }
}

#[test]
fn numbers_in_unusual_forms_do_not_hide_the_dictionary() {
    for permissions in ["18446744073709551572", "4294967252", "-44.0", "-44."] {
        let dictionary =
            standard("/V 2 /R 3", "/Length 128").replace("/P -44", &format!("/P {permissions}"));
        assert_eq!(
            lines(document(&dictionary, Some(ID))),
            [line("2*3*128", ID)],
            "{permissions}"
        );
    }
}

#[test]
fn escaped_names_are_decoded() {
    let dictionary = standard("/V 2 /R 3", "/Length 128").replace("/Standard", "/Stand#61rd");
    assert_eq!(
        lines(document(&dictionary, Some(ID))),
        [line("2*3*128", ID)]
    );
}

#[test]
fn check_values_are_fitted_to_32_bytes() {
    for (user, owner) in [
        (USER[..32].to_owned(), OWNER.to_owned()),
        (format!("{USER}0d"), format!("{OWNER}0d")),
    ] {
        let dictionary = standard("/V 2 /R 3", "/Length 128")
            .replace(USER, &user)
            .replace(OWNER, &owner);
        let artifact = artifact(document(&dictionary, Some(ID)));
        let values = values(&artifact).unwrap();
        assert!(values[0].modes().contains(&Mode::Hashcat(10500)));
    }
}

#[test]
fn a_missing_document_id_is_empty() {
    let dictionary = standard("/V 2 /R 3", "/Length 128");
    for id in [None, Some("")] {
        assert_eq!(lines(document(&dictionary, id)), [line("2*3*128", "")]);
    }
    let cut = document(&dictionary, Some(ID)).replace("trailer", "%");
    let cut = &cut[..cut.find("<< /Size").unwrap()];
    assert_eq!(
        values(&artifact(cut)).err().unwrap().to_string(),
        "PDF trailer has no document ID"
    );
}

#[test]
fn joined_and_attached_documents_keep_their_own_id() {
    let dictionary = standard("/V 2 /R 3", "/Length 128");
    let inner = document(&dictionary, Some(ID));
    let joined = inner.clone() + &document(&dictionary, Some(OTHER_ID));
    assert_eq!(
        lines(joined),
        [line("2*3*128", ID), line("2*3*128", OTHER_ID)]
    );

    let attached = format!(
        "%PDF-1.7\n1 0 obj\n<< /Type /EmbeddedFile >>\nstream\n{inner}\nendstream\nendobj\ntrailer\n<< /Size 6 /Root 1 0 R /ID [<{OTHER_ID}> <{OTHER_ID}>] >>\n%%EOF\n"
    );
    assert_eq!(lines(attached), [line("2*3*128", ID)]);

    let linearized = format!(
        "%PDF-1.7\ntrailer\n<< /Encrypt 5 0 R /ID [<{ID}> <{ID}>] >>\n5 0 obj\n<< {dictionary} >>\nendobj\ntrailer\n<< /Size 6 >>\n%%EOF\n"
    ) + &document(&dictionary, Some(OTHER_ID));
    assert_eq!(
        lines(linearized),
        [line("2*3*128", ID), line("2*3*128", OTHER_ID)]
    );
}

#[test]
fn an_unsupported_dictionary_next_to_a_good_one_is_reported() {
    let good = document(&standard("/V 2 /R 3", "/Length 128"), Some(ID));
    let artifact = artifact(good + &document(&standard("/V 3 /R 3", ""), Some(ID)));
    assert_eq!(values(&artifact).unwrap().len(), 1);
    assert_eq!(
        artifact.take_skipped(),
        ["an encryption dictionary: unsupported PDF encryption version V=3 R=3"]
    );
}

#[test]
fn certificate_encryption_without_a_revision_is_named() {
    let dictionary =
        "/Filter /Adobe.PubSec /V 4 /CF << /DefaultCryptFilter << /Recipients [<00>] >> >>";
    let artifact = artifact(document(dictionary, Some(ID)));
    assert!(matches!(
        extract::by_slug("pdf").unwrap().probe(&artifact),
        Probe::Unsupported(reason) if reason.contains("certificate encryption")
    ));
}

#[test]
fn a_dictionary_in_the_middle_of_a_2_mib_file_is_detected() {
    let encrypted = document(&standard("/V 2 /R 3", "/Length 128"), Some(ID));
    let filler = format!("{}\n", "x".repeat(930_000));
    let data = encrypted
        .replacen("5 0 obj", &format!("{filler}5 0 obj"), 1)
        .replacen("trailer", &format!("{filler}trailer"), 1);
    assert!((1_800_000..2 << 20).contains(&data.len()));
    assert!(matches!(
        extract::select(&[extract::by_slug("pdf").unwrap()], &artifact(data)),
        Selection::Unique(extractor) if extractor.slug() == "pdf"
    ));
}

#[test]
fn unclosed_strings_and_comments_do_not_stall_the_scan() {
    let encrypted = document(&standard("/V 2 /R 3", "/Length 128"), Some(ID));
    for unclosed in ["<</A(", "<<%", "/ID[("] {
        let data = encrypted.clone() + &unclosed.repeat(500_000 / unclosed.len());
        let start = Instant::now();
        assert_eq!(lines(data), [line("2*3*128", ID)]);
        assert!(start.elapsed() < Duration::from_secs(20), "{unclosed}");
    }
}

/// A large file that records the longest read.
struct Watched {
    data: Vec<u8>,
    longest: Arc<AtomicUsize>,
}

impl ReadAt for Watched {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        self.longest.fetch_max(out.len(), Ordering::Relaxed);
        let rest = &self.data[(offset as usize).min(self.data.len())..];
        let count = rest.len().min(out.len());
        out[..count].copy_from_slice(&rest[..count]);
        Ok(count)
    }
}

#[test]
fn large_files_are_read_in_steps() {
    let encrypted = document(&standard("/V 2 /R 3", "/Length 128"), Some(ID));
    // The dictionary crosses the end of a 4 MiB step.
    let filler = "x".repeat((4 << 20) - 30);
    let data =
        encrypted.replacen("5 0 obj", &format!("{filler}\n5 0 obj"), 1) + &"x".repeat(12 << 20);
    let longest = Arc::new(AtomicUsize::new(0));
    let artifact = Artifact::new(
        "large.pdf",
        Watched {
            data: data.into_bytes(),
            longest: Arc::clone(&longest),
        },
    );
    assert_eq!(values(&artifact).unwrap().len(), 1);
    assert!(longest.load(Ordering::Relaxed) < 5 << 20);
}
