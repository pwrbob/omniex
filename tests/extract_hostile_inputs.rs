//! Small files that made a parser recurse without end, follow a loop, or trust
//! a length no file can hold. A stack overflow aborts the process, so these
//! run with detection over every extractor, as a user would meet them.

use omniex::extract::{self, Artifact, Extractor, Probe};
use omniex::{RenderOptions, Tool};

fn extractor(slug: &str) -> &'static dyn Extractor {
    extract::by_slug(slug).unwrap()
}

/// No probe may panic, and the named extractors must fail cleanly.
fn survives(label: &str, data: Vec<u8>, slugs: &[&str]) {
    let artifact = Artifact::from_bytes(label, data);
    let detection = extract::detect(extract::EXTRACTORS, &artifact);
    assert!(detection.panicked.is_empty(), "{label}");
    for slug in slugs {
        assert!(
            extract::run(extractor(slug), &artifact).is_err(),
            "{label}: {slug}"
        );
    }
}

const PAGE: usize = 4096;

fn database(pages: usize) -> Vec<u8> {
    let mut data = vec![0; pages * PAGE];
    data[..16].copy_from_slice(b"SQLite format 3\0");
    data[16..18].copy_from_slice(&4096u16.to_be_bytes());
    data
}

fn varint(value: u64) -> Vec<u8> {
    if value >> 56 != 0 {
        let mut out: Vec<u8> = (0..8)
            .map(|index| (value >> (57 - 7 * index)) as u8 | 0x80)
            .collect();
        out.push(value as u8);
        return out;
    }
    let mut out = vec![(value & 0x7f) as u8];
    let mut rest = value >> 7;
    while rest > 0 {
        out.insert(0, (rest & 0x7f) as u8 | 0x80);
        rest >>= 7;
    }
    out
}

/// Puts one leaf cell on a page: the record's length, row id 1, and bytes.
fn leaf(data: &mut [u8], page: usize, length: u64, stored: &[u8]) {
    let start = page * PAGE;
    let header = if page == 0 { 100 } else { 0 };
    let mut cell = varint(length);
    cell.push(1);
    cell.extend(stored);
    let at = PAGE - cell.len();
    data[start + header] = 0x0d;
    data[start + header + 3..start + header + 5].copy_from_slice(&1u16.to_be_bytes());
    data[start + header + 8..start + header + 10]
        .copy_from_slice(&u16::try_from(at).unwrap().to_be_bytes());
    data[start + at..start + PAGE].copy_from_slice(&cell);
}

const SQLITE: &[&str] = &[
    "mozilla-aes",
    "mozilla-3des",
    "apple-secure-notes",
    "bitshares-v2",
    "lastpass",
];

#[test]
fn a_b_tree_page_that_is_its_own_child_is_refused() {
    let mut data = database(1);
    data[100] = 0x05;
    data[108..112].copy_from_slice(&1u32.to_be_bytes());
    survives("loop.db", data, SQLITE);
}

#[test]
fn overflow_pages_that_form_a_loop_are_refused() {
    for length in [5 * PAGE as u64, 4 << 40, u64::MAX] {
        let mut data = database(8);
        let mut stored = vec![0x41; 1000];
        for at in 0..stored.len() / 4 {
            stored[at * 4..at * 4 + 4].copy_from_slice(&2u32.to_be_bytes());
        }
        leaf(&mut data, 0, length, &stored);
        data[PAGE..PAGE + 4].copy_from_slice(&2u32.to_be_bytes());
        survives("overflow.db", data, SQLITE);
    }
}

#[test]
fn deep_nesting_is_refused() {
    survives("indefinite.p12", [0x30, 0x80].repeat(20_000), &["pkcs12"]);
    let export = format!("_clipperz_dump_data_ = {}", "{'a':".repeat(20_000));
    survives("export.html", export.into_bytes(), &["clipperz"]);
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, 0x82];
    out.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
    out.extend(value);
    out
}

/// A PFX (RFC 7292, section 4) around an authSafe content element.
fn pfx(content: &[u8]) -> Vec<u8> {
    let data = [
        &[0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1],
        &der(0xa0, content)[..],
    ]
    .concat();
    let algorithm = der(0x30, &[0x06, 5, 0x2b, 0x0e, 3, 2, 0x1a, 5, 0]);
    let digest = der(0x30, &[algorithm, der(0x04, &[0xab; 20])].concat());
    let mac = [digest, der(0x04, &[0xcd; 8]), vec![2, 2, 8, 0]].concat();
    let body = [vec![2, 1, 3], der(0x30, &data), der(0x30, &mac)].concat();
    der(0x30, &body)
}

#[test]
fn the_segments_of_a_pkcs12_octet_string_are_joined() {
    let render = |content: &[u8]| {
        let artifact = Artifact::from_bytes("bundle.p12", pfx(content));
        assert!(matches!(
            extractor("pkcs12").probe(&artifact),
            Probe::Yes(_)
        ));
        let options = RenderOptions {
            tool: Tool::John,
            ..RenderOptions::default()
        };
        extract::run(extractor("pkcs12"), &artifact).unwrap()[0]
            .render(&options)
            .unwrap()
    };
    let whole = render(&der(0x04, &[0x5a; 300]));
    let segments = [der(0x04, &[0x5a; 200]), der(0x04, &[0x5a; 100])].concat();
    assert_eq!(render(&der(0x24, &segments)), whole);
    let indefinite = [&[0x24, 0x80], &segments[..], &[0, 0]].concat();
    assert_eq!(render(&indefinite), whole);
}

/// Every payload size around the ones where SQLite keeps only the minimum on
/// the leaf page (file format, section 1.6).
#[test]
fn records_of_every_size_are_read_from_overflow_pages() {
    for length in (4000..9000).step_by(37) {
        let wallet_key = "ab".repeat(48);
        let key = format!(
            "{{\"encryption_key\":\"{wallet_key}\",\"backup\":\"{}\"}}",
            "A".repeat(length)
        );
        let mut record = vec![3];
        record.extend(varint(13 + 2 * key.len() as u64));
        record[0] = u8::try_from(record.len()).unwrap();
        record.extend(key.as_bytes());
        let (usable, total) = (PAGE, record.len());
        let maximum = usable - 35;
        let minimum = (usable - 12) * 32 / 255 - 23;
        let surplus = minimum + (total - minimum) % (usable - 4);
        let local = match total {
            _ if total <= maximum => total,
            _ if surplus <= maximum => surplus,
            _ => minimum,
        };
        // The first page has less room, for the database header.
        let mut data = database(5);
        let mut stored = record[..local].to_vec();
        if local < total {
            stored.extend(3u32.to_be_bytes());
        }
        leaf(&mut data, 1, total as u64, &stored);
        for (index, chunk) in record[local..].chunks(PAGE - 4).enumerate() {
            let start = (index + 2) * PAGE;
            let next = if local + (index + 1) * (PAGE - 4) < total {
                u32::try_from(index + 4).unwrap()
            } else {
                0
            };
            data[start..start + 4].copy_from_slice(&next.to_be_bytes());
            data[start + 4..start + 4 + chunk.len()].copy_from_slice(chunk);
        }
        let artifact = Artifact::from_bytes("wallet.sqlite", data);
        let found = extract::run(extractor("bitshares-v2"), &artifact);
        assert_eq!(found.map(|found| found.len()), Ok(1), "{total} bytes");
    }
}

#[test]
fn an_iteration_count_without_a_vault_does_not_hide_the_vault() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/lastpass/vault.prefixed");
    let vault = std::fs::read(path).unwrap();
    let digest = |prefix: &str| {
        let artifact = Artifact::from_bytes("export.txt", [prefix.as_bytes(), &vault].concat())
            .with_member(
                "username",
                omniex::extract::MemorySource::from(b"a@b.c".to_vec()),
            );
        extract::run(extractor("lastpass"), &artifact).unwrap()[0]
            .render(&RenderOptions::default())
            .unwrap()
    };
    assert_eq!(
        digest("iterations=100100\niterations=99999999999;\n"),
        digest("")
    );
}
