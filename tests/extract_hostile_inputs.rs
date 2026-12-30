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
            "{{\"public_name\":\"x\",\"encryption_key\":\"{wallet_key}\",\"backup\":\"{}\"}}",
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

/// A record of text (odd) and binary (even) columns.
fn row(columns: &[(bool, &[u8])]) -> Vec<u8> {
    let types: Vec<u8> = columns
        .iter()
        .flat_map(|(text, value)| varint(12 + u64::from(*text) + 2 * value.len() as u64))
        .collect();
    let mut data = vec![u8::try_from(1 + types.len()).unwrap()];
    data.extend(types);
    data.extend(columns.iter().flat_map(|(_, value)| value.iter()));
    data
}

fn wallet(key: u8) -> String {
    let key = format!("{key:02x}").repeat(48);
    format!("{{\"public_name\":\"x\",\"encryption_key\":\"{key}\"}}")
}

fn wallets(data: Vec<u8>) -> usize {
    let artifact = Artifact::from_bytes("wallet.sqlite", data);
    extract::run(extractor("bitshares-v2"), &artifact).map_or(0, |values| values.len())
}

#[test]
fn text_is_read_beside_binary_columns_and_in_utf16() {
    let mut data = database(1);
    let record = row(&[(false, &[1, 2, 3]), (true, wallet(1).as_bytes())]);
    leaf(&mut data, 0, record.len() as u64, &record);
    assert_eq!(wallets(data), 1);

    for (encoding, encode) in [
        (2u32, u16::to_le_bytes as fn(u16) -> [u8; 2]),
        (3, u16::to_be_bytes),
    ] {
        let text: Vec<u8> = wallet(1).encode_utf16().flat_map(encode).collect();
        let record = row(&[(true, &text)]);
        let mut data = database(1);
        data[56..60].copy_from_slice(&encoding.to_be_bytes());
        leaf(&mut data, 0, record.len() as u64, &record);
        assert_eq!(wallets(data), 1, "encoding {encoding}");
    }
}

#[test]
fn a_cell_that_a_page_lists_many_times_is_read_once() {
    let text = "A".repeat(300 * PAGE);
    let record = row(&[(true, text.as_bytes())]);
    let mut data = database(310);
    let local = {
        let minimum = (PAGE - 12) * 32 / 255 - 23;
        let surplus = minimum + (record.len() - minimum) % (PAGE - 4);
        if surplus <= PAGE - 35 {
            surplus
        } else {
            minimum
        }
    };
    let stored = [&record[..local], &3u32.to_be_bytes()].concat();
    leaf(&mut data, 1, record.len() as u64, &stored);
    let cell = data[PAGE + 8..PAGE + 10].to_vec();
    let count = 200u16;
    data[PAGE + 3..PAGE + 5].copy_from_slice(&count.to_be_bytes());
    data[PAGE + 8..PAGE + 8 + 400].copy_from_slice(&cell.repeat(usize::from(count)));
    for (index, chunk) in record[local..].chunks(PAGE - 4).enumerate() {
        let start = (index + 2) * PAGE;
        data[start..start + 4].copy_from_slice(&u32::try_from(index + 4).unwrap().to_be_bytes());
        data[start + 4..start + 4 + chunk.len()].copy_from_slice(chunk);
    }
    let started = std::time::Instant::now();
    assert_eq!(wallets(data), 0);
    assert!(started.elapsed().as_secs() < 5);
}

#[test]
fn a_damaged_bitshares_wallet_does_not_hide_the_good_one() {
    let good = wallet(1);
    for (damaged, reason) in [
        (wallet(2).replace("0202", "zz02"), "not hexadecimal"),
        (wallet(2).replacen("0202", "02", 1), "not whole AES blocks"),
    ] {
        let record = row(&[(true, damaged.as_bytes()), (true, good.as_bytes())]);
        let mut data = database(1);
        leaf(&mut data, 0, record.len() as u64, &record);
        let artifact = Artifact::from_bytes("wallet.sqlite", data);
        let values = extract::run(extractor("bitshares-v2"), &artifact).expect(reason);
        assert_eq!(values.len(), 1, "{reason}");
        let skipped = artifact.take_skipped();
        assert!(
            skipped.len() == 1 && skipped[0].contains(reason),
            "{skipped:?}"
        );

        let record = row(&[(true, damaged.as_bytes())]);
        let mut data = database(1);
        leaf(&mut data, 0, record.len() as u64, &record);
        let artifact = Artifact::from_bytes("wallet.sqlite", data);
        let error = extract::run(extractor("bitshares-v2"), &artifact).err();
        assert!(error.expect(reason).to_string().contains(reason));
    }
}

/// A write-ahead log of `(page, database size after a commit, content)`.
fn log(frames: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let salts = [7; 8];
    let mut data = [
        &0x377f_0682u32.to_be_bytes()[..],
        &3_007_000u32.to_be_bytes(),
        &4096u32.to_be_bytes(),
        &[0; 4],
        &salts,
        &[0; 8],
    ]
    .concat();
    for (page, commit, content) in frames {
        data.extend(page.to_be_bytes());
        data.extend(commit.to_be_bytes());
        data.extend(salts);
        data.extend([0; 8]);
        data.extend(*content);
    }
    data
}

#[test]
fn rows_of_a_write_ahead_log_are_read() {
    let page = |key: u8| {
        let record = row(&[(true, wallet(key).as_bytes())]);
        let mut data = database(2);
        leaf(&mut data, 1, record.len() as u64, &record);
        data
    };
    let mut data = page(1);
    data[18..20].fill(2);
    let artifact = || Artifact::from_bytes("wallet.sqlite", data.clone());
    let run = |artifact: &Artifact| {
        extract::run(extractor("bitshares-v2"), artifact).map(|values| values.len())
    };
    let without = artifact();
    assert_eq!(run(&without), Ok(1));
    assert!(without.take_skipped()[0].contains("--companion wal="));

    // The third page is new, and the last frame was never committed.
    let (second, third) = (page(2), page(3));
    let frames = log(&[(3, 3, &second[PAGE..]), (2, 0, &third[PAGE..])]);
    let with = artifact().with_member("wal", omniex::extract::MemorySource::from(frames));
    assert_eq!(run(&with), Ok(2));
    assert!(with.take_skipped().is_empty());

    let other = omniex::extract::MemorySource::from(vec![0; 100]);
    assert!(run(&artifact().with_member("wal", other)).is_err());
}

#[test]
fn a_lastpass_vault_is_that_of_the_named_account() {
    let vault = |fill: &str| {
        format!(
            "iterations=1000;!{}|{}",
            fill.repeat(22) + "==",
            fill.repeat(22) + "=="
        )
    };
    let hash = |user: &str| {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(user))
    };
    let mut data = database(3);
    for (page, user, fill) in [(1, "alice@example.org", "A"), (2, "bob@example.org", "Q")] {
        let record = row(&[
            (true, hash(user).as_bytes()),
            (true, b"accts"),
            (true, vault(fill).as_bytes()),
        ]);
        leaf(&mut data, page, record.len() as u64, &record);
    }
    let run = |user: &str| {
        let member = omniex::extract::MemorySource::from(user.as_bytes().to_vec());
        let artifact =
            Artifact::from_bytes("LastPass.db", data.clone()).with_member("username", member);
        let line = extract::run(extractor("lastpass"), &artifact)
            .map(|values| values[0].render(&RenderOptions::default()).unwrap());
        (line, artifact.take_skipped())
    };
    let (alice, skipped) = run("alice@example.org");
    assert!(
        skipped[0].contains("1 other LastPass accounts"),
        "{skipped:?}"
    );
    let (bob, _) = run("bob@example.org");
    assert_ne!(
        alice.unwrap().replace("alice", ""),
        bob.unwrap().replace("bob", "")
    );
    assert!(
        run("carol@example.org")
            .0
            .unwrap_err()
            .to_string()
            .contains("2 accounts")
    );
}
