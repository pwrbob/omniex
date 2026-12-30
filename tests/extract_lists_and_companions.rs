//! Text in other encodings, words that only resemble a hash, and recognised
//! files that hold no usable hash.

use std::path::{Path, PathBuf};

use omniex::extract::{self, Artifact, Extractor, MemorySource, Probe};
use omniex::{RenderOptions, Tool};

fn extractor(slug: &str) -> &'static dyn Extractor {
    extract::by_slug(slug).expect("registered extractor")
}

fn fixture(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(path)
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(fixture(path)).expect("fixture")
}

fn text(data: impl Into<Vec<u8>>) -> Artifact {
    Artifact::from_bytes("list.txt", data.into())
}

fn lines(slug: &str, artifact: &Artifact) -> Result<Vec<String>, String> {
    let render = |tool| RenderOptions {
        tool,
        ..RenderOptions::default()
    };
    extract::run(extractor(slug), artifact)
        .map(|values| {
            values
                .iter()
                .map(|value| {
                    value
                        .render(&render(Tool::John))
                        .or_else(|_| value.render(&render(Tool::Hashcat)))
                        .unwrap()
                })
                .collect()
        })
        .map_err(|error| error.to_string())
}

/// The ways in which editors save a text: with a byte order mark, and as
/// UTF-16 in both byte orders.
fn encodings(content: &str) -> Vec<Vec<u8>> {
    let wide = |encode: fn(u16) -> [u8; 2]| -> Vec<u8> {
        let units = std::iter::once(0xfeff).chain(content.encode_utf16());
        units.flat_map(encode).collect()
    };
    vec![
        [b"\xef\xbb\xbf", content.as_bytes()].concat(),
        wide(u16::to_le_bytes),
        wide(u16::to_be_bytes),
    ]
}

const MD5_CRYPT: &str = "$1$12345678$xek.CpjQUVgdf/P2N9KQf/";

#[test]
fn password_files_are_read_in_every_encoding() {
    let plain = lines("md5crypt", &text(MD5_CRYPT)).unwrap();
    assert_eq!(plain, [MD5_CRYPT]);
    // Without a user name the byte order mark is next to the hash.
    for data in encodings(&format!("{MD5_CRYPT}\r\n")) {
        let artifact = text(data);
        assert!(matches!(
            extractor("md5crypt").probe(&artifact),
            Probe::Yes(_)
        ));
        assert_eq!(lines("md5crypt", &artifact).unwrap(), plain);
    }
}

#[test]
fn large_password_files_are_detected_by_their_first_part() {
    let mut data = format!("root:{MD5_CRYPT}:0:0::/root:/bin/sh\n").into_bytes();
    data.resize(8 * 1024 * 1024, b'\n');
    assert!(matches!(
        extractor("md5crypt").probe(&text(data)),
        Probe::Yes(_)
    ));
}

#[test]
fn one_byte_that_is_not_utf8_does_not_hide_a_list() {
    for (slug, line) in [
        (
            "ldap-sha1",
            "userPassword: {SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
        ),
        (
            "mysql323",
            "INSERT INTO user VALUES ('606727496645bcba');\n",
        ),
        ("racf", "USER1 1234567890ABCDEF\n"),
        (
            "ssha1-aix",
            "\tpassword = {ssha1}06$5586485655847243$V5f1Ff1y4dr7AWeVSSdv6N52..Y\n",
        ),
    ] {
        let plain = lines(slug, &text(line));
        assert!(plain.is_ok(), "{slug}: {plain:?}");
        let latin = [b"# M\xfcller\n", line.as_bytes()].concat();
        assert_eq!(lines(slug, &text(latin)), plain, "{slug}");
    }
    // The user ID is the salt, so a line without a known one is left out.
    assert!(lines("racf", &text(b"M\xdcL 1234567890ABCDEF\n".to_vec())).is_err());
}

#[test]
fn sixteen_hex_digits_are_no_certain_hash() {
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
               DEK-Info: DES-EDE3-CBC,0123456789ABCDEF\n";
    let probe = |slug: &str, content: &str| extractor(slug).probe(&text(content));
    assert!(matches!(probe("mysql323", pem), Probe::Maybe(_)));
    for content in [
        "606727496645bcba\n5d2e19393cc5ef67\n",
        "INSERT INTO user VALUES ('root', '606727496645bcba');\n",
    ] {
        assert!(matches!(probe("mysql323", content), Probe::Yes(_)));
    }

    assert!(matches!(
        probe("racf", "Ident 0123456789abcdef\nand other text\n"),
        Probe::Maybe(_)
    ));
    assert!(matches!(
        probe("racf", "USER1 1234567890ABCDEF\nUSER2 0123456789ABCDEF\n"),
        Probe::Yes(_)
    ));
    assert_eq!(
        probe("racf", "1. 0123456789abcdef\n"),
        Probe::No,
        "no user ID"
    );
}

#[test]
fn companions_saved_by_windows_editors_are_read() {
    let lastpass = |username: Vec<u8>, iterations: Vec<u8>| {
        lines(
            "lastpass",
            &text(read("lastpass/vault.lpb64"))
                .with_member("username", MemorySource::from(username))
                .with_member("iterations", MemorySource::from(iterations)),
        )
    };
    let username = String::from_utf8(read("lastpass/username.txt")).unwrap();
    let iterations = String::from_utf8(read("lastpass/iterations.txt")).unwrap();
    let plain = lastpass(username.clone().into(), iterations.clone().into());
    assert!(plain.is_ok(), "{plain:?}");
    for (username, iterations) in encodings(&username).into_iter().zip(encodings(&iterations)) {
        assert_eq!(lastpass(username, iterations), plain);
    }
    let error = lastpass(username.into(), b"100,100".to_vec()).unwrap_err();
    assert!(error.contains("100,100"), "{error}");

    let radius = |secret: Vec<u8>| {
        let capture = text(read("radius/access.pcap"));
        lines(
            "radius",
            &capture.with_member("radius-secret", MemorySource::from(secret)),
        )
    };
    let plain = radius(b"a secret ".to_vec());
    assert!(plain.is_ok(), "{plain:?}");
    assert_ne!(
        plain,
        radius(b"a secret".to_vec()),
        "a space can belong to it"
    );
    for secret in encodings("a secret \r\n") {
        assert_eq!(radius(secret), plain);
    }
}

#[test]
fn recognised_files_without_a_usable_hash_say_why() {
    let mut luks = read("luks-v1/volume.img");
    luks[8..14].copy_from_slice(b"cast5\0");
    let mut softraid = read("openbsd-softraid/pbkdf2.img");
    softraid[2416..2420].copy_from_slice(&2u32.to_le_bytes());
    for (slug, data, part) in [
        ("luks-v1", luks, "cast5"),
        ("openbsd-softraid", softraid, "key disk"),
    ] {
        let artifact = Artifact::from_bytes("disk.img", data);
        assert!(
            matches!(extractor(slug).probe(&artifact), Probe::Unsupported(reason) if reason.contains(part)),
            "{slug}: {:?}",
            extractor(slug).probe(&artifact)
        );
    }
}

#[test]
fn lists_are_read_in_parts_without_losing_a_line() {
    // Lines of many lengths, so that parts end at every place in a line.
    let digests: Vec<String> = (0..60_000u32)
        .map(|index| format!("{index:016x}"))
        .collect();
    let mut dump = b"\xef\xbb\xbfINSERT INTO user VALUES\n".to_vec();
    for (index, digest) in digests.iter().enumerate() {
        dump.extend(format!("('{digest}'),{}\n", " ".repeat(index % 71)).as_bytes());
    }
    assert!(dump.len() > 3 << 20);
    assert_eq!(lines("mysql323", &text(dump)).unwrap(), digests);

    // The value of an attribute goes on in the next line, after a space.
    let folded = "userPassword: {SHA}W6ph5Mm5Pz8\r\n GgiULbPgzG37mj9g=\r\n";
    let count = (5 << 20) / folded.len();
    let found = lines("ldap-sha1", &text(folded.repeat(count))).unwrap();
    assert_eq!(found.len(), count);
    let one = lines("ldap-sha1", &text(folded.replace("\r\n ", ""))).unwrap();
    assert!(found.iter().all(|line| *line == one[0]));
}

/// An Access 2007 database, whose header has the RC4 CryptoAPI record of
/// `[MS-OFFCRYPTO]` 2.3.5.1.
fn access(key_size: u32) -> Vec<u8> {
    let provider: Vec<u8> = "Microsoft Base Cryptographic Provider v1.0\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let size = 32 + u32::try_from(provider.len()).unwrap();
    let mut data = b"\0\x01\0\0Standard ACE DB\0".to_vec();
    data.resize(0x299, 0);
    data.extend([2, 0, 2, 0]);
    for value in [4, size, 4, 0, 0x6801, 0x8004, key_size, 1, 0, 0] {
        data.extend(u32::to_le_bytes(value));
    }
    data.extend(provider);
    data.extend(16u32.to_le_bytes());
    data.extend([0x11; 16]);
    data.extend([0x22; 16]);
    data.extend(20u32.to_le_bytes());
    data.extend([0x33; 20]);
    data.resize(8192, 0);
    data
}

#[test]
fn access_2007_databases_are_read() {
    for (key_size, version) in [(40, 3), (0, 3), (128, 4)] {
        let artifact = Artifact::from_bytes("base.accdb", access(key_size));
        assert!(matches!(
            extract::select(extract::EXTRACTORS, &artifact),
            extract::Selection::Unique(found) if found.slug() == "oldoffice"
        ));
        assert_eq!(
            lines("oldoffice", &artifact).unwrap(),
            [format!(
                "$oldoffice${version}*{}*{}*{}",
                "11".repeat(16),
                "22".repeat(16),
                "33".repeat(20)
            )]
        );
    }
    let mut plain = access(40);
    plain.truncate(0x299);
    let plain = Artifact::from_bytes("base.accdb", plain);
    assert_eq!(extractor("oldoffice").probe(&plain), Probe::No);
    let error = lines("office", &plain).unwrap_err();
    assert!(error.contains("`oldoffice`"), "{error}");
}
