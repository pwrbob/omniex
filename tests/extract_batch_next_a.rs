//! Extraction tests for PEM John serialization and Kerberos database exports.

#[path = "../src/extract/krb5db.rs"]
mod krb5db;
#[path = "../src/extract/krb5db_aes.rs"]
mod krb5db_aes;
#[path = "../src/extract/krb5db_old.rs"]
mod krb5db_old;
#[path = "../src/extract/pem.rs"]
mod pem;

use std::path::{Path, PathBuf};

use omniex::extract::{Artifact, ExtractError, Extracted, Extractor, Probe};
use omniex::{RenderOptions, Tool};

use krb5db_aes::Krb5DbAesExtractor;
use krb5db_old::Krb5DbOldExtractor;
use pem::PemExtractor;

static PEM: PemExtractor = PemExtractor;
static KRB5DB_AES: Krb5DbAesExtractor = Krb5DbAesExtractor;
static KRB5DB_OLD: Krb5DbOldExtractor = Krb5DbOldExtractor;

fn fixture(kind: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(kind)
        .join(name)
}

fn artifact(kind: &str, name: &str) -> Artifact {
    Artifact::from_bytes(name, std::fs::read(fixture(kind, name)).unwrap())
}

fn expected(kind: &str, name: &str) -> Vec<String> {
    std::fs::read_to_string(fixture(kind, name))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn render(extractor: &dyn Extractor, artifact: &Artifact) -> Vec<String> {
    render_with(extractor, artifact, Tool::Hashcat)
}

fn render_with(extractor: &dyn Extractor, artifact: &Artifact, tool: Tool) -> Vec<String> {
    extractor
        .extract(artifact)
        .expect("extract")
        .iter()
        .map(|value| {
            value
                .render(&RenderOptions {
                    tool,
                    ..RenderOptions::default()
                })
                .unwrap()
        })
        .collect()
}

fn extract_error(extractor: &dyn Extractor, artifact: &Artifact) -> ExtractError {
    match extractor.extract(artifact) {
        Ok(_) => panic!("extraction unexpectedly succeeded"),
        Err(error) => error,
    }
}

fn extracted(extractor: &dyn Extractor, artifact: &Artifact) -> Extracted {
    extractor.extract(artifact).expect("extract")
}

#[test]
fn pem_renders_the_john_serialization_for_3des_sha1_keys() {
    let single = artifact("pem", "key-des3-sha1.pem");
    assert!(matches!(
        PEM.probe(&single),
        Probe::Yes(reason) if reason.contains("3DES")
    ));
    assert_eq!(
        render_with(&PEM, &single, Tool::John),
        expected("pem", "key-des3-sha1.hash")
    );

    let multi = artifact("pem", "multi.pem");
    assert!(matches!(PEM.probe(&multi), Probe::Yes(_)));
    assert_eq!(
        render_with(&PEM, &multi, Tool::John),
        expected("pem", "multi.hash")
    );
    assert_eq!(extracted(&PEM, &multi).len(), 2);

    let mixed = artifact("pem", "mixed.pem");
    assert!(matches!(PEM.probe(&mixed), Probe::Yes(_)));
    assert_eq!(
        render_with(&PEM, &mixed, Tool::John),
        expected("pem", "mixed.hash")
    );
}

#[test]
fn pem_renders_pbkdf2_aes_keys() {
    for (name, hash) in [
        ("key-aes-sha1.pem", "key-aes-sha1.john.hash"),
        ("key-aes-sha256.pem", "key-aes-sha256.john.hash"),
    ] {
        let key = artifact("pem", name);
        assert!(matches!(PEM.probe(&key), Probe::Yes(_)), "{name}");
        assert_eq!(
            render_with(&PEM, &key, Tool::John),
            expected("pem", hash),
            "{name}"
        );
    }
}

#[test]
fn pem_probe_requires_structural_armor_evidence() {
    assert_eq!(
        PEM.probe(&Artifact::from_bytes("text", b"not a key".to_vec())),
        Probe::No
    );
    assert_eq!(
        PEM.probe(&Artifact::from_bytes("empty", Vec::new())),
        Probe::No
    );

    let truncated = artifact("pem", "truncated.pem");
    assert!(matches!(PEM.probe(&truncated), Probe::Maybe(_)));
    assert!(matches!(
        extract_error(&PEM, &truncated),
        ExtractError::Invalid(_)
    ));

    assert_eq!(
        PEM.probe(&artifact("krb5db-aes", "mimikatz-17.txt")),
        Probe::No
    );
    assert!(
        PEM.extract(&artifact("krb5db-aes", "mimikatz-17.txt"))
            .is_err()
    );
}

#[test]
fn krb5db_aes_extracts_every_aes_key() {
    for etype in ["17", "18"] {
        let mimikatz = artifact("krb5db-aes", &format!("mimikatz-{etype}.txt"));
        assert!(matches!(
            KRB5DB_AES.probe(&mimikatz),
            Probe::Yes(reason) if reason.contains("Kerberos")
        ));
        assert_eq!(
            render(&KRB5DB_AES, &mimikatz),
            expected("krb5db-aes", &format!("mimikatz-{etype}.hash"))
        );

        let dsinternals = artifact("krb5db-aes", &format!("dsinternals-{etype}.txt"));
        assert!(matches!(KRB5DB_AES.probe(&dsinternals), Probe::Yes(_)));
        assert_eq!(
            render(&KRB5DB_AES, &dsinternals),
            expected("krb5db-aes", &format!("dsinternals-{etype}.hash"))
        );
    }
}

#[test]
fn krb5db_old_extracts_every_legacy_key() {
    let mimikatz = artifact("krb5db-old", "mimikatz.txt");
    assert!(matches!(KRB5DB_OLD.probe(&mimikatz), Probe::Yes(_)));
    assert_eq!(
        render(&KRB5DB_OLD, &mimikatz),
        expected("krb5db-old", "mimikatz.hash")
    );

    let dsinternals = artifact("krb5db-old", "dsinternals.txt");
    assert!(matches!(KRB5DB_OLD.probe(&dsinternals), Probe::Yes(_)));
    assert_eq!(
        render(&KRB5DB_OLD, &dsinternals),
        expected("krb5db-old", "dsinternals.hash")
    );
}

#[test]
fn each_kerberos_extractor_selects_only_its_own_etypes() {
    let aes = artifact("krb5db-aes", "mimikatz-17.txt");
    assert!(matches!(
        extract_error(&KRB5DB_OLD, &aes),
        ExtractError::Unsupported(_)
    ));
    assert_eq!(
        KRB5DB_OLD.probe(&artifact("krb5db-aes", "mimikatz-18.txt")),
        Probe::No
    );

    let only_legacy = artifact("krb5db-old", "mimikatz.txt");
    assert_eq!(KRB5DB_AES.probe(&only_legacy), Probe::No);
    assert!(matches!(
        extract_error(&KRB5DB_AES, &only_legacy),
        ExtractError::Unsupported(_)
    ));
}

#[test]
fn kerberos_unsalted_exports_are_only_maybe() {
    for (extractor, kind) in [
        (&KRB5DB_AES as &dyn Extractor, "krb5db-aes/norealm-17.txt"),
        (&KRB5DB_AES, "krb5db-aes/norealm-18.txt"),
        (&KRB5DB_OLD, "krb5db-old/norealm.txt"),
    ] {
        let (dir, name) = kind.split_once('/').unwrap();
        let unsalted = artifact(dir, name);
        assert!(
            matches!(extractor.probe(&unsalted), Probe::Maybe(_)),
            "{kind}"
        );
        assert!(matches!(
            extract_error(extractor, &unsalted),
            ExtractError::Unsupported(_)
        ));
    }
}

#[test]
fn kerberos_rejects_truncated_empty_and_unrelated_input() {
    for (extractor, kind, name) in [
        (
            &KRB5DB_AES as &dyn Extractor,
            "krb5db-aes",
            "truncated-17.txt",
        ),
        (&KRB5DB_AES, "krb5db-aes", "truncated-18.txt"),
        (&KRB5DB_OLD, "krb5db-old", "truncated.txt"),
    ] {
        let truncated = artifact(kind, name);
        assert!(matches!(extractor.probe(&truncated), Probe::Maybe(_)));
        assert!(matches!(
            extract_error(extractor, &truncated),
            ExtractError::Invalid(_)
        ));

        let empty = artifact(kind, "empty.txt");
        assert_eq!(extractor.probe(&empty), Probe::No, "{kind}");
        assert!(matches!(
            extract_error(extractor, &empty),
            ExtractError::Unsupported(_)
        ));

        let unrelated = Artifact::from_bytes("text", b"hello world\n".to_vec());
        assert_eq!(extractor.probe(&unrelated), Probe::No, "{kind}");
    }
}

#[test]
fn kerberos_database_keys_without_a_salt_take_the_realm_option() {
    let key256 = "ab".repeat(32);
    let md5 = "0123456789abcdef";
    let secretsdump = format!(
        "someone:aes256-cts-hmac-sha1-96:{key256}\nsomeone:des-cbc-md5:{md5}\nWKS01$:aes256-cts-hmac-sha1-96:{key256}\n"
    );
    let ntdissector = format!(
        "{{\"sAMAccountName\": \"jdoe\", \"supplementalCredentials\": {{\"Primary:Kerberos-Newer-Keys\": [\"aes256-cts-hmac-sha1-96:{key256}\", \"des-cbc-md5:{md5}\"]}}}}\n"
    );
    let with_realm = |text: &str| {
        let mut options = omniex::extract::ExtractOptions::new();
        options.set("realm", Some("EXAMPLE.COM".to_owned()));
        Artifact::from_bytes("dump.txt", text.as_bytes().to_vec()).with_options(options)
    };
    let render = |extractor: &dyn Extractor, artifact: &Artifact| {
        extractor
            .extract(artifact)
            .map(|values| {
                values
                    .iter()
                    .map(|value| value.render(&RenderOptions::default()).unwrap())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    for (text, user) in [(&secretsdump, "someone"), (&ntdissector, "jdoe")] {
        let plain = Artifact::from_bytes("dump.txt", text.as_bytes().to_vec());
        assert!(
            matches!(KRB5DB_AES.probe(&plain), Probe::Maybe(reason) if reason.contains("realm"))
        );
        assert!(render(&KRB5DB_AES, &plain).is_empty());

        assert_eq!(
            render(&KRB5DB_AES, &with_realm(text)),
            [format!("$krb5db$18${user}$EXAMPLE.COM${key256}")],
            "machine accounts stay out"
        );
        assert_eq!(
            render(&KRB5DB_OLD, &with_realm(text)),
            [format!("$krb5db$3${user}$EXAMPLE.COM${md5}")]
        );
    }
}

#[test]
fn kerberos_database_realms_reach_john_in_upper_case() {
    let key = "ab".repeat(32);
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    let lines = |artifact: &Artifact| {
        let values = KRB5DB_AES.extract(artifact).expect("extracts");
        let render = |options: &RenderOptions| {
            values
                .iter()
                .map(|value| value.render(options).ok())
                .collect::<Vec<_>>()
        };
        (render(&RenderOptions::default()), render(&john))
    };

    let mut options = omniex::extract::ExtractOptions::new();
    options.set("realm", Some("example.com".to_owned()));
    let unsalted = Artifact::from_bytes(
        "dump.txt",
        format!("someone:aes256-cts-hmac-sha1-96:{key}\n").into_bytes(),
    )
    .with_options(options);
    assert_eq!(
        lines(&unsalted),
        (
            vec![Some(format!("$krb5db$18$someone$EXAMPLE.COM${key}"))],
            vec![Some(format!("$krb18$EXAMPLE.COMsomeone${key}"))],
        )
    );

    let mimikatz = Artifact::from_bytes(
        "mimikatz.txt",
        format!(
            "SAM Username         : someone\n * Kerberos-Newer-Keys\n    Default Salt : example.comsomeone\n    Default Iterations : 4096\n    Credentials\n      aes256_hmac       (4096) : {key}\n"
        )
        .into_bytes(),
    );
    assert_eq!(
        lines(&mimikatz),
        (
            vec![None],
            vec![Some(format!("$krb18$example.comsomeone${key}"))],
        ),
        "hashcat would upper-case a salt's lower-case realm"
    );
}
