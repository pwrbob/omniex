//! Kerberos TGS-REP AES and AS-REQ pre-authentication extraction.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use omniex::extract::{self, Artifact, ExtractError, ExtractOptions, Probe};
use omniex::{Mode, RenderOptions, Tool};

fn fixture(kind: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(kind)
        .join(name)
}

/// The TGS fixtures' tickets are for the service account `srv_http`, which
/// the messages do not name.
const ACCOUNT: &str = "srv_http";

const PA17: &str = "$krb5pa$17$carol$EXAMPLE.COM$$635f10fd691165410555f8e2394dc1f61612b49be1cf3b7acd0a31c34a636fc4ea8f0afe28bcf1d1c226e9285ada8224b2b4a7c1a0d3b7ee";

fn artifact(kind: &str, name: &str) -> Artifact {
    let artifact = Artifact::from_bytes(name, std::fs::read(fixture(kind, name)).unwrap());
    if kind == "krb5tgs-aes" {
        with_account(artifact, ACCOUNT)
    } else {
        artifact
    }
}

fn with_account(artifact: Artifact, account: &str) -> Artifact {
    let mut options = ExtractOptions::new();
    options.set("account", Some(account.to_owned()));
    artifact.with_options(options)
}

fn expected(kind: &str, name: &str) -> String {
    std::fs::read_to_string(fixture(kind, name))
        .unwrap()
        .trim_end()
        .to_owned()
}

fn omniex() -> Command {
    let mut command = Command::cargo_bin("omniex").expect("binary is built");
    command.env("COLUMNS", "120");
    command
}

fn hashes(slug: &str, artifact: &Artifact) -> Vec<String> {
    let extractor = extract::by_slug(slug).expect("extractor");
    extractor
        .extract(artifact)
        .expect("extract")
        .iter()
        .map(|value| value.render(&RenderOptions::default()).unwrap())
        .collect()
}

fn probe(slug: &str, artifact: &Artifact) -> Probe {
    extract::by_slug(slug).expect("extractor").probe(artifact)
}

#[test]
fn probes_require_structural_evidence() {
    for (slug, kind, name) in [
        ("krb5tgs-aes", "krb5tgs-aes", "tgsrep-17.der"),
        ("krb5tgs-aes", "krb5tgs-aes", "tgsrep-17.pcap"),
        ("krb5tgs-aes", "krb5tgs-aes", "tgsrep-18.der"),
        ("krb5tgs-aes", "krb5tgs-aes", "tgsrep-18.pcap"),
        ("krb5pa23", "krb5pa23", "asreq.der"),
        ("krb5pa23", "krb5pa23", "asreq.pcap"),
        ("krb5pa-aes", "krb5pa-aes", "asreq-17.der"),
        ("krb5pa-aes", "krb5pa-aes", "asreq-17-wrapped.der"),
        ("krb5pa-aes", "krb5pa-aes", "asreq-17.pcap"),
        ("krb5pa-aes", "krb5pa-aes", "asreq-18.der"),
        ("krb5pa-aes", "krb5pa-aes", "asreq-18.pcap"),
    ] {
        assert!(
            matches!(probe(slug, &artifact(kind, name)), Probe::Yes(_)),
            "{slug} {name}"
        );
    }

    for (slug, kind, name) in [
        ("krb5tgs-aes", "krb5tgs23", "tgsrep.der"),
        ("krb5tgs23", "krb5tgs-aes", "tgsrep-17.der"),
        ("krb5tgs23", "krb5tgs-aes", "tgsrep-18.der"),
        ("krb5tgs-aes", "krb5pa23", "asreq.der"),
        ("krb5pa23", "krb5tgs-aes", "tgsrep-17.der"),
        ("krb5pa-aes", "krb5pa23", "asreq.der"),
        ("krb5pa23", "krb5pa-aes", "asreq-17.der"),
        ("krb5pa23", "krb5pa-aes", "asreq-18.der"),
    ] {
        assert_eq!(
            probe(slug, &artifact(kind, name)),
            Probe::No,
            "{slug} {name}"
        );
    }

    let text = Artifact::from_bytes("note.txt", b"not a capture".to_vec());
    let empty = Artifact::from_bytes("empty", Vec::new());
    for slug in ["krb5tgs-aes", "krb5pa23", "krb5pa-aes"] {
        assert_eq!(probe(slug, &text), Probe::No, "{slug}");
        assert_eq!(probe(slug, &empty), Probe::No, "{slug}");
        assert!(extract::by_slug(slug).unwrap().extract(&text).is_err());
        assert!(extract::by_slug(slug).unwrap().extract(&empty).is_err());
    }
}

#[test]
fn krb5tgs_aes_refuses_tickets_for_several_spns() {
    let several = artifact("krb5tgs-aes", "several-spns.pcap");
    assert!(matches!(probe("krb5tgs-aes", &several), Probe::Yes(_)));
    let error = extract::by_slug("krb5tgs-aes")
        .unwrap()
        .extract(&several)
        .err()
        .expect("one account cannot cover two services");
    assert!(
        matches!(&error, ExtractError::Unsupported(message) if message.contains("several SPNs")),
        "{error:?}"
    );
}

#[test]
fn truncated_captures_probe_maybe_and_fail_to_extract() {
    for (slug, kind, name) in [
        ("krb5tgs-aes", "krb5tgs-aes", "tgsrep-17.pcap"),
        ("krb5tgs-aes", "krb5tgs-aes", "tgsrep-18.pcap"),
        ("krb5pa23", "krb5pa23", "asreq.pcap"),
        ("krb5pa-aes", "krb5pa-aes", "asreq-17.pcap"),
        ("krb5pa-aes", "krb5pa-aes", "asreq-18.pcap"),
    ] {
        let data = std::fs::read(fixture(kind, name)).unwrap();
        let truncated = Artifact::from_bytes("truncated.pcap", data[..30].to_vec());
        assert!(matches!(probe(slug, &truncated), Probe::Maybe(_)), "{slug}");
        assert!(extract::by_slug(slug).unwrap().extract(&truncated).is_err());

        let der = std::fs::read(fixture(kind, &name.replace(".pcap", ".der"))).unwrap();
        let cut = Artifact::from_bytes("truncated.der", der[..der.len() / 2].to_vec());
        assert!(extract::by_slug(slug).unwrap().extract(&cut).is_err());
    }
}

#[test]
fn extractors_match_their_fixtures() {
    for (slug, kind, name, hash, mode) in [
        (
            "krb5tgs-aes",
            "krb5tgs-aes",
            "tgsrep-17.der",
            "tgsrep-17.hash",
            19600,
        ),
        (
            "krb5tgs-aes",
            "krb5tgs-aes",
            "tgsrep-17.pcap",
            "tgsrep-17.hash",
            19600,
        ),
        (
            "krb5tgs-aes",
            "krb5tgs-aes",
            "tgsrep-18.der",
            "tgsrep-18.hash",
            19700,
        ),
        (
            "krb5tgs-aes",
            "krb5tgs-aes",
            "tgsrep-18.pcap",
            "tgsrep-18.hash",
            19700,
        ),
        ("krb5pa23", "krb5pa23", "asreq.der", "asreq.hash", 7500),
        ("krb5pa23", "krb5pa23", "asreq.pcap", "asreq.hash", 7500),
        (
            "krb5pa-aes",
            "krb5pa-aes",
            "asreq-17.der",
            "asreq-17.hash",
            19800,
        ),
        (
            "krb5pa-aes",
            "krb5pa-aes",
            "asreq-17-wrapped.der",
            "asreq-17.hash",
            19800,
        ),
        (
            "krb5pa-aes",
            "krb5pa-aes",
            "asreq-17.pcap",
            "asreq-17.hash",
            19800,
        ),
        (
            "krb5pa-aes",
            "krb5pa-aes",
            "asreq-18.der",
            "asreq-18.hash",
            19900,
        ),
        (
            "krb5pa-aes",
            "krb5pa-aes",
            "asreq-18.pcap",
            "asreq-18.hash",
            19900,
        ),
    ] {
        assert_eq!(
            hashes(slug, &artifact(kind, name)),
            vec![expected(kind, hash)],
            "{slug} {name}"
        );
        let values = extract::by_slug(slug)
            .unwrap()
            .extract(&artifact(kind, name))
            .unwrap();
        assert!(values[0].modes().contains(&Mode::Hashcat(mode)), "{slug}");
    }
}

#[test]
fn extracted_kerberos_preauth_renders_for_john() {
    for (slug, kind, name, expected) in [
        (
            "krb5pa23",
            "krb5pa23",
            "asreq.der",
            "$krb5pa$23$alice$EXAMPLE.COM$$101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233000102030405060708090a0b0c0d0e0f",
        ),
        ("krb5pa-aes", "krb5pa-aes", "asreq-17.der", PA17),
    ] {
        let artifact = artifact(kind, name);
        let values = extract::by_slug(slug).unwrap().extract(&artifact).unwrap();
        assert!(values[0].modes().contains(&Mode::John(match slug {
            "krb5pa23" => "krb5pa-md5",
            _ => "krb5pa-sha1",
        })));
        let rendered = values[0]
            .render(&RenderOptions {
                tool: Tool::John,
                ..RenderOptions::default()
            })
            .unwrap();
        assert_eq!(rendered, expected, "{slug}");

        let output = omniex()
            .arg("extract")
            .arg("--type")
            .arg(slug)
            .arg("--tool")
            .arg("john")
            .args(["--format", "json"])
            .arg(fixture(kind, name))
            .output()
            .unwrap();
        assert!(output.status.success(), "{slug}");
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["results"][0]["hash"], expected, "{slug}");
    }
}

#[test]
fn pa23_scans_every_message_in_a_capture() {
    let values: BTreeSet<String> = hashes("krb5pa23", &artifact("krb5pa23", "multi.pcap"))
        .into_iter()
        .collect();
    let wanted: BTreeSet<String> = [
        expected("krb5pa23", "asreq.hash"),
        expected("krb5pa23", "multi.hash"),
    ]
    .into_iter()
    .collect();
    assert_eq!(values, wanted);
}

#[test]
fn extractors_reject_the_wrong_message_shape() {
    for (slug, kind, name) in [
        ("krb5tgs-aes", "krb5tgs23", "tgsrep.der"),
        ("krb5tgs23", "krb5tgs-aes", "tgsrep-17.der"),
        ("krb5tgs23", "krb5tgs-aes", "tgsrep-18.der"),
        ("krb5tgs-aes", "krb5pa23", "asreq.der"),
        ("krb5pa23", "krb5tgs-aes", "tgsrep-17.der"),
        ("krb5pa-aes", "krb5pa23", "asreq.der"),
        ("krb5pa23", "krb5pa-aes", "asreq-17.der"),
        ("krb5pa23", "krb5pa-aes", "asreq-18.der"),
    ] {
        assert!(
            extract::by_slug(slug)
                .unwrap()
                .extract(&artifact(kind, name))
                .is_err(),
            "{slug} must reject {kind}/{name}"
        );
    }
}

#[test]
fn cli_auto_detects_and_accepts_explicit_types() {
    for (kind, name, slug) in [
        ("krb5tgs-aes", "tgsrep-17.der", "krb5tgs-aes"),
        ("krb5tgs-aes", "tgsrep-18.der", "krb5tgs-aes"),
        ("krb5pa23", "asreq.der", "krb5pa23"),
        ("krb5pa-aes", "asreq-17.der", "krb5pa-aes"),
        ("krb5pa-aes", "asreq-18.der", "krb5pa-aes"),
    ] {
        let account = if kind == "krb5tgs-aes" {
            vec!["--opt".to_owned(), format!("account={ACCOUNT}")]
        } else {
            Vec::new()
        };
        let auto = omniex()
            .arg("extract")
            .args(["--format", "json"])
            .args(&account)
            .arg(fixture(kind, name))
            .output()
            .unwrap();
        assert!(auto.status.success(), "{slug}");
        let value: serde_json::Value = serde_json::from_slice(&auto.stdout).unwrap();
        assert_eq!(value["results"].as_array().unwrap().len(), 1, "{slug}");
        assert_eq!(value["results"][0]["type"], slug);

        let explicit = omniex()
            .arg("extract")
            .arg("--type")
            .arg(slug)
            .args(&account)
            .arg(fixture(kind, name))
            .output()
            .unwrap();
        assert!(explicit.status.success(), "{slug}");
    }

    let all = omniex()
        .arg("extract")
        .arg("--all")
        .args(["--format", "json"])
        .arg(fixture("krb5pa23", "multi.pcap"))
        .output()
        .unwrap();
    assert!(all.status.success());
    let value: serde_json::Value = serde_json::from_slice(&all.stdout).unwrap();
    assert_eq!(value["results"].as_array().unwrap().len(), 2);

    let wrong = omniex()
        .arg("extract")
        .arg("--type")
        .arg("krb5pa-aes")
        .arg(fixture("krb5pa23", "asreq.der"))
        .output()
        .unwrap();
    assert!(!wrong.status.success());
}

#[test]
fn tgs_aes_needs_the_service_account() {
    let bare = Artifact::from_bytes(
        "tgsrep-17.der",
        std::fs::read(fixture("krb5tgs-aes", "tgsrep-17.der")).unwrap(),
    );
    let extractor = extract::by_slug("krb5tgs-aes").unwrap();
    assert!(
        matches!(extractor.probe(&bare), Probe::Maybe(reason) if reason.contains("--opt account=")),
        "a ticket without its account is no hash"
    );
    let error = extractor.extract(&bare).err().expect("refused").to_string();
    assert!(error.contains("--opt account="), "{error}");

    let output = omniex()
        .arg("extract")
        .arg(fixture("krb5tgs-aes", "tgsrep-17.der"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--opt account="));
}

mod kerberos_parts {
    use omniex::extract::{self, Artifact, ExtractOptions};
    use omniex::{RenderOptions, Tool};

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            len if len < 0x80 => out.push(len as u8),
            len if len < 0x100 => out.extend_from_slice(&[0x81, len as u8]),
            len => {
                out.push(0x82);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
        }
        out.extend_from_slice(content);
        out
    }

    fn int(value: u8) -> Vec<u8> {
        der(0x02, &[value])
    }

    fn kstring(value: &str) -> Vec<u8> {
        der(0x1b, value.as_bytes())
    }

    fn principal(names: &[&str]) -> Vec<u8> {
        let names: Vec<u8> = names.iter().flat_map(|name| kstring(name)).collect();
        der(
            0x30,
            &[der(0xa0, &int(1)), der(0xa1, &der(0x30, &names))].concat(),
        )
    }

    fn encrypted(etype: u8, cipher: &[u8]) -> Vec<u8> {
        der(
            0x30,
            &[der(0xa0, &int(etype)), der(0xa2, &der(0x04, cipher))].concat(),
        )
    }

    fn reply(
        tag: u8,
        msg_type: u8,
        padata: Option<Vec<u8>>,
        ticket_etype: u8,
        reply_etype: u8,
    ) -> Vec<u8> {
        let ticket = der(
            0x61,
            &der(
                0x30,
                &[
                    der(0xa0, &int(5)),
                    der(0xa1, &kstring("AD.EXAMPLE.COM")),
                    der(0xa2, &principal(&["MSSQLSvc", "db.ad.example.com"])),
                    der(0xa3, &encrypted(ticket_etype, &[0x11; 96])),
                ]
                .concat(),
            ),
        );
        let mut body = vec![der(0xa0, &int(5)), der(0xa1, &int(msg_type))];
        if let Some(padata) = padata {
            body.push(der(0xa2, &padata));
        }
        body.extend([
            der(0xa3, &kstring("ad")),
            der(0xa4, &principal(&["aduser"])),
            der(0xa5, &ticket),
            der(0xa6, &encrypted(reply_etype, &[0x22; 96])),
        ]);
        der(tag, &der(0x30, &body.concat()))
    }

    fn john(slug: &str, data: Vec<u8>) -> Vec<String> {
        render(slug, data, Tool::John)
    }

    fn render(slug: &str, data: Vec<u8>, tool: Tool) -> Vec<String> {
        render_artifact(slug, Artifact::from_bytes("message.der", data), tool)
    }

    fn render_artifact(slug: &str, artifact: Artifact, tool: Tool) -> Vec<String> {
        let extractor = extract::by_slug(slug).unwrap();
        extractor
            .extract(&artifact)
            .map(|values| {
                values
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
            })
            .unwrap_or_default()
    }

    #[test]
    fn tgs_rep_is_cracked_through_the_ticket_not_the_session_part() {
        let message = reply(0x6d, 13, None, 23, 18);
        let hashes = render("krb5tgs23", message.clone(), Tool::Hashcat);
        assert_eq!(
            hashes.len(),
            1,
            "the ticket is RC4 although the reply part is AES"
        );
        assert!(hashes[0].contains(&"11".repeat(16)), "{}", hashes[0]);
        assert!(!hashes[0].contains(&"22".repeat(16)));
        assert!(render("krb5tgs-aes", message, Tool::Hashcat).is_empty());
    }

    #[test]
    fn as_rep_uses_the_salt_its_padata_announces() {
        let entry = der(
            0x30,
            &[
                der(0xa0, &int(18)),
                der(0xa1, &kstring("AD.EXAMPLE.COMaduser")),
            ]
            .concat(),
        );
        let info2 = der(0x30, &entry);
        let padata = der(
            0x30,
            &der(
                0x30,
                &[der(0xa1, &int(19)), der(0xa2, &der(0x04, &info2))].concat(),
            ),
        );
        let hashes = john("krb5asrep-aes", reply(0x6b, 11, Some(padata), 18, 18));
        assert_eq!(hashes.len(), 1);
        assert!(
            hashes[0].starts_with("$krb5asrep$18$AD.EXAMPLE.COMaduser$"),
            "{}",
            hashes[0]
        );

        // The default salt keeps the realm's case; hashcat would upper-case
        // a realm it reads from the user and realm fields, so both tools are
        // given the salt.
        let default = john("krb5asrep-aes", reply(0x6b, 11, None, 18, 18));
        assert!(
            default[0].starts_with("$krb5asrep$18$adaduser$"),
            "{}",
            default[0]
        );
        let hashcat = render(
            "krb5asrep-aes",
            reply(0x6b, 11, None, 18, 18),
            Tool::Hashcat,
        );
        assert!(
            hashcat[0].starts_with("$krb5asrep$18$adaduser$"),
            "{}",
            hashcat[0]
        );
    }

    #[test]
    fn tgs_rep_is_salted_with_the_ticket_realm_and_the_named_account() {
        let mut options = ExtractOptions::new();
        options.set("account", Some("svc_sql".to_owned()));
        let artifact = Artifact::from_bytes("message.der", reply(0x6d, 13, None, 18, 18))
            .with_options(options);
        let hashes = render_artifact("krb5tgs-aes", artifact, Tool::John);
        assert_eq!(hashes.len(), 1);
        assert!(
            hashes[0]
                .starts_with("$krb5tgs$18$svc_sql$AD.EXAMPLE.COM$*MSSQLSvc/db.ad.example.com*$"),
            "the client `aduser` in realm `ad` does not salt the ticket: {}",
            hashes[0]
        );
        assert!(render("krb5tgs-aes", reply(0x6d, 13, None, 18, 18), Tool::John).is_empty());
    }
}
