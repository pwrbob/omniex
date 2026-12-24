//! IKEv1 aggressive-mode extraction tests.

#[path = "../src/extract/ike_psk.rs"]
mod ike_psk;

use std::path::{Path, PathBuf};

use omniex::extract::{Artifact, Extractor, Probe};
use omniex::{Mode, RenderOptions, Tool};

use ike_psk::IkePskExtractor;

static IKE: IkePskExtractor = IkePskExtractor;

fn fixture(kind: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts")
        .join(kind)
        .join(name)
}

fn artifact(kind: &str, name: &str) -> Artifact {
    Artifact::from_bytes(name, std::fs::read(fixture(kind, name)).unwrap())
}

fn expected(kind: &str, name: &str) -> String {
    std::fs::read_to_string(fixture(kind, name))
        .unwrap()
        .trim_end()
        .to_owned()
}

fn render(extractor: &dyn Extractor, artifact: &Artifact, tool: Tool) -> Vec<String> {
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

fn hashes(artifact: &Artifact) -> Vec<String> {
    render(&IKE, artifact, Tool::Hashcat)
}

fn john_hashes(artifact: &Artifact) -> Vec<String> {
    render(&IKE, artifact, Tool::John)
}

fn lines(name: &str) -> Vec<String> {
    expected("ike-psk", name)
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn ike_psk_extracts_md5_and_sha1_exchanges_for_both_tools() {
    for (capture, expected) in [
        ("md5.pcap", "md5"),
        ("md5.pcapng", "md5"),
        ("sha1.pcap", "sha1"),
        ("sha1.pcapng", "sha1"),
        ("multi.pcap", "multi"),
        ("mixed.pcap", "mixed"),
        ("mixed.pcapng", "mixed"),
    ] {
        let capture_artifact = artifact("ike-psk", capture);
        assert_eq!(
            hashes(&capture_artifact),
            lines(&format!("{expected}.hash")),
            "{capture}"
        );
        assert_eq!(
            john_hashes(&capture_artifact),
            lines(&format!("{expected}.john")),
            "{capture}"
        );
    }
}

#[test]
fn ike_psk_offers_the_hashcat_mode_of_its_digest() {
    let values = IKE.extract(&artifact("ike-psk", "mixed.pcap")).unwrap();
    let modes = values.iter().map(|value| value.modes()).collect::<Vec<_>>();
    assert_eq!(
        modes,
        vec![
            vec![Mode::Hashcat(5300), Mode::John("IKE")],
            vec![Mode::Hashcat(5400), Mode::John("IKE")],
        ]
    );
}

#[test]
fn ike_probes_require_structural_evidence() {
    for name in [
        "md5.pcap",
        "md5.pcapng",
        "sha1.pcap",
        "sha1.pcapng",
        "multi.pcap",
        "mixed.pcap",
        "mixed.pcapng",
    ] {
        assert!(
            matches!(IKE.probe(&artifact("ike-psk", name)), Probe::Yes(_)),
            "{name}"
        );
    }
    assert_eq!(IKE.probe(&artifact("wpa-pmkid", "eapol.pcap")), Probe::No);

    let text = Artifact::from_bytes("note.txt", b"not a capture".to_vec());
    assert_eq!(IKE.probe(&text), Probe::No);
    assert!(IKE.extract(&text).is_err());
}

#[test]
fn truncated_captures_probe_maybe_and_fail_to_extract() {
    let truncated = artifact("ike-psk", "truncated.pcap");
    assert!(matches!(IKE.probe(&truncated), Probe::Maybe(_)));
    assert!(IKE.extract(&truncated).is_err());
}

#[test]
fn empty_input_is_never_recognized() {
    let empty = Artifact::from_bytes("empty", Vec::new());
    assert_eq!(IKE.probe(&empty), Probe::No);
    assert!(IKE.extract(&empty).is_err());
}
