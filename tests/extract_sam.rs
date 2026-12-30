//! NTLM extraction from SAM hives and plain hash lists.

use std::path::{Path, PathBuf};

use omniex::RenderOptions;
use omniex::extract::{self, Artifact, MemorySource, Probe};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/artifacts/ntlm")
        .join(name)
}

fn artifact(name: &str) -> Artifact {
    Artifact::from_bytes(name, std::fs::read(fixture(name)).expect("read fixture"))
}

fn expected() -> Vec<String> {
    std::fs::read_to_string(fixture("expected.hash"))
        .expect("expected hashes")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn rendered(artifact: &Artifact) -> Vec<String> {
    extract::by_slug("ntlm")
        .expect("ntlm extractor")
        .extract(artifact)
        .expect("extract")
        .iter()
        .map(|hash| hash.render(&RenderOptions::default()).unwrap())
        .collect()
}

fn with_system(sam: Artifact) -> Artifact {
    sam.with_member(
        "SYSTEM",
        MemorySource::from(std::fs::read(fixture("system.hive")).expect("read fixture")),
    )
}

#[test]
fn sam_hives_of_both_hash_styles_yield_the_nt_hashes() {
    let extractor = extract::by_slug("ntlm").expect("ntlm extractor");
    for name in ["sam.hive", "sam-aes.hive"] {
        let sam = with_system(artifact(name));
        assert!(matches!(extractor.probe(&sam), Probe::Yes(_)), "{name}");
        assert_eq!(rendered(&sam), expected(), "{name}");
    }
}

#[test]
fn a_sam_user_that_cannot_be_read_is_noted() {
    let sam = with_system(artifact("sam.hive"));
    assert_eq!(rendered(&sam), expected());
    let notes = sam.take_skipped();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("RID 1000"), "{notes:?}");
}

#[test]
fn sam_hive_asks_for_its_system_hive() {
    let extractor = extract::by_slug("ntlm").expect("ntlm extractor");
    let sam = artifact("sam.hive");
    assert!(matches!(extractor.probe(&sam), Probe::Maybe(_)));
    let error = extractor.extract(&sam).err().expect("no boot key");
    assert!(
        error.to_string().contains("--companion SYSTEM=PATH"),
        "{error}"
    );
}

#[test]
fn the_root_key_of_a_sam_hive_may_be_named_sam() {
    let mut data = std::fs::read(fixture("sam.hive")).unwrap();
    let root = u32::from_le_bytes(data[0x24..0x28].try_into().unwrap()) as usize;
    let cell = 0x1000 + root + 4;
    data[cell + 0x48] = 3;
    data[cell + 0x4c..cell + 0x4f].copy_from_slice(b"SAM");
    let sam = with_system(Artifact::from_bytes("sam.hive", data));
    assert_eq!(rendered(&sam), expected());
}

#[test]
fn sam_hive_rejects_truncated_and_unrelated_registry_input() {
    let extractor = extract::by_slug("ntlm").expect("ntlm extractor");
    let sam = std::fs::read(fixture("sam.hive")).unwrap();
    for (name, input) in [
        ("truncated.hive", artifact("truncated.hive")),
        ("system.hive", artifact("system.hive")),
        ("cut", Artifact::from_bytes("cut", sam[..0x1040].to_vec())),
    ] {
        let input = with_system(input);
        assert_eq!(extractor.probe(&input), Probe::No, "{name}");
        assert!(extractor.extract(&input).is_err(), "{name}");
    }
}

#[test]
fn hash_list_path_still_works_for_ntlm() {
    let hashes = Artifact::from_bytes(
        "hashes.txt",
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/artifacts/hashlist/hashes.txt"),
        )
        .unwrap(),
    );
    let extractor = extract::by_slug("ntlm").expect("ntlm extractor");
    assert!(matches!(extractor.probe(&hashes), Probe::Maybe(_)));

    let expected: Vec<String> = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/artifacts/hashlist/ntlm.hash"),
    )
    .unwrap()
    .lines()
    .map(str::to_owned)
    .collect();
    assert_eq!(rendered(&hashes), expected);
}

#[test]
fn exactly_one_extractor_is_registered_for_ntlm() {
    assert_eq!(
        extract::EXTRACTORS
            .iter()
            .filter(|extractor| extractor.slug() == "ntlm")
            .count(),
        1
    );
}

#[test]
fn a_system_hive_over_the_probe_budget_does_not_stop_detection() {
    let mut system = std::fs::read(fixture("system.hive")).unwrap();
    system.resize(12 << 20, 0);
    let sam = artifact("sam.hive").with_member("SYSTEM", MemorySource::from(system));
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &sam),
        extract::Selection::Unique(found) if found.slug() == "ntlm"
    ));
    assert_eq!(rendered(&sam), expected());
}
