//! Extraction fixtures for PFX, PEM, JKS, OpenSSH, and PuTTY keys.

#[path = "../src/extract/jks_private_key.rs"]
mod jks_private_key;
#[path = "../src/extract/pem_private_key.rs"]
mod pem_private_key;
#[path = "../src/extract/pfx.rs"]
mod pfx;
#[path = "../src/extract/putty.rs"]
mod putty;
#[path = "../src/extract/sshng.rs"]
mod sshng;

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use omniex::extract::{Artifact, ExtractError, Extractor, Probe, Selection, select};
use omniex::{Mode, RenderOptions, Tool};

fn registered(slug: &str) -> &'static dyn Extractor {
    omniex::extract::by_slug(slug).expect("registered extractor")
}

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

fn render(extractor: &dyn Extractor, artifact: &Artifact) -> Vec<String> {
    extractor
        .extract(artifact)
        .expect("extract")
        .iter()
        .map(|value| value.render(&RenderOptions::default()).unwrap())
        .collect()
}

fn extract_error(extractor: &dyn Extractor, artifact: &Artifact) -> ExtractError {
    match extractor.extract(artifact) {
        Ok(_) => panic!("extraction unexpectedly succeeded"),
        Err(error) => error,
    }
}

fn modes(extractor: &dyn Extractor, artifact: &Artifact) -> Vec<Mode> {
    extractor
        .extract(artifact)
        .expect("extract")
        .first()
        .expect("one value")
        .modes()
}

static PKCS12: pfx::Pkcs12Extractor = pfx::Pkcs12Extractor;
static PEM: pem_private_key::PemPrivateKeyExtractor = pem_private_key::PemPrivateKeyExtractor;
static JKS: jks_private_key::JksPrivateKeyExtractor = jks_private_key::JksPrivateKeyExtractor;
static SSHNG: sshng::SshngExtractor = sshng::SshngExtractor;
static PUTTY: putty::PuttyExtractor = putty::PuttyExtractor;
static LUKS_V1: LazyLock<&'static dyn Extractor> =
    LazyLock::new(|| omniex::extract::by_slug("luks-v1").expect("registered"));
static LUKS_V2: LazyLock<&'static dyn Extractor> =
    LazyLock::new(|| omniex::extract::by_slug("luks-v2").expect("registered"));

#[test]
fn select_reports_unique_ambiguous_and_unconfirmed_probes() {
    let pkcs12 = artifact("pkcs12", "bundle.p12");
    assert!(matches!(
        select(&[&PKCS12, &pfx::Pkcs12Extractor], &pkcs12),
        Selection::Ambiguous(candidates) if candidates.len() == 2
    ));
    assert!(matches!(
        select(&[&JKS], &artifact("jks-private-key", "keystore.jks")),
        Selection::Unique(extractor) if extractor.slug() == "jks-private-key"
    ));
    assert!(matches!(
        select(&[&JKS], &artifact("jks-private-key", "keystore.jceks")),
        Selection::Unsupported(found) if found.reason.contains("JCEKS")
    ));
    assert!(matches!(
        select(&[&JKS], &artifact("putty", "key.ppk")),
        Selection::None
    ));
}

fn render_john(extractor: &dyn Extractor, artifact: &Artifact) -> Vec<String> {
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    extractor
        .extract(artifact)
        .unwrap()
        .iter()
        .map(|value| value.render(&john).unwrap())
        .collect()
}

#[test]
fn pkcs12_bundles_render_for_both_tools() {
    for (bundle, hash, digest) in [
        ("bundle-sha1.p12", "bundle-sha1.hash", "$pfxng$1$20$2048$8$"),
        ("bundle.p12", "bundle.hash", "$pfxng$256$32$2048$8$"),
    ] {
        let artifact = artifact("pkcs12", bundle);
        assert!(matches!(PKCS12.probe(&artifact), Probe::Yes(_)));
        assert_eq!(render(&PKCS12, &artifact), [expected("pkcs12", hash)]);
        let john = render_john(&PKCS12, &artifact);
        assert_eq!(john.len(), 1);
        assert!(john[0].starts_with(digest), "{}", john[0]);
    }
}

#[test]
fn pkcs12_modes_follow_the_mac_digest() {
    let sha1 = artifact("pkcs12", "bundle-sha1.p12");
    let sha256 = artifact("pkcs12", "bundle.p12");
    assert_eq!(
        modes(&PKCS12, &sha1),
        [Mode::Hashcat(24430), Mode::John("pfx")]
    );
    assert_eq!(
        modes(&PKCS12, &sha256),
        [Mode::Hashcat(24440), Mode::John("pfx")]
    );
}

#[test]
fn pfx_rejects_unrelated_and_truncated_inputs() {
    for name in ["empty.p12", "truncated.p12", "random.bin"] {
        let artifact = artifact("pkcs12", name);
        assert_eq!(PKCS12.probe(&artifact), Probe::No, "{name}");
        assert!(PKCS12.extract(&artifact).is_err(), "{name}");
    }
    let error = extract_error(&PKCS12, &artifact("pkcs12", "empty.p12"));
    assert!(matches!(
        error,
        ExtractError::Unsupported(_) | ExtractError::Invalid(_)
    ));
}

#[test]
fn pem_private_keys_render_the_modeled_parameters() {
    for (pem, hash) in [
        ("key-sha1.pem", "key-sha1.hash"),
        ("key-sha256.pem", "key-sha256.hash"),
    ] {
        let artifact = artifact("pem-private-key", pem);
        assert!(
            matches!(PEM.probe(&artifact), Probe::Yes(_)),
            "{pem}: {:?}",
            extract_error(&PEM, &artifact)
        );
        assert_eq!(
            render(&PEM, &artifact),
            [expected("pem-private-key", hash)],
            "{pem}"
        );
    }
    let sha1 = artifact("pem-private-key", "key-sha1.pem");
    let sha256 = artifact("pem-private-key", "key-sha256.pem");
    assert_eq!(
        modes(&PEM, &sha1),
        [Mode::Hashcat(24410), Mode::John("PEM")]
    );
    assert_eq!(modes(&PEM, &sha256), [Mode::Hashcat(24420)]);
}

#[test]
fn pem_extracts_3des_and_several_keys_for_both_tools() {
    for (pem, hash, count) in [
        ("key-des3-sha1.pem", "key-des3-sha1.hash", 1),
        ("multi.pem", "multi.hash", 2),
        ("mixed.pem", "mixed.hash", 3),
    ] {
        let artifact = artifact("pem-private-key", pem);
        let lines = render_john(&PEM, &artifact);
        assert_eq!(lines.len(), count, "{pem}");
        assert_eq!(lines.join("\n"), expected("pem-private-key", hash), "{pem}");
        assert_eq!(render(&PEM, &artifact), lines, "{pem}");
    }

    let truncated = artifact("pem-private-key", "truncated.pem");
    assert_eq!(PEM.probe(&truncated), Probe::No);
    assert!(matches!(
        extract_error(&PEM, &truncated),
        ExtractError::Invalid(_)
    ));
}

#[test]
fn pem_extractor_skips_plain_keys() {
    let plain = artifact("pem-private-key", "key-plain.pem");
    assert_eq!(PEM.probe(&plain), Probe::No);
    assert!(matches!(
        extract_error(&PEM, &plain),
        ExtractError::Unsupported(_)
    ));

    let empty = artifact("pem-private-key", "empty.pem");
    assert_eq!(PEM.probe(&empty), Probe::No);
    assert!(PEM.extract(&empty).is_err());
}

#[test]
fn jks_extracts_every_private_key_entry() {
    let single = artifact("jks-private-key", "keystore.jks");
    assert!(matches!(JKS.probe(&single), Probe::Yes(_)));
    assert_eq!(
        render(&JKS, &single),
        [expected("jks-private-key", "keystore.hash")]
    );
    assert_eq!(modes(&JKS, &single), [Mode::Hashcat(15500)]);

    let double = artifact("jks-private-key", "keystore-two.jks");
    assert_eq!(
        render(&JKS, &double),
        [
            expected("jks-private-key", "keystore-two-1.hash"),
            expected("jks-private-key", "keystore-two-2.hash"),
        ]
    );
}

#[test]
fn jks_reports_jceks_as_unsupported() {
    let jceks = artifact("jks-private-key", "keystore.jceks");
    assert!(matches!(JKS.probe(&jceks), Probe::Unsupported(_)));
    assert!(matches!(
        extract_error(&JKS, &jceks),
        ExtractError::Unsupported(_)
    ));
}

#[test]
fn jks_rejects_other_formats_and_truncated_stores() {
    let pem = artifact("pem-private-key", "key-sha1.pem");
    assert_eq!(JKS.probe(&pem), Probe::No);

    for name in ["empty.jks", "truncated.jks", "bad-header.jks"] {
        let artifact = artifact("jks-private-key", name);
        assert_eq!(JKS.probe(&artifact), Probe::No, "{name}");
        assert!(JKS.extract(&artifact).is_err(), "{name}");
    }
}

#[test]
fn sshng_extracts_new_and_legacy_keys() {
    let modern = artifact("sshng", "id_rsa");
    assert!(matches!(SSHNG.probe(&modern), Probe::Yes(_)));
    assert_eq!(render(&SSHNG, &modern), [expected("sshng", "id_rsa.hash")]);
    assert!(modes(&SSHNG, &modern).contains(&Mode::Hashcat(36800)));

    let legacy_rsa = artifact("sshng", "legacy-rsa.pem");
    assert_eq!(
        render(&SSHNG, &legacy_rsa),
        [expected("sshng", "legacy-rsa.hash")]
    );
    assert!(modes(&SSHNG, &legacy_rsa).contains(&Mode::Hashcat(22951)));

    let legacy_ec = artifact("sshng", "legacy-ec.pem");
    assert_eq!(
        render(&SSHNG, &legacy_ec),
        [expected("sshng", "legacy-ec.hash")]
    );
    assert!(modes(&SSHNG, &legacy_ec).contains(&Mode::Hashcat(22931)));

    let cbc = artifact("sshng", "aes256-cbc.key");
    let cbc_hashes: Vec<String> = SSHNG
        .extract(&cbc)
        .expect("extract")
        .iter()
        .map(|value| {
            value
                .render(&RenderOptions {
                    tool: Tool::John,
                    ..RenderOptions::default()
                })
                .unwrap()
        })
        .collect();
    assert_eq!(cbc_hashes, [expected("sshng", "aes256-cbc.hash")]);
    assert!(modes(&SSHNG, &cbc).contains(&Mode::John("SSH")));
}

#[test]
fn sshng_ignores_unencrypted_keys_and_rejects_bad_input() {
    let plain = artifact("sshng", "id_ed25519_plain");
    assert_eq!(SSHNG.probe(&plain), Probe::No);
    assert!(matches!(
        extract_error(&SSHNG, &plain),
        ExtractError::Unsupported(_)
    ));

    let empty = artifact("sshng", "empty.pem");
    assert_eq!(SSHNG.probe(&empty), Probe::No);
    assert!(SSHNG.extract(&empty).is_err());

    let truncated = artifact("sshng", "truncated.pem");
    assert_eq!(SSHNG.probe(&truncated), Probe::No);
    assert!(SSHNG.extract(&truncated).is_err());
}

#[test]
fn putty_extracts_the_private_blob_and_metadata() {
    let key = artifact("putty", "key.ppk");
    assert!(matches!(PUTTY.probe(&key), Probe::Yes(_)));
    let john = RenderOptions {
        tool: omniex::Tool::John,
        ..RenderOptions::default()
    };
    let rendered: Vec<String> = PUTTY
        .extract(&key)
        .unwrap()
        .iter()
        .map(|value| value.render(&john).unwrap())
        .collect();
    assert_eq!(rendered, [expected("putty", "putty.hash")]);
    assert_eq!(modes(&PUTTY, &key), [Mode::John("PuTTY")]);
}

#[test]
fn putty_ignores_unencrypted_keys() {
    let plain = artifact("putty", "plain.ppk");
    assert!(matches!(PUTTY.probe(&plain), Probe::Unsupported(_)));
    assert!(matches!(
        extract_error(&PUTTY, &plain),
        ExtractError::Unsupported(_)
    ));

    let empty = artifact("putty", "empty.ppk");
    assert_eq!(PUTTY.probe(&empty), Probe::No);
    assert!(PUTTY.extract(&empty).is_err());
}

#[test]
fn luks_v1_extracts_every_active_keyslot() {
    let volume = artifact("luks-v1", "volume.img");
    assert!(matches!(LUKS_V1.probe(&volume), Probe::Yes(_)));
    assert_eq!(
        render(*LUKS_V1, &volume),
        [
            expected("luks-v1", "slot1.hash"),
            expected("luks-v1", "slot2.hash"),
        ]
    );
    assert_eq!(modes(*LUKS_V1, &volume), [Mode::Hashcat(29521)]);
}

#[test]
fn luks_v1_rejects_other_versions_and_malformed_headers() {
    let v2 = artifact("luks-v2", "volume.img");
    assert_eq!(LUKS_V1.probe(&v2), Probe::No);
    assert!(matches!(
        extract_error(*LUKS_V1, &v2),
        ExtractError::Unsupported(_)
    ));

    for name in ["empty.img", "truncated.img", "random.bin"] {
        let artifact = artifact("luks-v1", name);
        let probe = LUKS_V1.probe(&artifact);
        if name == "truncated.img" {
            assert!(matches!(probe, Probe::Unsupported(_)), "{name}");
        } else {
            assert_eq!(probe, Probe::No, "{name}");
        }
        assert!(LUKS_V1.extract(&artifact).is_err(), "{name}");
    }
}

#[test]
fn luks_v2_extracts_every_keyslot() {
    let volume = artifact("luks-v2", "volume.img");
    assert!(matches!(LUKS_V2.probe(&volume), Probe::Yes(_)));
    assert_eq!(
        render(*LUKS_V2, &volume),
        [
            expected("luks-v2", "slot0.hash"),
            expected("luks-v2", "slot1.hash"),
        ]
    );
    assert_eq!(modes(*LUKS_V2, &volume), [Mode::Hashcat(34100)]);
}

#[test]
fn luks_v2_rejects_other_versions_and_malformed_headers() {
    let v1 = artifact("luks-v1", "volume.img");
    assert_eq!(LUKS_V2.probe(&v1), Probe::No);
    assert!(matches!(
        extract_error(*LUKS_V2, &v1),
        ExtractError::Unsupported(_)
    ));

    for name in ["empty.img", "truncated.img", "random.bin"] {
        let artifact = artifact("luks-v2", name);
        let probe = LUKS_V2.probe(&artifact);
        if name == "truncated.img" {
            assert!(matches!(probe, Probe::Unsupported(_)), "{name}");
        } else {
            assert_eq!(probe, Probe::No, "{name}");
        }
        assert!(LUKS_V2.extract(&artifact).is_err(), "{name}");
    }
}

#[test]
fn truecrypt_extracts_the_volume_header_without_autodetection() {
    let volume = artifact("truecrypt", "volume.img");
    assert!(!registered("truecrypt").exact());
    assert!(matches!(
        registered("truecrypt").probe(&volume),
        Probe::Maybe(_)
    ));
    assert_eq!(
        render(registered("truecrypt"), &volume),
        [expected("truecrypt", "volume.hash")]
    );
    assert!(matches!(
        select(&[registered("truecrypt"), registered("veracrypt")], &volume),
        Selection::Unconfirmed(candidates) if candidates.len() == 2
    ));

    for name in ["empty.img", "truncated.img"] {
        let artifact = artifact("truecrypt", name);
        assert_eq!(
            registered("truecrypt").probe(&artifact),
            Probe::No,
            "{name}"
        );
        assert!(
            registered("truecrypt").extract(&artifact).is_err(),
            "{name}"
        );
    }
}

#[test]
fn truecrypt_hash_function_narrows_hashcat_modes_and_enables_john() {
    let extract = |prf: Option<&str>| {
        let mut options = omniex::extract::ExtractOptions::new();
        if let Some(prf) = prf {
            options.set("prf", Some(prf.to_owned()));
        }
        let volume = artifact("truecrypt", "volume.img").with_options(options);
        registered("truecrypt")
            .extract(&volume)
            .map(|mut values| values.remove(0))
    };
    let john = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };

    let unknown = extract(None).unwrap();
    assert_eq!(
        unknown
            .modes()
            .iter()
            .filter(|mode| matches!(mode, Mode::Hashcat(_)))
            .count(),
        12
    );
    assert!(
        unknown.render(&john).is_err(),
        "John needs the hash function"
    );

    let (salt, data) = expected("truecrypt", "volume.hash")
        .strip_prefix("$truecrypt$")
        .and_then(|rest| rest.split_once('$'))
        .map(|(salt, data)| (salt.to_owned(), data.to_owned()))
        .unwrap();
    for (prf, hashcat, tag, formats) in [
        (
            "ripemd160",
            [29311, 29312, 29313],
            "truecrypt_RIPEMD_160",
            &["tc_ripemd160", "tc_aes_xts", "TrueCrypt-opencl"][..],
        ),
        (
            "sha512",
            [29321, 29322, 29323],
            "truecrypt_SHA_512",
            &["tc_sha512", "tc_aes_xts"],
        ),
        (
            "whirlpool",
            [29331, 29332, 29333],
            "truecrypt_WHIRLPOOL",
            &["tc_whirlpool", "tc_aes_xts"],
        ),
        (
            "ripemd160-boot",
            [29341, 29342, 29343],
            "truecrypt_RIPEMD_160_BOOT",
            &["tc_ripemd160boot"],
        ),
    ] {
        let value = extract(Some(prf)).unwrap();
        let mut modes = hashcat.map(Mode::Hashcat).to_vec();
        modes.extend(formats.iter().copied().map(Mode::John));
        assert_eq!(value.modes(), modes, "{prf}");
        assert_eq!(
            value.render(&john).unwrap(),
            format!("{tag}${salt}{data}"),
            "{prf}"
        );
        assert_eq!(
            value.render(&RenderOptions::default()).unwrap(),
            expected("truecrypt", "volume.hash")
        );
    }
    assert!(matches!(
        extract(Some("sha256")),
        Err(ExtractError::Unsupported(message)) if message.contains("sha256")
    ));
}

#[test]
fn veracrypt_extracts_the_volume_header_without_autodetection() {
    let volume = artifact("veracrypt", "volume.img");
    assert!(!registered("veracrypt").exact());
    assert!(matches!(
        registered("veracrypt").probe(&volume),
        Probe::Maybe(_)
    ));
    assert_eq!(
        render(registered("veracrypt"), &volume),
        [expected("veracrypt", "volume.hash")]
    );

    for name in ["empty.img", "truncated.img"] {
        let artifact = artifact("veracrypt", name);
        assert_eq!(
            registered("veracrypt").probe(&artifact),
            Probe::No,
            "{name}"
        );
        assert!(
            registered("veracrypt").extract(&artifact).is_err(),
            "{name}"
        );
    }
}

#[test]
fn diskcryptor_extracts_the_volume_header_without_autodetection() {
    let volume = artifact("diskcryptor", "volume.img");
    assert!(!registered("diskcryptor").exact());
    assert!(matches!(
        registered("diskcryptor").probe(&volume),
        Probe::Maybe(_)
    ));
    assert_eq!(
        render(registered("diskcryptor"), &volume),
        [expected("diskcryptor", "volume.hash")]
    );
    assert!(matches!(
        select(&[registered("diskcryptor")], &volume),
        Selection::Unconfirmed(candidates) if candidates.len() == 1
    ));

    for name in ["empty.img", "truncated.img"] {
        let artifact = artifact("diskcryptor", name);
        assert_eq!(
            registered("diskcryptor").probe(&artifact),
            Probe::No,
            "{name}"
        );
        assert!(
            registered("diskcryptor").extract(&artifact).is_err(),
            "{name}"
        );
    }
}

#[test]
fn truecrypt_and_veracrypt_read_hidden_and_system_headers_at_their_offsets() {
    let mut image = vec![0u8; 62 * 512 + 64 * 1024 + 512];
    for (index, byte) in image.iter_mut().enumerate() {
        *byte = (index % 251) as u8 + 1;
    }
    let header = |offset: usize| -> String {
        format!(
            "{}${}",
            hex::encode(&image[offset..offset + 64]),
            hex::encode(&image[offset + 64..offset + 512])
        )
    };
    let render = |extractor: &dyn Extractor, offset: Option<&str>| {
        let mut options = omniex::extract::ExtractOptions::new();
        if let Some(offset) = offset {
            options.set("offset", Some(offset.to_owned()));
        }
        let artifact = Artifact::from_bytes("volume.img", image.clone()).with_options(options);
        extractor
            .extract(&artifact)
            .map(|values| values[0].render(&RenderOptions::default()).unwrap())
    };
    for (extractor, tag) in [
        (registered("truecrypt") as &dyn Extractor, "$truecrypt$"),
        (registered("veracrypt") as &dyn Extractor, "$veracrypt$"),
    ] {
        for (name, offset) in [
            (None, 0),
            (Some("bootable"), 62 * 512),
            (Some("hidden"), 64 * 1024),
            (Some("bootable+hidden"), 62 * 512 + 64 * 1024),
            (Some("4096"), 4096),
        ] {
            assert_eq!(
                render(extractor, name).unwrap(),
                format!("{tag}{}", header(offset)),
                "{tag} {name:?}"
            );
        }
        assert!(render(extractor, Some("middle")).is_err());
        assert!(
            render(extractor, Some("999999999")).is_err(),
            "past the end"
        );
    }
}
