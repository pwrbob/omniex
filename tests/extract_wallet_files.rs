//! Wallet files as programs write them: several records in one file, damaged
//! records beside good ones, and files that only look like a wallet.

use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use omniex::extract::{self, Artifact, ExtractError, ExtractOptions, Probe, Selection};
use omniex::{Mode, RenderOptions, Tool};
use serde_json::{Value, json};

fn fixture(path: &str) -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/artifacts");
    std::fs::read(root.join(path)).unwrap()
}

fn json_fixture(path: &str) -> Value {
    serde_json::from_slice(&fixture(path)).unwrap()
}

fn text(data: impl Into<Vec<u8>>) -> Artifact {
    Artifact::from_bytes("wallet", data.into())
}

fn document(value: &Value) -> Artifact {
    text(value.to_string())
}

/// The hashes in the form of whichever tool has one, and the notes.
fn run(slug: &str, artifact: &Artifact) -> Result<(Vec<String>, Vec<String>), ExtractError> {
    let extractor = extract::by_slug(slug).unwrap();
    let hashes = extract::run(extractor, artifact)?
        .iter()
        .map(|value| {
            [Tool::Hashcat, Tool::John]
                .into_iter()
                .find_map(|tool| {
                    let options = RenderOptions {
                        tool,
                        ..RenderOptions::default()
                    };
                    value.render(&options).ok()
                })
                .unwrap()
        })
        .collect();
    Ok((hashes, artifact.take_skipped()))
}

fn hashes(slug: &str, artifact: &Artifact) -> Vec<String> {
    let (hashes, notes) = run(slug, artifact).unwrap();
    assert!(notes.is_empty(), "{slug}: {notes:?}");
    hashes
}

/// Asserts one hash and one note that has `reason`.
fn one_left_out(slug: &str, artifact: &Artifact, reason: &str) {
    assert!(
        matches!(probe(slug, artifact), Probe::Yes(_)),
        "{slug} is not recognized"
    );
    let _ = artifact.take_skipped();
    let (hashes, notes) = run(slug, artifact).unwrap();
    assert_eq!(hashes.len(), 1, "{slug}");
    assert_eq!(notes.len(), 1, "{slug}: {notes:?}");
    assert!(notes[0].contains(reason), "{slug}: {notes:?}");
}

fn error(slug: &str, artifact: &Artifact) -> String {
    run(slug, artifact).unwrap_err().to_string()
}

fn probe(slug: &str, artifact: &Artifact) -> Probe {
    extract::by_slug(slug).unwrap().probe(artifact)
}

fn modes(slug: &str, artifact: &Artifact) -> Vec<Mode> {
    extract::by_slug(slug).unwrap().extract(artifact).unwrap()[0].modes()
}

fn parsed_modes(slug: &str, hash: &str) -> Vec<Mode> {
    let descriptor = omniex::registry::by_slug(slug).unwrap();
    omniex::registry::parse(descriptor, hash, &omniex::ParseOptions::default())
        .unwrap()
        .modes()
}

fn john(mode: &Mode) -> bool {
    matches!(mode, Mode::John(_))
}

#[test]
fn a_record_that_cannot_be_used_does_not_hide_the_others() {
    let good = json!([
        "1",
        STANDARD.encode([1; 16]),
        [STANDARD.encode([2; 12]), STANDARD.encode([3; 72])]
    ]);
    let short = json!([
        "1",
        STANDARD.encode([1; 16]),
        [STANDARD.encode([2; 12]), STANDARD.encode([3; 90])]
    ]);
    one_left_out("stellar", &document(&json!([good, short])), "72 bytes");

    let tezos = json_fixture("tezos/wallet.json");
    let mut other = tezos.clone();
    other["pkh"] = json!("tz2eTjPtwYjdcBMStwVdEcwY2YE3th1bXyMR");
    one_left_out("tezos", &document(&json!([tezos, other])), "address type");

    let dogechain = json_fixture("dogechain/wallet.json");
    let mut other = dogechain.clone();
    other["salt"] = json!("AAAA");
    one_left_out("dogechain", &document(&json!([dogechain, other])), "salt");

    let second = json_fixture("blockchain-second/wallet.json");
    let mut other = second.clone();
    other["sharedKey"] = json!("none");
    one_left_out(
        "blockchain-second",
        &document(&json!([second, other])),
        "UUID",
    );

    let keplr = json_fixture("keplr/keyring.json");
    let mut other = keplr.clone();
    other["crypto"]["kdf"] = json!("pbkdf2");
    one_left_out("keplr", &document(&json!([keplr, other])), "KDF");

    let agile = json_fixture("onepassword-agile/encryptionKeys.js");
    let mut unsalted = agile["list"][0].clone();
    unsalted["data"] = json!(STANDARD.encode([7; 1056]));
    one_left_out(
        "onepassword-agile",
        &document(&json!({"list": [agile["list"][0], unsalted]})),
        "not a salted",
    );

    let mobile = json_fixture("onepassword-mobile/account.json");
    let mobile = mobile.pointer("/accounts/0").unwrap_or(&mobile).clone();
    let mut long = mobile.clone();
    long["email"] = json!("a".repeat(312));
    one_left_out(
        "onepassword-mobile",
        &document(&json!([mobile, long])),
        "too long",
    );
}

#[test]
fn deep_values_and_text_that_only_looks_like_json_do_not_stop_the_search() {
    let mut deep = json!("end");
    for _ in 0..40 {
        deep = json!({ "a": deep });
    }
    for path in [
        "stellar/local-storage.json",
        "tezos/wallet.json",
        "dogechain/wallet.json",
        "blockchain-second/wallet.json",
        "keplr/keyring.json",
    ] {
        let storage = json!({
            "wallet": json_fixture(path),
            "deep": deep,
            "label": "[old] savings",
            "note": "{not json",
        });
        let slug = path.split('/').next().unwrap();
        assert_eq!(hashes(slug, &document(&storage)).len(), 1, "{slug}");
    }
}

#[test]
fn a_very_long_tezos_address_is_refused_before_it_is_decoded() {
    let mut wallet = json_fixture("tezos/wallet.json");
    wallet["pkh"] = json!(format!("tz1{}", "z".repeat(400_000)));
    assert!(error("tezos", &document(&wallet)).contains("36 characters"));
}

#[test]
fn wallets_with_a_byte_order_mark_are_read() {
    for path in [
        "ethereum-scrypt/wallet.json",
        "metamask/vault.json",
        "electrum/wallet.json",
        "blockchain/wallet.json",
        "terra/wallet.json",
        "stellar/local-storage.json",
        "keplr/keyring.json",
    ] {
        let data = fixture(path);
        let slug = path.split('/').next().unwrap();
        let marked = text([b"\xef\xbb\xbf".to_vec(), data.clone()].concat());
        assert!(matches!(probe(slug, &marked), Probe::Yes(_)), "{slug}");
        assert_eq!(hashes(slug, &marked), hashes(slug, &text(data)), "{slug}");
    }
}

#[test]
fn every_ethereum_keystore_of_a_file_is_read() {
    let scrypt = json_fixture("ethereum-scrypt/wallet.json");
    let mut other = scrypt.clone();
    other["crypto"]["mac"] = json!("11".repeat(32));
    let pbkdf2 = json_fixture("ethereum-pbkdf2/wallet.json");
    let list = document(&json!([scrypt, other, pbkdf2]));
    assert_eq!(hashes("ethereum-scrypt", &list).len(), 2);
    assert_eq!(hashes("ethereum-pbkdf2", &list).len(), 1);
    assert!(matches!(probe("ethereum-scrypt", &list), Probe::Yes(_)));
}

#[test]
fn ethereum_keystores_may_write_numbers_as_text() {
    let mut scrypt = json_fixture("ethereum-scrypt/wallet.json");
    let plain = hashes("ethereum-scrypt", &document(&scrypt));
    for name in ["n", "r", "p"] {
        let number = scrypt["crypto"]["kdfparams"][name].to_string();
        scrypt["crypto"]["kdfparams"][name] = json!(number);
    }
    assert_eq!(hashes("ethereum-scrypt", &document(&scrypt)), plain);

    let mut pbkdf2 = json_fixture("ethereum-pbkdf2/wallet.json");
    let plain = hashes("ethereum-pbkdf2", &document(&pbkdf2));
    pbkdf2["crypto"]["kdf"] = json!("pbkdf2-sha256");
    assert_eq!(hashes("ethereum-pbkdf2", &document(&pbkdf2)), plain);
}

#[test]
fn keystores_of_other_chains_are_not_ethereum() {
    let mut wallet = json_fixture("ethereum-pbkdf2/wallet.json");
    wallet["version"] = json!(1);
    wallet["meta"] = json!("xchain-keystore");
    let artifact = document(&wallet);
    assert_eq!(probe("ethereum-pbkdf2", &artifact), Probe::No);
    assert!(error("ethereum-pbkdf2", &artifact).contains("version 1"));
}

#[test]
fn ethereum_modes_follow_the_limits_of_the_tools() {
    let wallet = |n: u32, salt: usize, ciphertext: usize| {
        let (salt, ciphertext) = ("0a".repeat(salt), "0b".repeat(ciphertext));
        let mac = "0c".repeat(32);
        parsed_modes(
            "ethereum-scrypt",
            &format!("$ethereum$s*{n}*8*1*{salt}*{ciphertext}*{mac}"),
        )
    };
    let ethereum = Mode::John("ethereum");
    assert_eq!(wallet(262_144, 32, 32), [Mode::Hashcat(15700), ethereum]);
    assert_eq!(wallet(512, 32, 32), [ethereum]);
    assert_eq!(wallet(262_144, 32, 48), [ethereum]);
    assert_eq!(wallet(262_144, 32, 65), []);
    assert_eq!(wallet(262_144, 16, 32), []);

    let wallet = |iterations: u32, salt: usize| {
        let (salt, block) = ("0a".repeat(salt), "0b".repeat(32));
        parsed_modes(
            "ethereum-pbkdf2",
            &format!("$ethereum$p*{iterations}*{salt}*{block}*{block}"),
        )
    };
    assert_eq!(wallet(999_999, 16), [Mode::Hashcat(15600), ethereum]);
    assert_eq!(wallet(1_000_000, 16), [ethereum]);
    assert_eq!(wallet(262_144, 20), [ethereum]);

    let wallet = |seed: usize| {
        let (seed, address, mac) = ("0a".repeat(seed), "0b".repeat(20), "0c".repeat(16));
        parsed_modes(
            "ethereum-presale",
            &format!("$ethereum$w*{seed}*{address}*{mac}"),
        )
    };
    let opencl = Mode::John("ethereum-presale-opencl");
    assert_eq!(wallet(624), [Mode::Hashcat(16300), ethereum, opencl]);
    assert_eq!(wallet(640), [ethereum, opencl]);
    assert_eq!(wallet(1024), [ethereum]);
}

#[test]
fn an_ethereum_keystore_is_not_keplr() {
    let mut wallet = json_fixture("ethereum-scrypt/wallet.json");
    wallet["crypto"]["kdfparams"]["n"] = json!(131_072);
    wallet["crypto"]["kdfparams"]["r"] = json!(8);
    wallet["crypto"]["kdfparams"]["p"] = json!(1);
    let artifact = document(&wallet);
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &artifact),
        Selection::Unique(extractor) if extractor.slug() == "ethereum-scrypt"
    ));
}

#[test]
fn blockchain_wallets_of_any_length_are_read() {
    let blob: Vec<u8> = (0..269).map(|index| (index * 7) as u8).collect();
    for data in [blob.clone(), STANDARD.encode(&blob).into_bytes()] {
        let artifact = text(data);
        assert_eq!(modes("blockchain", &artifact), [Mode::Hashcat(34700)]);
        let expected = format!("$blockchain$269${}", hex::encode(&blob));
        assert_eq!(hashes("blockchain", &artifact), [expected]);
    }
    let blocks = text(vec![0xf5; 288]);
    assert_eq!(
        modes("blockchain", &blocks),
        [
            Mode::Hashcat(12700),
            Mode::Hashcat(34700),
            Mode::John("Blockchain")
        ]
    );
}

#[test]
fn blockchain_payloads_over_the_limits_are_cut() {
    let long = text(vec![0xf5; 40_000]);
    assert_eq!(
        hashes("blockchain", &long),
        [format!("$blockchain$160${}", "f5".repeat(160))]
    );
    let mut wallet = json_fixture("blockchain/wallet.json");
    wallet["payload"] = json!(STANDARD.encode(vec![0xf5; 300_000]));
    assert_eq!(
        hashes("blockchain", &document(&wallet)),
        [format!("$blockchain$v2$5000$160${}", "f5".repeat(160))]
    );
}

#[test]
fn a_blockchain_wallet_is_found_in_the_object_of_the_service() {
    let wallet = json_fixture("blockchain/wallet.json");
    let outer = json!({"guid": "0b3d8b7a", "payload": wallet.to_string()});
    let artifact = document(&outer);
    assert!(matches!(probe("blockchain", &artifact), Probe::Yes(_)));
    assert_eq!(
        hashes("blockchain", &artifact),
        hashes("blockchain", &document(&wallet))
    );
}

fn electrum(xpub: &str) -> Value {
    json!({
        "seed_version": 59,
        "wallet_type": "standard",
        "use_encryption": true,
        "keystore": {
            "type": "bip32",
            "xprv": STANDARD.encode([0x11; 128]),
            "xpub": xpub,
        },
    })
}

#[test]
fn electrum_reads_the_layouts_of_new_versions() {
    let standard = electrum("xpub661MyMwAqRbc");
    let plain = hashes("electrum", &document(&standard));

    let mut multisig = standard.clone();
    multisig["x1"] = multisig["keystore"].take();
    multisig["keystore"] = json!(null);
    multisig["wallet_type"] = json!("2of2");
    assert_eq!(hashes("electrum", &document(&multisig)), plain);

    let patch = json!({"op": "replace", "path": "/seed_version", "value": 60});
    let appended = format!("{standard},\n{patch},\n{{\"op\":\"add\",\"pa");
    assert_eq!(hashes("electrum", &text(appended)), plain);

    let xprv = STANDARD.encode([0x22; 128]);
    let patch = json!({"op": "replace", "path": "/keystore/xprv", "value": xprv});
    let changed = hashes("electrum", &text(format!("{standard},\n{patch}")));
    assert_eq!(
        changed,
        [format!(
            "$electrum$2*{}*{}",
            "22".repeat(16),
            "22".repeat(16)
        )]
    );
    assert!(run("electrum", &text(format!("{standard} trailing"))).is_err());
}

#[test]
fn john_is_offered_only_the_electrum_keys_it_recognizes() {
    for (xpub, expected) in [
        ("xpub661", true),
        ("zpub6j", true),
        ("ypub6Q", false),
        ("Ypub6Q", false),
        ("Zpub6j", false),
    ] {
        let modes = modes("electrum", &document(&electrum(xpub)));
        assert!(modes.contains(&Mode::Hashcat(16600)), "{xpub}");
        assert_eq!(modes.iter().any(john), expected, "{xpub}");
    }
    assert!(error("electrum", &document(&electrum("tpub6j"))).contains("limits"));
}

#[test]
fn electrum_1_labels_do_not_count_as_keys() {
    let seed = STANDARD.encode([0x11; 64]);
    let wallet = format!(
        "{{'labels': {{'1abc': 'seed', 'seed': 'use_encryption'}}, 'contacts': ['seed_version'], \
         'use_encryption': True, 'seed_version': 4, 'seed': '{seed}'}}"
    );
    assert_eq!(
        hashes("electrum", &text(wallet)),
        [format!(
            "$electrum$1*{}*{}",
            "11".repeat(16),
            "11".repeat(16)
        )]
    );
}

#[test]
fn metamask_vaults_are_found_in_every_place() {
    let vault = json_fixture("metamask/vault.json");
    let expected = hashes("metamask", &document(&vault));
    let inner = match vault
        .pointer("/vault")
        .or_else(|| vault.pointer("/KeyringController/vault"))
    {
        Some(Value::String(text)) => serde_json::from_str(text).unwrap(),
        Some(vault) => vault.clone(),
        None => vault.clone(),
    };
    let mut other = inner.clone();
    other["salt"] = json!(STANDARD.encode([9; 32]));

    let two = json!({
        "old": {"vault": null},
        "a": {"KeyringController": {"vault": inner.to_string()}},
        "b": {"KeyringController": {"vault": other.to_string()}},
    });
    let found = hashes("metamask", &document(&two));
    assert_eq!(found.len(), 2);
    assert_eq!(found[0], expected[0]);

    let state = json!({"KeyringController": {"vault": inner.to_string()}}).to_string();
    let log = text(leveldb_log(&[(b"data", state.as_bytes())]));
    assert!(matches!(probe("metamask", &log), Probe::Yes(_)));
    assert_eq!(hashes("metamask", &log), expected);

    // A long value is written in parts, with a record header in the middle.
    let whole = leveldb_log(&[(b"data", state.as_bytes())]);
    let (first, last) = whole[7..].split_at(state.len() / 2);
    let mut parts = Vec::new();
    for (kind, part) in [(2, first), (4, last)] {
        parts.extend_from_slice(&[0; 4]);
        parts.extend_from_slice(&(part.len() as u16).to_le_bytes());
        parts.push(kind);
        parts.extend_from_slice(part);
    }
    assert_eq!(hashes("metamask", &text(parts)), expected);

    let copied = text(format!(
        "some text \\\"vault\\\":{} and more",
        json!(inner.to_string())
    ));
    assert_eq!(hashes("metamask", &copied), expected);
}

fn varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// A LevelDB write-ahead log with one short record for each entry.
fn leveldb_log(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut log = Vec::new();
    for (key, value) in entries {
        let mut batch = vec![0; 8];
        batch.extend_from_slice(&1u32.to_le_bytes());
        batch.push(1);
        varint(&mut batch, key.len());
        batch.extend_from_slice(key);
        varint(&mut batch, value.len());
        batch.extend_from_slice(value);
        log.extend_from_slice(&[0; 4]);
        log.extend_from_slice(&(batch.len() as u16).to_le_bytes());
        log.push(1);
        log.extend_from_slice(&batch);
    }
    log
}

#[test]
fn a_keplr_log_cut_in_a_record_keeps_the_stores_before_it() {
    let mut data = fixture("keplr/000003.log");
    let mut next = data.clone();
    next.truncate(next.len() - 10);
    data.extend(next);
    one_left_out("keplr", &text(data), "damaged LevelDB");
}

#[test]
fn a_deleted_keplr_store_does_not_hide_others() {
    let store = fixture("keplr/keyring.json");
    let log = leveldb_log(&[
        (b"keyring/key-store", b"{broken"),
        (b"keyring/key-multi-store", &store),
    ]);
    one_left_out("keplr", &text(log), "invalid JSON");
}

#[test]
fn hostile_leveldb_lengths_are_no_panic() {
    let mut table = fixture("keplr/wallet.ldb");
    let footer = table.len() - 48;
    table[footer..footer + 40].fill(0xff);
    table[footer + 9] = 1;
    table[footer + 19] = 1;
    table[footer + 29] = 1;
    table[footer + 39] = 1;
    assert!(run("keplr", &text(table)).is_err());
}

#[test]
fn terra_reads_lists_and_exported_text() {
    let wallet = json_fixture("terra/wallet.json");
    let expected = hashes("terra", &document(&wallet));
    let exported = text(STANDARD.encode(wallet.to_string()));
    assert_eq!(hashes("terra", &exported), expected);

    let key = wallet["encrypted_key"].as_str().unwrap();
    let mut other = wallet.clone();
    other["encrypted_key"] = json!(format!("00{}", &key[2..]));
    let list = document(&json!([wallet, other]));
    assert_eq!(hashes("terra", &list).len(), 2);
    let station = json!([
        {"name": "coins", "words": {}, "encrypted": {"330": key, "118": other["encrypted_key"]}},
        {"name": "seed", "encryptedSeed": format!("{}{}", &key[..64], STANDARD.encode([5; 144]))},
    ]);
    let artifact = document(&station);
    let (found, notes) = run("terra", &artifact).unwrap();
    assert_eq!(found.len(), 2);
    assert!(notes[0].contains("80 bytes"), "{notes:?}");

    let mut damaged = wallet.clone();
    damaged["encrypted_key"] = json!("00");
    one_left_out("terra", &document(&json!([wallet, damaged])), "too short");
}

#[test]
fn longer_dogechain_payloads_are_cut_to_what_hashcat_reads() {
    let mut wallet = json_fixture("dogechain/wallet.json");
    let expected = hashes("dogechain", &document(&wallet));
    let mut payload = STANDARD
        .decode(wallet["payload"].as_str().unwrap())
        .unwrap();
    payload.extend_from_slice(&[7; 112]);
    wallet["payload"] = json!(STANDARD.encode(payload));
    assert_eq!(hashes("dogechain", &document(&wallet)), expected);
}

fn sqlite_text(value: &str) -> Vec<u8> {
    let mut page = vec![0u8; 4096];
    page[..16].copy_from_slice(b"SQLite format 3\0");
    page[16..18].copy_from_slice(&4096u16.to_be_bytes());
    page[100] = 0x0d;
    page[103..105].copy_from_slice(&1u16.to_be_bytes());
    let mut kind = Vec::new();
    varint_be(&mut kind, 13 + value.len() * 2);
    let mut cell = Vec::new();
    varint_be(&mut cell, 1 + kind.len() + value.len());
    cell.push(1);
    cell.push(1 + kind.len() as u8);
    cell.extend(kind);
    cell.extend_from_slice(value.as_bytes());
    let offset = 4096 - cell.len();
    page[108..110].copy_from_slice(&(offset as u16).to_be_bytes());
    page[offset..].copy_from_slice(&cell);
    page
}

fn varint_be(out: &mut Vec<u8>, value: usize) {
    if value >= 0x80 {
        out.push((value >> 7) as u8 | 0x80);
    }
    out.push(value as u8 & 0x7f);
}

#[test]
fn an_encryption_key_of_another_program_is_no_bitshares_wallet() {
    let key = "0a".repeat(32);
    let settings = sqlite_text(&json!({"theme": "dark", "encryption_key": key}).to_string());
    assert_eq!(probe("bitshares-v2", &text(settings.clone())), Probe::No);
    assert!(run("bitshares-v2", &text(settings)).is_err());
    let wallet = json!({"public_name": "default", "encryption_key": key});
    let wallet = text(sqlite_text(&wallet.to_string()));
    assert!(matches!(probe("bitshares-v2", &wallet), Probe::Yes(_)));
}

#[test]
fn a_sha512_checksum_alone_is_no_bitshares_wallet() {
    let checksum = "0a".repeat(64);
    let release = document(&json!({"name": "app-1.2.zip", "checksum": checksum}));
    assert!(matches!(probe("bitshares", &release), Probe::Maybe(_)));
    let record = document(&json!({
        "type": "master_key_record_type",
        "data": {"encrypted_key": "00", "checksum": checksum},
    }));
    assert!(matches!(probe("bitshares", &record), Probe::Yes(_)));
}

fn cardano(entries: &[Vec<u8>], wallets: &[Vec<u8>]) -> Artifact {
    let array = |items: &[Vec<u8>]| [vec![0x80 | items.len() as u8], items.concat()].concat();
    text([vec![0x84, 0, 0], array(entries), array(wallets)].concat())
}

fn cardano_key(length: u8, fill: u8) -> Vec<u8> {
    [
        vec![0x82, 0x58, length],
        vec![fill; length.into()],
        vec![0x40],
    ]
    .concat()
}

#[test]
fn cardano_keeps_good_keys_and_the_root_key_of_a_wallet_set() {
    let artifact = cardano(&[cardano_key(128, 1), cardano_key(96, 2)], &[]);
    one_left_out("cardano-byron", &artifact, "96 bytes");

    let set = [vec![0x82], cardano_key(128, 3), vec![0x61, b'n']].concat();
    let artifact = cardano(&[cardano_key(128, 1)], &[set]);
    assert_eq!(hashes("cardano-byron", &artifact).len(), 2);
}

#[test]
fn deeply_nested_cbor_is_refused() {
    let artifact = text(vec![0x81; 100_000]);
    assert_eq!(probe("cardano-byron", &artifact), Probe::No);
    assert!(error("cardano-byron", &artifact).contains("nested"));
}

#[test]
fn armory_hashes_hold_what_john_expects() {
    let hash = "YXI6DKXVcrlt7I85ct/qzlUSXX1MCs+wbXVpJdtrw9RuXZpMowuOXmfqMiuFKj0/g/G2sQScLr6+\
                dsiNrh/OOlsDzP4T60QAAIAAAgAAAIZidMeJWIXezaAL+WpoA5nbs9eGf5syXhOnHYF65Ftmo4p+jw==";
    let descriptor = omniex::registry::by_slug("armory").unwrap();
    let parse =
        |text: &str| omniex::registry::parse(descriptor, text, &omniex::ParseOptions::default());
    let value = parse(hash).unwrap();
    let options = RenderOptions {
        tool: Tool::John,
        ..RenderOptions::default()
    };
    assert_eq!(value.render(&options).unwrap(), hash);
    let fields = value.describe();
    let field = |name: &str| {
        &fields
            .iter()
            .find(|field| field.field.name == name)
            .unwrap()
            .value
    };
    assert_eq!(field("memory"), "8388608");
    assert_eq!(field("iterations"), "2");
    for wrong in [
        "dRRVnUmUHXOTt9nk",
        &hash.replace("YXI6DKX", "YXI6DKY"),
        &hash[..152],
    ] {
        assert!(parse(wrong).is_err(), "{wrong}");
    }
}

#[test]
fn an_unfinished_armory_entry_does_not_hide_the_keys_before_it() {
    let mut data = fixture("armory/test.wallet");
    data.extend_from_slice(&[0; 101]);
    one_left_out("armory", &text(data.clone()), "101 bytes");
    let start = data.len() - 101;
    data[start] = 3;
    one_left_out("armory", &text(data), "type 3");
}

#[test]
fn bisq_and_multibit_wallets_are_told_apart() {
    for (path, slug, other) in [
        ("bisq/bisq.wallet", "bisq", "multibit-wallet"),
        ("multibit-wallet/wallet.wallet", "multibit-wallet", "bisq"),
    ] {
        let artifact = text(fixture(path));
        assert!(matches!(probe(slug, &artifact), Probe::Yes(_)));
        assert_eq!(probe(other, &artifact), Probe::No);
    }
}

/// `CMasterKey` as Bitcoin Core serializes it.
fn master_key(key: usize, rounds: u32) -> Vec<u8> {
    let mut out = vec![key as u8];
    out.extend((0..key).map(|index| index as u8 | 1));
    out.push(8);
    out.extend_from_slice(b"8 bytes!");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&rounds.to_le_bytes());
    out
}

fn u16_bytes(big: bool, value: usize) -> [u8; 2] {
    let value = value as u16;
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

/// A Berkeley DB btree with one leaf page for each record.
fn berkeley(big: bool, records: &[(&[u8], &[u8])]) -> Vec<u8> {
    const PAGE: usize = 512;
    let u32_bytes = |value: u32| {
        if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let mut data = vec![0; PAGE];
    data[12..16].copy_from_slice(&u32_bytes(0x0005_3162));
    data[20..24].copy_from_slice(&u32_bytes(PAGE as u32));
    for (key, value) in records {
        let mut page = vec![0; PAGE];
        page[20..22].copy_from_slice(&u16_bytes(big, 2));
        page[24..26].copy_from_slice(&[1, 5]);
        let mut offset = PAGE;
        for (index, item) in [key, value].into_iter().enumerate() {
            offset -= item.len() + 3;
            page[offset..offset + 2].copy_from_slice(&u16_bytes(big, item.len()));
            page[offset + 2] = 1;
            page[offset + 3..offset + 3 + item.len()].copy_from_slice(item);
            page[26 + index * 2..28 + index * 2].copy_from_slice(&u16_bytes(big, offset));
        }
        data.extend(page);
    }
    data
}

const MKEY: &[u8] = b"\x04mkey\x01\0\0\0";

#[test]
fn bitcoin_wallets_keep_the_good_master_key() {
    let good = master_key(48, 60_000);
    let cut = &good[..30];
    for big in [false, true] {
        let artifact = text(berkeley(big, &[(MKEY, cut), (MKEY, &good), (MKEY, &good)]));
        one_left_out("bitcoin-wallet", &artifact, "truncated");
    }
    let artifact = text(berkeley(false, &[(MKEY, cut)]));
    assert!(error("bitcoin-wallet", &artifact).contains("truncated"));
}

#[test]
fn bitcoin_wallets_without_a_password_are_named() {
    let artifact = text(berkeley(false, &[(b"\x0aminversion", &[0; 4])]));
    assert!(matches!(
        probe("bitcoin-wallet", &artifact),
        Probe::Unsupported(reason) if reason.contains("no encrypted master key")
    ));
    let other = text(berkeley(false, &[(b"\x05other", &[0; 4])]));
    assert_eq!(probe("bitcoin-wallet", &other), Probe::No);

    let plain = electrum("xpub6");
    for (name, value) in [
        ("/use_encryption", json!(false)),
        ("/keystore/type", json!("hardware")),
    ] {
        let mut wallet = plain.clone();
        *wallet.pointer_mut(name).unwrap() = value;
        assert!(matches!(
            probe("electrum", &document(&wallet)),
            Probe::Unsupported(_)
        ));
    }

    let mut wallet = fixture("multibit-wallet/wallet.wallet");
    let at = wallet
        .windows(2)
        .rposition(|pair| pair == [0x28, 2])
        .unwrap();
    wallet[at + 1] = 1;
    assert!(matches!(
        probe("multibit-wallet", &text(wallet)),
        Probe::Unsupported(reason) if reason.contains("not encrypted")
    ));
}

#[test]
fn large_wallets_are_still_named() {
    let good = master_key(48, 60_000);
    let filler = vec![(b"\x05other".as_slice(), [1; 4].as_slice()); 6000];
    let mut records = vec![(MKEY, good.as_slice())];
    records.extend(&filler);
    let detected = extract::select(extract::EXTRACTORS, &text(berkeley(false, &records)));
    assert!(matches!(
        detected,
        Selection::Unique(extractor) if extractor.slug() == "bitcoin-wallet"
    ));

    let mut wallet = json_fixture("metamask/vault.json");
    wallet["KeyringController"] = json!({"filler": "x".repeat(3 << 20)});
    let detected = extract::select(extract::EXTRACTORS, &document(&wallet));
    assert!(matches!(
        detected,
        Selection::Unconfirmed(candidates)
            if candidates.iter().any(|candidate| candidate.extractor.slug() == "metamask")
    ));
}

#[test]
fn a_page_of_cells_for_one_record_is_read_once() {
    const PAGE: usize = 65536;
    let types = 33_000;
    let mut data = vec![0; 2 * PAGE];
    data[..16].copy_from_slice(b"SQLite format 3\0");
    data[16..18].copy_from_slice(&1u16.to_be_bytes());
    let page = &mut data[PAGE..];
    page[0] = 0x0d;
    page[3..5].copy_from_slice(&16_000u16.to_be_bytes());
    let mut cell = Vec::new();
    for value in [types + 3, 1, types + 3] {
        cell.extend_from_slice(&[
            (value >> 14) as u8 | 0x80,
            (value >> 7) as u8 | 0x80,
            value as u8 & 0x7f,
        ]);
    }
    let start = PAGE - cell.len() - types;
    page[start..start + cell.len()].copy_from_slice(&cell);
    for index in 0..16_000 {
        page[8 + index * 2..10 + index * 2].copy_from_slice(&(start as u16).to_be_bytes());
    }
    let start = Instant::now();
    assert_eq!(probe("bitcoin-wallet", &text(data)), Probe::No);
    assert!(start.elapsed() < GENEROUS, "{:?}", start.elapsed());
}

/// Far more than a debug build needs, and far less than it took before.
const GENEROUS: Duration = Duration::from_secs(5);

/// A table leaf with rows of two blobs, as descriptor wallets have.
fn sqlite_rows(rows: &[(&[u8], &[u8])]) -> Vec<u8> {
    const PAGE: usize = 4096;
    let mut data = vec![0; 2 * PAGE];
    data[..16].copy_from_slice(b"SQLite format 3\0");
    data[16..18].copy_from_slice(&(PAGE as u16).to_be_bytes());
    let page = &mut data[PAGE..];
    page[0] = 0x0d;
    page[3..5].copy_from_slice(&(rows.len() as u16).to_be_bytes());
    let mut offset = PAGE;
    for (index, (key, value)) in rows.iter().enumerate() {
        let mut header = Vec::new();
        for blob in [key, value] {
            varint_be(&mut header, 12 + blob.len() * 2);
        }
        let mut cell = Vec::new();
        varint_be(&mut cell, 1 + header.len() + key.len() + value.len());
        cell.push(index as u8 + 1);
        cell.push(1 + header.len() as u8);
        cell.extend(header);
        cell.extend_from_slice(key);
        cell.extend_from_slice(value);
        offset -= cell.len();
        page[offset..offset + cell.len()].copy_from_slice(&cell);
        page[8 + index * 2..10 + index * 2].copy_from_slice(&(offset as u16).to_be_bytes());
    }
    data
}

#[test]
fn sqlite_master_keys_that_cannot_be_used_are_reported() {
    let good = master_key(48, 60_000);
    let mut other = good.clone();
    other[58] = 7;
    let alone = text(sqlite_rows(&[(MKEY, &other)]));
    assert!(error("bitcoin-wallet", &alone).contains("derivation method"));
    let both = text(sqlite_rows(&[(MKEY, &other), (MKEY, &good)]));
    one_left_out("bitcoin-wallet", &both, "derivation method");
}

#[test]
fn large_electrum_files_warn_about_john() {
    let file = |ciphertext: usize| {
        let mut blob = b"BIE1".to_vec();
        blob.extend_from_slice(&[2; 33]);
        blob.extend(vec![7; ciphertext + 32]);
        text(STANDARD.encode(blob))
    };
    let (_, notes) = run("electrum", &file(20_000)).unwrap();
    assert!(notes[0].contains("John"), "{notes:?}");
    hashes("electrum", &file(1024));
}

#[test]
fn bitcoin_rounds_over_six_digits_are_left_to_john() {
    let artifact = |rounds| text(berkeley(false, &[(MKEY, &master_key(48, rounds))]));
    assert_eq!(
        modes("bitcoin-wallet", &artifact(999_999)),
        [Mode::Hashcat(11300), Mode::John("Bitcoin")]
    );
    assert_eq!(
        modes("bitcoin-wallet", &artifact(1_200_000)),
        [Mode::John("Bitcoin")]
    );
}

#[test]
fn wif_keys_are_offered_to_the_modes_of_their_kind() {
    let compressed = text("KxhashcatxhXkULNJYF8Fu46G28SJrC7x2qwFtRuf38kVjkWxHg3");
    assert_eq!(
        modes("bitcoin-wif", &compressed),
        [Mode::Hashcat(28501), Mode::Hashcat(30901)]
    );
    let uncompressed = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
    let repeated = text(format!("{uncompressed} {uncompressed}\n{uncompressed}"));
    assert_eq!(
        modes("bitcoin-wif", &repeated),
        [Mode::Hashcat(28502), Mode::Hashcat(30902)]
    );
    assert_eq!(
        hashes("bitcoin-wif", &repeated),
        ["1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S"]
    );
}

#[test]
fn openssl_payloads_with_trailing_text_are_damaged_not_unknown() {
    let mut data = fixture("openssl-enc/secret-b64.enc");
    data.extend_from_slice(b"-- end --\n");
    let mut set = ExtractOptions::new();
    assert!(set.set("cipher", Some("aes-256".to_owned())));
    assert!(set.set("digest", Some("sha256".to_owned())));
    let artifact = text(data).with_options(set);
    assert!(matches!(probe("openssl-enc", &artifact), Probe::Yes(_)));
    let message = error("openssl-enc", &artifact);
    assert!(message.contains("other data follows"), "{message}");
}

#[test]
fn a_multibit_key_is_the_only_confident_match() {
    let key = text(fixture("multibit/classic.key"));
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &key),
        Selection::Unique(extractor) if extractor.slug() == "multibit"
    ));
    let openssl = text(fixture("openssl-enc/secret-b64.enc"));
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &openssl),
        Selection::Unconfirmed(_)
    ));
}
