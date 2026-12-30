//! Lines are offered only to the tools that load them, and parsers refuse
//! what no tool loads. The limits come from the hashcat modules and from
//! John's `valid()` functions.

use omniex::extract::{self, Artifact};
use omniex::{HashValue, Mode, ParseOptions, Render, RenderOptions, Tool, registry};

fn parse(slug: &str, line: &str) -> Result<Box<dyn HashValue>, String> {
    let descriptor = registry::by_slug(slug).unwrap_or_else(|| panic!("{slug} is registered"));
    (descriptor.parse)(line, &ParseOptions::default()).map_err(|error| error.to_string())
}

fn modes(slug: &str, line: &str) -> Vec<Mode> {
    parse(slug, line)
        .unwrap_or_else(|error| panic!("{slug} {line}: {error}"))
        .modes()
}

fn hashcat(slug: &str, line: &str) -> Vec<u32> {
    modes(slug, line)
        .into_iter()
        .filter_map(|mode| match mode {
            Mode::Hashcat(mode) => Some(mode),
            Mode::John(_) => None,
        })
        .collect()
}

fn john(slug: &str, line: &str) -> Vec<&'static str> {
    modes(slug, line)
        .into_iter()
        .filter_map(|mode| match mode {
            Mode::John(format) => Some(format),
            Mode::Hashcat(_) => None,
        })
        .collect()
}

fn render(slug: &str, line: &str, tool: Tool) -> String {
    parse(slug, line)
        .unwrap()
        .render(&RenderOptions {
            tool,
            ..RenderOptions::default()
        })
        .unwrap()
}

#[test]
fn an_unchecked_body_is_not_a_hash() {
    for (slug, line) in [
        ("mssql-2025", "0x0300"),
        ("mssql-2025", "0x03001122334455"),
        ("blockchain-second", "YnM6aGVsbG8="),
        ("redhat-389ds", "{PBKDF2_SHA256}AAAIAA=="),
        ("sap-codvn-h", "{x-issha, 1024}AAAA"),
        (
            "sap-codvn-h",
            "{x-nope, 1024}hmiyJ2a/Z+HRpjQ37Osz+rYax9UxMjM0NTY3ODkwYWJjZGVm",
        ),
        ("pkzip", "$pkzip2$1*2*3$/pkzip2$"),
        (
            "pkzip",
            "$pkzip2$1*1*2*0*2*2*eda7a8de*0*28*8*2*eda7*5096*a9*$/pkzip2$",
        ),
        (
            "pkzip",
            "$pkzip2$1*1*2*0*1*2*eda7a8de*0*28*c*1*eda7*5096*a9*$/pkzip2$",
        ),
        ("windows-hello", "$WINHELLO$*anything*1*00*00*00*00*00*00"),
        (
            "dpapi",
            "$DPAPImk$2*3*S-1-5-21-2*aes256*sha512*12900*79f7ca399f2626e21aad108c3922af7c*4*0001",
        ),
        (
            "dpapi",
            "$DPAPImk$3*3*S-1-5-21-2*aes256*sha512*12900*79f7ca399f2626e21aad108c3922af7c*4*0001",
        ),
    ] {
        assert!(parse(slug, line).is_err(), "{slug} {line}");
    }
    let header = b"#define SSL3_VERSION 0x0300\n#define TLS1_VERSION 0x0301\n".to_vec();
    let artifact = Artifact::from_bytes("ssl.h", header);
    let extractor = extract::by_slug("mssql-2025").unwrap();
    assert!(extractor.extract(&artifact).is_err());
}

#[test]
fn mssql_2025_and_389ds_name_their_fields() {
    let line = format!("0x0300{}{}", "0A".repeat(4), "0B".repeat(64));
    let value = parse("mssql-2025", &line).unwrap();
    let fields: Vec<_> = value
        .describe()
        .iter()
        .map(|entry| entry.field.name)
        .collect();
    assert_eq!(fields, ["salt", "digest"]);
    assert_eq!(render("mssql-2025", &line, Tool::Hashcat), line);
}

#[test]
fn sap_codvn_h_salt_limits_differ() {
    use base64::Engine;
    let line = |scheme: &str, iterations: u32, digest: usize, salt: usize| {
        let payload = base64::engine::general_purpose::STANDARD.encode(vec![7; digest + salt]);
        format!("{{x-{scheme}, {iterations}}}{payload}")
    };
    assert_eq!(
        hashcat("sap-codvn-h", &line("issha", 1024, 20, 16)),
        [40023]
    );
    assert!(hashcat("sap-codvn-h", &line("issha", 1024, 20, 17)).is_empty());
    assert!(hashcat("sap-codvn-h", &line("issha", 1_000_000, 20, 16)).is_empty());
    assert!(hashcat("sap-codvn-h", &line("isSHA256", 1024, 32, 3)).is_empty());
    assert_eq!(
        john("sap-codvn-h", &line("isSHA256", 1024, 32, 3)),
        ["saph"]
    );
    assert_eq!(
        hashcat("sap-codvn-h", &line("isSHA512", 1024, 64, 33)),
        [40078]
    );
    assert!(john("sap-codvn-h", &line("isSHA512", 1024, 64, 33)).is_empty());
}

#[test]
fn john_formats_follow_the_value() {
    assert_eq!(john("snefru", &"0".repeat(32)), ["Snefru-128"]);
    assert_eq!(john("snefru", &"0".repeat(64)), ["Snefru-256"]);
    let mobile = format!("$telegram$0*{}*{}", "11".repeat(32), "22".repeat(16));
    assert!(john("telegram", &mobile).is_empty());
}

#[test]
fn mysql_sha1_leaves_out_the_star_for_hashcat() {
    let line = "*5AD8F88516BD021DD43F171E2C785C69F8E54ADB";
    assert_eq!(hashcat("mysql-sha1", line), [300]);
    assert_eq!(
        render("mysql-sha1", line, Tool::Hashcat),
        line[1..].to_lowercase()
    );
    assert_eq!(render("mysql-sha1", line, Tool::John), line);
    assert_eq!(render("mysql-sha1", &line[1..], Tool::John), line);
}

#[test]
fn netntlmv2_for_hashcat_needs_ascii_names_and_a_short_blob() {
    let line = |user: &str, domain: &str, blob: usize| {
        format!(
            "{user}::{domain}:{}:{}:{}",
            "11".repeat(8),
            "22".repeat(16),
            "33".repeat(blob)
        )
    };
    assert_eq!(
        hashcat("netntlmv2", &line("ADMIN", "CORP", 512)),
        [5600, 27100]
    );
    for (user, domain) in [("Müller", "CORP"), ("ADMIN", "BÜRO")] {
        let line = line(user, domain, 100);
        assert!(hashcat("netntlmv2", &line).is_empty(), "{line}");
        assert!(john("netntlmv2", &line).contains(&"netntlmv2"), "{line}");
    }
    let lmv2 = render("netntlmv2", &line("Müllerß", "x", 8), Tool::John);
    assert!(lmv2.starts_with("$NETLMv2$MÜLLERßx$"), "{lmv2}");

    // `ɐ` takes two bytes and its upper case three, over John's 105 in all.
    let growing = line(&"ɐ".repeat(30), &"d".repeat(45), 100);
    assert!(john("netntlmv2", &growing).is_empty());

    let long = omniex::types::NetNtlmV2 {
        username: "ADMIN".to_owned(),
        domain: "CORP".to_owned(),
        challenge: [1; 8],
        nt_proof: [2; 16],
        blob: vec![3; 513],
    };
    assert!(omniex::ModeCompat::modes(&long).is_empty());
}

#[test]
fn netntlmv1_names_over_hashcats_limits_are_left_to_john() {
    let line = |user: usize, domain: usize| {
        format!(
            "{}::{}:{}:{}:{}",
            "u".repeat(user),
            "d".repeat(domain),
            "11".repeat(24),
            "22".repeat(24),
            "33".repeat(8)
        )
    };
    assert_eq!(hashcat("netntlmv1", &line(60, 45)), [5500, 27000]);
    for (user, domain) in [(61, 4), (4, 46)] {
        assert!(hashcat("netntlmv1", &line(user, domain)).is_empty());
        assert!(john("netntlmv1", &line(user, domain)).contains(&"netntlm"));
    }
}

#[test]
fn pop3_apop_challenges_need_hashcats_limits() {
    let value = |challenge: String| {
        omniex::ModeCompat::modes(&omniex::types::Pop3Apop {
            challenge,
            digest: [0; 16],
        })
    };
    assert_eq!(value("<1@x>".repeat(25)), [Mode::Hashcat(37601)]);
    assert!(value("<1@x>".repeat(26)).is_empty());
    assert!(value("<1896.$97170952@mail.example.com>".to_owned()).is_empty());
}

#[test]
fn john_does_not_get_text_with_its_separator() {
    let sip = |realm: &str, nonce: &str| {
        format!(
            "$sip$*10.0.0.1*10.0.0.2*user*{realm}*REGISTER*sip*example**{nonce}****MD5*{}",
            "1".repeat(32)
        )
    };
    assert_eq!(john("sip-digest", &sip("asterisk", "1234")), ["SIP"]);
    for line in [sip("10.0.0.2:5060", "1234"), sip("asterisk", "12:34")] {
        assert!(john("sip-digest", &line).is_empty(), "{line}");
        assert_eq!(hashcat("sip-digest", &line), [11400], "{line}");
    }

    let radius = |secret: &str| {
        omniex::ModeCompat::modes(&omniex::types::Radius {
            version: 1,
            kind: 0,
            secret: secret.to_owned(),
            digest: [0; 16],
            data: [0; 16],
        })
    };
    assert_eq!(radius("secret").len(), 1);
    assert!(radius("sec:ret").is_empty());

    let zip = |name: &str| {
        omniex::ModeCompat::modes(&omniex::types::Securezip {
            key_bits: 256,
            iv: vec![0; 16],
            random_data: vec![0; 144],
            file_name: name.to_owned(),
        })
    };
    let putty = |comment: &str| {
        omniex::ModeCompat::modes(&omniex::types::Putty {
            is_mac: 1,
            mac: [0; 20],
            public_key: vec![0; 32],
            private_key: vec![0; 32],
            algorithm: Some("ssh-rsa".to_owned()),
            encryption: Some("aes256-cbc".to_owned()),
            comment: Some(comment.to_owned()),
        })
    };
    assert_eq!(putty("me@host laptop"), [Mode::John("PuTTY")]);
    assert!(putty("me@host: laptop").is_empty());

    let clipperz = |username: &str| {
        omniex::ModeCompat::modes(&omniex::types::Clipperz {
            verifier: [0; 33],
            salt: "salt".to_owned(),
            username: username.to_owned(),
        })
    };
    assert_eq!(clipperz("alice"), [Mode::John("Clipperz")]);
    assert!(clipperz("alice:home").is_empty());

    assert_eq!(zip("a.txt").len(), 2);
    assert_eq!(zip("a:b.txt"), [Mode::Hashcat(23003)]);
}

#[test]
fn macos_pbkdf2_takes_the_full_entropy_and_limits_hashcat() {
    let line = |iterations: u32, digest: usize| {
        format!(
            "$ml${iterations}${}${}",
            "11".repeat(32),
            "22".repeat(digest)
        )
    };
    for digest in [64, 128] {
        let modes = modes("macos-pbkdf2-sha512", &line(37_313, digest));
        assert_eq!(
            modes,
            [Mode::Hashcat(40018), Mode::John("PBKDF2-HMAC-SHA512")]
        );
    }
    assert!(hashcat("macos-pbkdf2-sha512", &line(1_000_000, 64)).is_empty());
    assert!(parse("macos-pbkdf2-sha512", &line(1, 65)).is_err());
}

#[test]
fn sheet_protection_needs_hashcats_spin_count() {
    let line = |spins: u32| {
        format!(
            "$office$2016$0${spins}$AAAAAAAAAAAAAAAAAAAAAA==${}==",
            "A".repeat(86)
        )
    };
    assert_eq!(
        hashcat("office2016-sheetprotection", &line(100_000)),
        [25300]
    );
    assert!(hashcat("office2016-sheetprotection", &line(50_000)).is_empty());
}

#[test]
fn dpapi_sizes_select_the_tools() {
    let line = |version: u8, digits: usize| {
        format!(
            "$DPAPImk${version}*1*S-1-5-21-2*des3*sha1*12900*{}*{digits}*{}",
            "1".repeat(32),
            "2".repeat(digits)
        )
    };
    assert_eq!(hashcat("dpapi", &line(1, 208)), [15300]);
    assert_eq!(hashcat("dpapi", &line(2, 288)), [15900]);
    assert!(hashcat("dpapi", &line(1, 224)).is_empty());
    assert_eq!(john("dpapi", &line(1, 224)), ["DPAPImk"]);
}

#[test]
fn netntlmv2_splits_a_domain_in_front_of_the_user() {
    let response = "1122334455667788:6F64C5C1E35F68DD80388C0F00F34406:F0F3FF27037AA69F";
    assert_eq!(
        render(
            "netntlmv2",
            &format!("FOODOM\\Administrator:::{response}"),
            Tool::John
        ),
        "$NETLMv2$ADMINISTRATORFOODOM$1122334455667788$6f64c5c1e35f68dd80388c0f00f34406$f0f3ff27037aa69f"
    );
    let sent = omniex::types::NetNtlmV2 {
        username: "EXAMPLE\\alice".to_owned(),
        domain: String::new(),
        challenge: [1; 8],
        nt_proof: [2; 16],
        blob: vec![3; 40],
    };
    let line = sent
        .render(&RenderOptions {
            tool: Tool::John,
            ..RenderOptions::default()
        })
        .unwrap();
    assert!(line.starts_with("$NETNTLMv2$EXAMPLE\\ALICE$"), "{line}");
}

#[test]
fn loose_types_do_not_claim_the_lines_of_others() {
    for (slug, line) in [
        ("dcc2", "$DCC2$10240#user#99914b932bd37a50b983c5e7c90ae93b"),
        ("dcc", "M$user#64cd29e36a8431a2b111378564a10631"),
        ("mysql-sha1", "*5AD8F88516BD021DD43F171E2C785C69F8E54ADB"),
        (
            "hmailserver",
            "8fe7ca27a17adc337cd892b1d959b4e487b8f0ef09e32214f44fb1b07e461c532e9ec3",
        ),
    ] {
        let found: Vec<_> = registry::identify(line, &ParseOptions::default())
            .iter()
            .map(|found| found.descriptor.slug)
            .collect();
        assert_eq!(found, [slug]);
    }
    assert!(parse("racf-passphrase", "HASHCAT*0BB703A2").is_err());
    assert!(parse("racf-passphrase", "HASHCAT99*0BB703A26E8B0BC7C4").is_err());
    assert!(parse("lotus85", &"0".repeat(64)).is_err());
}

#[test]
fn argon2_variants_and_ike_payloads_limit_the_modes() {
    let argon2 = |variant: &str| {
        format!(
            "${variant}$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU"
        )
    };
    assert_eq!(hashcat("argon2", &argon2("argon2id")), [34000, 70000]);
    assert_eq!(hashcat("argon2", &argon2("argon2i")), [34000]);

    let ike = |sa: usize| omniex::types::IkePsk {
        g_xr: vec![1; 128],
        g_xi: vec![1; 128],
        cky_r: vec![1; 8],
        cky_i: vec![1; 8],
        sai_b: vec![1; sa],
        idir_b: vec![1; 8],
        ni_b: vec![1; 20],
        nr_b: vec![1; 20],
        hash_r: vec![1; 20],
        nortel: false,
    };
    assert_eq!(omniex::ModeCompat::modes(&ike(1100)), [Mode::John("IKE")]);
    assert!(omniex::ModeCompat::modes(&ike(2500)).is_empty());
}

#[test]
fn apple_types_check_their_fields_and_hashcats_iterations() {
    let iwork = |iterations: u32, file: u8, salt: usize| {
        format!(
            "$iwork$1${file}$1${iterations}${}${}${}",
            "1".repeat(salt * 2),
            "2".repeat(32),
            "3".repeat(128)
        )
    };
    assert_eq!(hashcat("iwork", &iwork(100_000, 2, 16)), [23300]);
    for iterations in [999, 1_000_000] {
        assert!(hashcat("iwork", &iwork(iterations, 2, 16)).is_empty());
        assert_eq!(john("iwork", &iwork(iterations, 2, 16)), ["iwork"]);
    }
    for (file, salt) in [(2, 20), (2, 8), (1, 16), (3, 16)] {
        assert!(parse("iwork", &iwork(1000, file, salt)).is_err());
    }

    let keychain = |salt: usize, data: usize| {
        format!(
            "$keychain$*{}*{}*{}",
            "1".repeat(salt * 2),
            "2".repeat(16),
            "3".repeat(data * 2)
        )
    };
    assert_eq!(hashcat("apple-keychain", &keychain(20, 48)), [23100]);
    assert!(parse("apple-keychain", &keychain(19, 48)).is_err());
    assert!(parse("apple-keychain", &keychain(20, 47)).is_err());

    let notes =
        |iterations: u32, salt: &str| format!("$ASN$*1*{iterations}*{salt}*{}", "3".repeat(48));
    assert_eq!(
        hashcat("apple-secure-notes", &notes(20_000, &"1".repeat(32))),
        [16200]
    );
    assert!(hashcat("apple-secure-notes", &notes(1_000_000, &"1".repeat(32))).is_empty());
    assert!(parse("apple-secure-notes", &notes(20_000, "any text")).is_err());

    let iphone = |iterations: u32| {
        format!(
            "$uido${}${}${iterations}${}",
            "1".repeat(32),
            "2".repeat(40),
            "3".repeat(80)
        )
    };
    assert_eq!(hashcat("iphone-passcode", &iphone(9_999_999)), [26500]);
    assert!(hashcat("iphone-passcode", &iphone(10_000_000)).is_empty());
}

#[test]
fn office_parameters_select_the_tools() {
    let line = |year: u32, spins: u32, key: u32, salt: usize| {
        format!(
            "$office$*{year}*{spins}*{key}*{salt}*{}*{}*{}",
            "1".repeat(salt * 2),
            "2".repeat(32),
            "3".repeat(if year == 2007 { 40 } else { 64 })
        )
    };
    assert_eq!(hashcat("office", &line(2007, 20, 128, 16)), [9400]);
    assert_eq!(hashcat("office", &line(2010, 100_000, 128, 16)), [9500]);
    assert_eq!(hashcat("office", &line(2013, 100_000, 256, 16)), [9600]);
    for line in [
        line(2013, 50_000, 256, 16),
        line(2013, 100_000, 128, 16),
        line(2010, 100_000, 256, 16),
    ] {
        assert!(hashcat("office", &line).is_empty(), "{line}");
        assert_eq!(john("office", &line), ["Office"], "{line}");
    }
    assert!(parse("office", &line(2013, 100_000, 192, 16)).is_err());
    assert!(parse("office", &line(2013, 100_000, 256, 20)).is_err());
    let aes_192 = omniex::types::Office {
        year: 2013,
        spin_count: 100_000,
        key_size: 192,
        salt_size: 16,
        salt: vec![1; 16],
        verifier: vec![2; 16],
        verifier_hash: vec![3; 32],
    };
    assert!(omniex::ModeCompat::modes(&aes_192).is_empty());
}

#[test]
fn jwt_tokens_are_johns_hmac_messages() {
    let token = |payload: usize, signature: usize| {
        format!(
            "{}.{}.{}",
            "e".repeat(20),
            "A".repeat(payload),
            "A".repeat(signature)
        )
    };
    // 32, 48 and 64 bytes of signature.
    assert_eq!(john("jwt", &token(700, 43)), ["HMAC-SHA256"]);
    assert_eq!(john("jwt", &token(200, 64)), ["HMAC-SHA384"]);
    assert_eq!(john("jwt", &token(200, 86)), ["HMAC-SHA512"]);
    assert!(john("jwt", &token(300, 86)).is_empty());
    assert_eq!(hashcat("jwt", &token(300, 86)), [16500]);
}

#[test]
fn oldoffice_reads_a_key_behind_the_second_block() {
    let line = format!(
        "$oldoffice$3*{}*{}*{}*{}:b8f63619ca",
        "1".repeat(32),
        "2".repeat(32),
        "3".repeat(40),
        "4".repeat(64)
    );
    assert_eq!(render("oldoffice", &line, Tool::Hashcat), line);
}

#[test]
fn one_type_converts_between_the_tools() {
    let digest = "64cd29e36a8431a2b111378564a10631";
    let session = "0a".repeat(60);
    let sha1 = "0b".repeat(20);
    let screenos = "nKjiFErqK7TPcZdFZsZMNWPtw4Pv8n";
    for (slug, hashcat, john) in [
        ("dcc", format!("{digest}:user"), format!("user:{digest}")),
        (
            "rakp",
            format!("{session}:{sha1}"),
            format!("$rakp${session}${sha1}"),
        ),
        (
            "rakp",
            format!("{digest}:{session}"),
            format!("$rakp${session}${digest}"),
        ),
        (
            "juniper-screenos",
            format!("{screenos}:admin"),
            format!("admin${screenos}"),
        ),
    ] {
        for line in [&hashcat, &john] {
            assert_eq!(render(slug, line, Tool::Hashcat), hashcat);
            assert_eq!(render(slug, line, Tool::John), john);
        }
    }
    let long = format!("{digest}:{}", "u".repeat(20));
    assert!(john("dcc", &long).is_empty());
}

#[test]
fn a_bcrypt_line_names_one_type() {
    let line = "$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou";
    let found = registry::identify(line, &ParseOptions::default());
    assert_eq!(found.len(), 1);
    let modes = hashcat("bcrypt", line);
    for mode in [3200, 25600, 25800, 28400] {
        assert!(modes.contains(&mode), "{mode}");
    }
    assert_eq!(
        hashcat("phpass", "$P$984478476IagS59wHZvyQMArzfx58u."),
        [400, 40079]
    );
}

#[test]
fn companions_are_required_only_where_every_file_needs_one() {
    for (slug, name, required) in [
        ("iphone-passcode", "uid-key", true),
        ("kwallet", "salt", false),
        ("ntlm", "SYSTEM", false),
    ] {
        let companions = extract::by_slug(slug).unwrap().companions();
        let found = companions.iter().find(|spec| spec.name == name).unwrap();
        assert_eq!(found.required, required, "{slug}");
    }
}
