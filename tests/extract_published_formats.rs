//! Artifacts in the layout their own programs write, where the extractors once
//! followed a wrong synthetic layout or failed on an ordinary neighbour record.

use std::path::Path;

use omniex::extract::{self, Artifact, ExtractError, ExtractOptions, MemorySource, Probe};
use omniex::{RenderOptions, Tool};

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/artifacts")
            .join(path),
    )
    .expect("read fixture")
}

fn lines(path: &str) -> Vec<String> {
    String::from_utf8(fixture(path))
        .expect("text fixture")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn artifact(data: impl Into<Vec<u8>>) -> Artifact {
    Artifact::from_bytes("artifact", data.into())
}

fn with_option(artifact: Artifact, name: &str, value: &str) -> Artifact {
    let mut options = ExtractOptions::new();
    options.set(name, Some(value.to_owned()));
    artifact.with_options(options)
}

fn run(slug: &str, artifact: &Artifact, tool: Tool) -> Result<Vec<String>, ExtractError> {
    let options = RenderOptions {
        tool,
        ..RenderOptions::default()
    };
    extract::run(extract::by_slug(slug).unwrap(), artifact).map(|values| {
        values
            .iter()
            .map(|value| value.render(&options).unwrap())
            .collect()
    })
}

fn probe(slug: &str, artifact: &Artifact) -> Probe {
    extract::by_slug(slug).unwrap().probe(artifact)
}

fn failure(slug: &str, artifact: &Artifact) -> String {
    run(slug, artifact, Tool::John)
        .expect_err("no hash")
        .to_string()
}

fn replaced(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = data
        .windows(from.len())
        .position(|window| window == from)
        .expect("pattern in fixture");
    [&data[..at], to, &data[at + from.len()..]].concat()
}

#[test]
fn telegram_desktop_versions_choose_the_key_derivation() {
    let old = fixture("telegram/map0");
    for (version, start) in [
        (1_003_008_u32, "$telegram$1*4000*"),
        (2_001_013, "$telegram$1*4000*"),
        (2_001_014, "$telegram$2*100000*"),
        (5_010_001, "$telegram$2*100000*"),
    ] {
        let mut data = old.clone();
        data[4..8].copy_from_slice(&version.to_le_bytes());
        let found = run("telegram", &artifact(data), Tool::John).unwrap();
        assert!(found[0].starts_with(start), "{version}: {}", found[0]);
    }
}

#[test]
fn odf_manifests_may_have_a_document_type() {
    use std::io::{Cursor, Read, Write};

    let mut archive = zip::ZipArchive::new(Cursor::new(fixture("odf/sample.odt"))).unwrap();
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).unwrap();
        let name = entry.name().unwrap().into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        if name == "META-INF/manifest.xml" {
            data = replaced(
                &data,
                b"<manifest:manifest",
                b"<!DOCTYPE manifest:manifest PUBLIC \"-//OpenOffice.org//DTD Manifest 1.0//EN\" \
                  \"Manifest.dtd\">\n<manifest:manifest",
            );
        }
        writer.start_file(name, options).unwrap();
        writer.write_all(&data).unwrap();
    }
    let data = writer.finish().unwrap().into_inner();
    assert_eq!(
        run("odf", &artifact(data), Tool::John).unwrap(),
        lines("odf/sample.hash")
    );
}

#[test]
fn filezilla_needs_the_configuration_root_and_a_hash() {
    let notes = "Our <FileZillaServer> runs on port 21.";
    let other = "<notes><FileZillaServer/></notes>";
    let empty = "<FileZillaServer><Users/></FileZillaServer>";
    for text in [notes, other, empty] {
        assert_eq!(probe("filezilla-server", &artifact(text)), Probe::No);
    }
    let input = artifact(fixture("filezilla/FileZilla Server.xml"));
    run("filezilla-server", &input, Tool::Hashcat).unwrap();
    let notes = input.take_skipped();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("legacy"), "{notes:?}");
}

#[test]
fn one_damaged_virtualbox_key_store_is_noted() {
    let data = replaced(
        &fixture("virtualbox/sample.vbox"),
        b"value=\"U0NO",
        b"value=\"!0NO",
    );
    let input = artifact(data);
    assert_eq!(
        run("virtualbox", &input, Tool::John).unwrap(),
        lines("virtualbox/sample.hash")[1..]
    );
    assert_eq!(input.take_skipped().len(), 1);
}

#[test]
fn a_chance_magic_does_not_hide_the_android_footer() {
    let mut data = fixture("android-fde/sample.img");
    data[2048..2056].copy_from_slice(&[0xc4, 0xb1, 0xb5, 0xd0, 0x66, 0x2e, 9, 9]);
    let input = artifact(data);
    assert_eq!(
        run("android-fde", &input, Tool::John).unwrap(),
        lines("android-fde/sample.hash")
    );
    assert_eq!(input.take_skipped().len(), 1);
}

#[test]
fn android_data_comes_from_the_partition_the_footer_describes() {
    let expected = lines("android-fde/sample.hash");
    let userdata = fixture("android-fde/sample.img");

    let mut disk = vec![0; 1 << 20];
    disk[0x1be + 4] = 0x83;
    disk[0x1be + 8..0x1be + 12].copy_from_slice(&2048_u32.to_le_bytes());
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);
    disk.extend(&userdata);
    assert_eq!(
        run("android-fde", &artifact(disk), Tool::John).unwrap(),
        expected
    );

    let footer = userdata[4096..].to_vec();
    assert!(failure("android-fde", &artifact(footer.clone())).contains("--companion data="));
    let split = artifact(footer).with_member("data", MemorySource::from(userdata));
    assert_eq!(run("android-fde", &split, Tool::John).unwrap(), expected);
}

const CLIENT: [u8; 4] = [10, 0, 0, 2];
const SERVER: [u8; 4] = [10, 0, 0, 1];
const TCP: u8 = 6;
const UDP: u8 = 17;

fn ip(protocol: u8, source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(20 + payload.len()).unwrap().to_be_bytes();
    let mut packet = vec![
        0x45, 0, length[0], length[1], 0, 0, 0, 0, 64, protocol, 0, 0,
    ];
    packet.extend(source);
    packet.extend(destination);
    packet.extend(payload);
    packet
}

fn ports(source: u16, destination: u16) -> Vec<u8> {
    [source.to_be_bytes(), destination.to_be_bytes()].concat()
}

/// A segment between the client's `port` and the server's `service` port.
fn tcp(port: u16, service: u16, from_server: bool, sequence: u32, payload: &[u8]) -> Vec<u8> {
    let (ends, ports) = if from_server {
        ((SERVER, CLIENT), ports(service, port))
    } else {
        ((CLIENT, SERVER), ports(port, service))
    };
    let mut segment = ports;
    segment.extend(sequence.to_be_bytes());
    segment.extend([0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    segment.extend(payload);
    ip(TCP, ends.0, ends.1, &segment)
}

/// The client's first segment, which gives the start of its data.
fn syn(port: u16, service: u16, sequence: u32) -> Vec<u8> {
    let mut packet = tcp(port, service, false, sequence, &[]);
    packet[33] = 0x02;
    packet
}

fn udp(from: ([u8; 4], u16), to: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
    let mut datagram = ports(from.1, to.1);
    datagram.extend(u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    datagram.extend([0, 0]);
    datagram.extend(payload);
    ip(UDP, from.0, to.0, &datagram)
}

fn capture(packets: &[Vec<u8>]) -> Artifact {
    let mut data = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    data.extend(65_535_u32.to_le_bytes());
    data.extend(101_u32.to_le_bytes());
    for packet in packets {
        let length = u32::try_from(packet.len()).unwrap().to_le_bytes();
        data.extend([[0; 4], [0; 4], length, length].concat());
        data.extend(packet);
    }
    artifact(data)
}

fn krb4_reply(realm: &str) -> Vec<u8> {
    let mut data = vec![4, 4];
    data.extend(b"user\0\0");
    data.extend(realm.as_bytes());
    data.push(0);
    data.extend([1, 2, 3, 4, 1, 5, 6, 7, 8, 1, 0, 24]);
    data.extend(0x40..0x58);
    data
}

#[test]
fn kerberos_4_replies_need_the_key_function() {
    let packets = [
        tcp(1024, 88, false, 1, b""),
        udp((SERVER, 750), (CLIENT, 1024), &[4, 4, b'x']),
        udp((SERVER, 750), (CLIENT, 1024), &krb4_reply("EXAMPLE.COM")),
    ];
    let ticket = "404142434445464748494a4b4c4d4e4f";
    let plain = capture(&packets);
    assert!(matches!(probe("krb4", &plain), Probe::Yes(_)));
    assert!(failure("krb4", &plain).contains("--opt key="));
    let des = with_option(capture(&packets), "key", "des");
    assert_eq!(
        run("krb4", &des, Tool::John).unwrap(),
        [format!("$k4$${ticket}")]
    );
    assert_eq!(des.take_skipped().len(), 1);
    let afs = with_option(capture(&packets), "key", "afs");
    assert_eq!(
        run("krb4", &afs, Tool::John).unwrap(),
        [format!("$af$EXAMPLE.COM${ticket}")]
    );
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn ntlm_challenge(challenge: [u8; 8]) -> Vec<u8> {
    let mut message = b"NTLMSSP\0\x02\0\0\0".to_vec();
    message.extend([0; 8]);
    message.extend(1_u32.to_le_bytes());
    message.extend(challenge);
    message.extend([0; 16]);
    message
}

fn ntlm_authenticate(user: &str, response: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    let mut data: Vec<u8> = Vec::new();
    for value in [&[][..], response, &utf16("DOM"), &utf16(user), &[], &[]] {
        let length = u16::try_from(value.len()).unwrap().to_le_bytes();
        fields.extend([length, length].concat());
        fields.extend(u32::try_from(64 + data.len()).unwrap().to_le_bytes());
        data.extend(value);
    }
    let mut message = b"NTLMSSP\0\x03\0\0\0".to_vec();
    message.extend(fields);
    message.extend(1_u32.to_le_bytes());
    message.extend(data);
    message
}

fn netntlmv2(user: &str, challenge: &str) -> String {
    format!(
        "{user}::DOM:{challenge}:{}:{}",
        "11".repeat(16),
        "11".repeat(48)
    )
}

#[test]
fn netntlm_logins_are_paired_by_connection() {
    let response = [0x11; 64];
    let input = capture(&[
        tcp(1001, 445, true, 1, &ntlm_challenge([0x11; 8])),
        tcp(1002, 445, true, 1, &ntlm_challenge([0x22; 8])),
        tcp(1003, 445, true, 1, &ntlm_challenge([0x33; 8])),
        tcp(1003, 445, false, 1, &ntlm_authenticate("", &[])),
        tcp(1001, 445, false, 1, &ntlm_authenticate("alice", &response)),
        tcp(1002, 445, false, 1, &ntlm_authenticate("bob", &response)),
        tcp(1004, 445, false, 1, &ntlm_authenticate("carol", &response)),
        tcp(
            1002,
            445,
            false,
            5000,
            &ntlm_authenticate("dave", &response)[..70],
        ),
    ]);
    assert_eq!(
        run("netntlmv2", &input, Tool::John).unwrap(),
        [
            netntlmv2("alice", &"11".repeat(8)),
            netntlmv2("bob", &"22".repeat(8)),
        ]
    );
    let notes = input.take_skipped().join("; ");
    for part in ["anonymous", "no server challenge", "cuts off"] {
        assert!(notes.contains(part), "{notes}");
    }
}

#[test]
fn netntlm_messages_are_read_across_segments_and_in_base64() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let raw = ntlm_authenticate("alice", &[0x11; 64]);
    let expected = [netntlmv2("alice", &"11".repeat(8))];
    for split in [3, 30, 100, raw.len() - 1] {
        let after = 1 + u32::try_from(split).unwrap();
        let input = capture(&[
            tcp(1001, 445, true, 1, &ntlm_challenge([0x11; 8])),
            syn(1001, 445, 0),
            tcp(1001, 445, false, after, &raw[split..]),
            tcp(1001, 445, false, 1, &raw[..split]),
        ]);
        assert_eq!(run("netntlmv2", &input, Tool::John).unwrap(), expected);
    }

    let spnego = [&[0xa1, 0x81, 0x90, 0x30][..], &raw].concat();
    for (scheme, message) in [("NTLM", &raw), ("Negotiate", &spnego)] {
        let challenge = STANDARD.encode(ntlm_challenge([0x11; 8]));
        let answer = STANDARD.encode(message);
        let server = format!("HTTP/1.1 401\r\nWWW-Authenticate: NTLM {challenge}\r\n\r\n");
        let client = format!("GET / HTTP/1.1\r\nAuthorization: {scheme} {answer}\r\n\r\n");
        let (first, second) = client.as_bytes().split_at(90);
        let input = capture(&[
            tcp(1001, 80, true, 1, server.as_bytes()),
            tcp(1001, 80, false, 1, first),
            tcp(1001, 80, false, 91, second),
        ]);
        assert_eq!(
            run("netntlmv2", &input, Tool::John).unwrap(),
            expected,
            "{scheme}"
        );
    }
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = u16::try_from(content.len()).unwrap().to_be_bytes();
    [&[tag, 0x82], &length[..], content].concat()
}

fn der_int(value: u8) -> Vec<u8> {
    der(0x02, &[value])
}

fn der_string(value: &str) -> Vec<u8> {
    der(0x1b, value.as_bytes())
}

fn sequence(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let fields: Vec<u8> = fields
        .iter()
        .flat_map(|(number, value)| der(0xa0 | number, value))
        .collect();
    der(0x30, &fields)
}

fn der_name(parts: &[&str]) -> Vec<u8> {
    let parts: Vec<u8> = parts.iter().flat_map(|part| der_string(part)).collect();
    sequence(&[(0, der_int(1)), (1, der(0x30, &parts))])
}

fn der_encrypted(etype: u8, cipher: &[u8]) -> Vec<u8> {
    sequence(&[(0, der_int(etype)), (2, der(0x04, cipher))])
}

/// An AS-REQ, with an encrypted timestamp if `etype` is given.
fn as_req(realm: &str, user: &str, etype: Option<u8>) -> Vec<u8> {
    let mut fields = vec![(1, der_int(5)), (2, der_int(10))];
    if let Some(etype) = etype {
        let cipher = vec![user.len() as u8; if etype == 23 { 52 } else { 56 }];
        let entry = sequence(&[
            (1, der_int(2)),
            (2, der(0x04, &der_encrypted(etype, &cipher))),
        ]);
        fields.push((3, der(0x30, &entry)));
    }
    let body = sequence(&[(1, der_name(&[user])), (2, der_string(realm))]);
    fields.push((4, body));
    der(0x6a, &sequence(&fields))
}

/// KDC_ERR_PREAUTH_REQUIRED as a Windows KDC sends it, without the client.
fn preauth_required(realm: &str, salt: &str) -> Vec<u8> {
    let info = der(0x30, &sequence(&[(0, der_int(18)), (1, der_string(salt))]));
    let data = der(0x30, &sequence(&[(1, der_int(19)), (2, der(0x04, &info))]));
    let error = sequence(&[
        (0, der_int(5)),
        (1, der_int(30)),
        (6, der_int(25)),
        (9, der_string(realm)),
        (12, der(0x04, &data)),
    ]);
    der(0x7e, &error)
}

fn tgs_rep(realm: &str, service: &[&str], etype: u8) -> Vec<u8> {
    let cipher = vec![service.concat().len() as u8; 80];
    let ticket = der(
        0x61,
        &sequence(&[
            (0, der_int(5)),
            (1, der_string(realm)),
            (2, der_name(service)),
            (3, der_encrypted(etype, &cipher)),
        ]),
    );
    der(
        0x6d,
        &sequence(&[
            (0, der_int(5)),
            (1, der_int(13)),
            (3, der_string(realm)),
            (4, der_name(&["client"])),
            (5, ticket),
            (6, der_encrypted(18, &[0; 64])),
        ]),
    )
}

fn framed(message: &[u8]) -> Vec<u8> {
    let length = u32::try_from(message.len()).unwrap().to_be_bytes();
    [&length[..], message].concat()
}

#[test]
fn kerberos_messages_are_read_across_segments() {
    let stream = framed(&tgs_rep("EXAMPLE.COM", &["cifs", "host"], 23));
    let whole = run("krb5tgs23", &artifact(stream[4..].to_vec()), Tool::Hashcat).unwrap();
    for split in [2, 6, stream.len() - 1] {
        let after = 1 + u32::try_from(split).unwrap();
        let input = capture(&[
            tcp(1001, 88, true, 1, &stream[..split]),
            tcp(1001, 88, true, after, &stream[split..]),
        ]);
        assert_eq!(run("krb5tgs23", &input, Tool::Hashcat).unwrap(), whole);
    }
}

#[test]
fn preauth_salts_come_from_the_reply_to_the_same_user() {
    let kdc = (SERVER, 88);
    let mut packets = Vec::new();
    for (port, user, salt) in [
        (2000, "aduser", "AD.EXAMPLE.COMaduser"),
        (2001, "renamed", "AD.EXAMPLE.COMoldname"),
    ] {
        packets.push(udp((CLIENT, port), kdc, &as_req("ad", user, None)));
        packets.push(udp(kdc, (CLIENT, port), &preauth_required("ad", salt)));
        packets.push(udp(
            (CLIENT, port + 100),
            kdc,
            &as_req("ad", user, Some(18)),
        ));
    }
    let input = capture(&packets);
    let found = run("krb5pa-aes", &input, Tool::John).unwrap();
    assert!(found[0].starts_with("$krb5pa$18$aduser$ad$AD.EXAMPLE.COMaduser$"));
    assert!(found[1].starts_with("$krb5pa$18$renamed$ad$AD.EXAMPLE.COMoldname$"));

    let input = capture(&packets[1..3]);
    let found = run("krb5pa-aes", &input, Tool::John).unwrap();
    assert!(found[0].contains("$AD.EXAMPLE.COMaduser$"), "{}", found[0]);

    let input = capture(&packets[4..]);
    assert!(failure("krb5pa-aes", &input).contains("renamed"));
}

#[test]
fn computer_accounts_give_lines_without_a_dollar_in_the_name() {
    let request = |etype| artifact(as_req("AD.EXAMPLE.COM", "WS01$", Some(etype)));
    for tool in [Tool::Hashcat, Tool::John] {
        let found = run("krb5pa-aes", &request(18), tool).unwrap();
        assert!(
            found[0].starts_with(
                "$krb5pa$18$WS01$AD.EXAMPLE.COM$AD.EXAMPLE.COMhostws01.ad.example.com$"
            ),
            "{}",
            found[0]
        );
        let found = run("krb5pa23", &request(23), tool).unwrap();
        assert!(found[0].starts_with("$krb5pa$23$WS01$AD.EXAMPLE.COM$$"));

        let ticket = tgs_rep("AD.EXAMPLE.COM", &["cifs", "ws01.ad.example.com"], 18);
        let input = with_option(artifact(ticket), "account", "WS01$");
        let found = run("krb5tgs-aes", &input, tool).unwrap();
        assert!(
            found[0].starts_with("$krb5tgs$18$hostws01.ad.example.com$AD.EXAMPLE.COM$*cifs/"),
            "{}",
            found[0]
        );
    }
}

#[test]
fn aes_tickets_can_be_chosen_by_spn() {
    let packets: Vec<_> = [
        &["krbtgt", "EXAMPLE.COM"][..],
        &["cifs", "one"],
        &["MSSQLSvc", "db.example.com:1433"],
    ]
    .iter()
    .map(|service| {
        udp(
            (SERVER, 88),
            (CLIENT, 1024),
            &tgs_rep("EXAMPLE.COM", service, 18),
        )
    })
    .collect();
    let two = capture(&packets[..2]);
    let two = run(
        "krb5tgs-aes",
        &with_option(two, "account", "svc"),
        Tool::John,
    );
    assert_eq!(two.unwrap().len(), 1);

    let all = with_option(capture(&packets), "account", "svc");
    let reason = failure("krb5tgs-aes", &all);
    assert!(reason.contains("--opt spn=") && reason.contains("cifs/one"));

    let mut options = ExtractOptions::new();
    options.set("account", Some("svc".to_owned()));
    options.set("spn", Some("mssqlsvc/db.example.com:1433".to_owned()));
    let one = capture(&packets).with_options(options);
    let john = run("krb5tgs-aes", &one, Tool::John).unwrap();
    assert!(john[0].contains("*MSSQLSvc/db.example.com~1433*"));
    let hashcat = run("krb5tgs-aes", &one, Tool::Hashcat).unwrap();
    assert!(hashcat[0].contains("*MSSQLSvc/db.example.com:1433*"));
}

#[test]
fn john_gets_the_port_of_an_spn_after_a_tilde() {
    let ticket = tgs_rep("EXAMPLE.COM", &["MSSQLSvc", "db.example.com:1433"], 23);
    let john = run("krb5tgs23", &artifact(ticket), Tool::John).unwrap();
    assert!(john[0].contains("$MSSQLSvc/db.example.com~1433*$"));
}

/// An MBR disk with `volume` in its first partition.
fn disk_with(volume: &[u8]) -> Vec<u8> {
    let mut disk = vec![0; 1 << 20];
    disk[0x1be + 4] = 0x83;
    disk[0x1be + 8..0x1be + 12].copy_from_slice(&2048_u32.to_le_bytes());
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);
    disk.extend(volume);
    disk
}

#[test]
fn luks_volumes_are_found_in_partitions() {
    for slug in ["luks-v1", "luks-v2"] {
        let volume = fixture(&format!("{slug}/volume.img"));
        let whole = run(slug, &artifact(volume.clone()), Tool::Hashcat).unwrap();
        let disk = artifact(disk_with(&volume));
        assert!(matches!(probe(slug, &disk), Probe::Yes(_)));
        assert_eq!(run(slug, &disk, Tool::Hashcat).unwrap(), whole);
    }
}

#[test]
fn a_detached_luks_header_needs_the_data_device() {
    let v1 = fixture("luks-v1/volume.img");
    let mut header = v1.clone();
    header[104..108].fill(0);
    let v2 = fixture("luks-v2/volume.img");
    let detached = replaced(&v2, b"\"offset\":\"196608\"", b"\"offset\":\"0\"     ");
    for (slug, volume, header, payload) in [
        ("luks-v1", &v1, header, 272 * 512),
        ("luks-v2", &v2, detached, 196_608),
    ] {
        let alone = artifact(header.clone());
        assert!(matches!(probe(slug, &alone), Probe::Maybe(_)), "{slug}");
        assert!(failure(slug, &alone).contains("--companion data="));
        let data = MemorySource::from(volume[payload..].to_vec());
        let both = artifact(header).with_member("data", data);
        let whole = run(slug, &artifact(volume.clone()), Tool::Hashcat).unwrap();
        assert_eq!(run(slug, &both, Tool::Hashcat).unwrap(), whole, "{slug}");
    }
}

#[test]
fn an_unsupported_luks_keyslot_does_not_hide_the_others() {
    let volume = fixture("luks-v2/volume.img");
    let whole = run("luks-v2", &artifact(volume.clone()), Tool::Hashcat).unwrap();
    let mixed = replaced(&volume, b"\"argon2id\"", b"\"pbkdf2\"  ");
    let input = artifact(mixed);
    assert!(matches!(probe("luks-v2", &input), Probe::Yes(_)));
    assert_eq!(run("luks-v2", &input, Tool::Hashcat).unwrap(), whole[1..]);
    assert!(input.take_skipped()[0].contains("pbkdf2"));
}

#[test]
fn every_softraid_volume_is_extracted_and_large_ones_detected() {
    let first = fixture("openbsd-softraid/pbkdf2.img");
    let second = fixture("openbsd-softraid/bcrypt.img");
    let mut large = [vec![0; 8192], first.clone()].concat();
    large.resize(4 << 20, 0);
    let detected = extract::select(extract::EXTRACTORS, &artifact(large));
    assert!(matches!(
        detected,
        extract::Selection::Unique(found) if found.slug() == "openbsd-softraid"
    ));
    let gap = vec![0; 512 - first.len() % 512];
    let both = artifact([first, gap, second].concat());
    assert_eq!(run("openbsd-softraid", &both, Tool::John).unwrap().len(), 2);
}

#[test]
fn an_ssh_key_that_no_tool_reads_does_not_hide_the_others() {
    let legacy = String::from_utf8(fixture("sshng/legacy-rsa.pem")).unwrap();
    let other = legacy.replace("AES-256-CBC", "CAMELLIA-256-CBC");
    assert_ne!(other, legacy);
    let input = artifact([other, legacy].concat());
    assert_eq!(
        run("sshng", &input, Tool::John).unwrap(),
        lines("sshng/legacy-rsa.hash")
    );
    assert_eq!(input.take_skipped().len(), 1);
}

#[test]
fn a_putty_comment_must_be_text_and_version_3_is_named() {
    let key = fixture("putty/key.ppk");
    let input = artifact(replaced(&key, b"omniex-test", b"cl\xe9 priv\xe9e"));
    assert!(failure("putty", &input).contains("comment"));
    let mixed = artifact(
        [
            replaced(&key, b"omniex-test", b"cl\xe9"),
            b"\n".to_vec(),
            key.clone(),
        ]
        .concat(),
    );
    assert_eq!(
        run("putty", &mixed, Tool::John).unwrap(),
        lines("putty/putty.hash")
    );
    assert_eq!(mixed.take_skipped().len(), 1);

    let v3 = artifact(replaced(&key, b"File-2", b"File-3"));
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &v3),
        extract::Selection::Unsupported(found) if found.reason.contains("version 3")
    ));
}

#[test]
fn keepass_ignores_the_end_of_header_content() {
    // The stream cipher field, and an end field without and with content.
    let data = fixture("keepass/sample.kdbx");
    let end = [0x0a, 4, 0, 2, 0, 0, 0, 0, 0, 0];
    let other = [0x0a, 4, 0, 2, 0, 0, 0, 0, 4, 0, 0, 0xd0, 0xad, 0x0a];
    assert_eq!(
        run(
            "keepass",
            &artifact(replaced(&data, &end, &other)),
            Tool::John
        )
        .unwrap(),
        lines("keepass/sample.hash")
    );
}

#[test]
fn keepass_4_reads_the_newer_aes_kdf_id() {
    let id = |hex: &str| hex::decode(hex).unwrap();
    let entry = |kind: u8, name: &[u8], value: &[u8]| {
        let mut out = vec![kind];
        out.extend(u32::try_from(name.len()).unwrap().to_le_bytes());
        out.extend(name);
        out.extend(u32::try_from(value.len()).unwrap().to_le_bytes());
        out.extend(value);
        out
    };
    let database = |uuid: &str| {
        let kdf = [
            vec![0, 1],
            entry(0x42, b"$UUID", &id(uuid)),
            entry(0x05, b"R", &60_000_u64.to_le_bytes()),
            entry(0x42, b"S", &[7; 32]),
            vec![0],
        ]
        .concat();
        let mut data = id("03d9a29a67fb4bb500000400");
        for (kind, value) in [(4, vec![5; 32]), (11, kdf), (0, vec![0, 0xd0, 0xad, 0x0a])] {
            data.push(kind);
            data.extend(u32::try_from(value.len()).unwrap().to_le_bytes());
            data.extend(value);
        }
        data.extend([9; 64]);
        run("keepass4", &artifact(data), Tool::John)
    };
    let start = |line: String| line.split('*').take(3).collect::<Vec<_>>().join("*");
    let old = database("c9d9f39a628a4460bf740d08c18a4fea")
        .unwrap()
        .remove(0);
    let new = database("7c02bb8279a74ac0927d114a00648238")
        .unwrap()
        .remove(0);
    assert_eq!(start(old), start(new));
}

#[test]
fn ansible_vaults_are_found_in_yaml() {
    let vault = String::from_utf8(fixture("ansible/sample.yml")).unwrap();
    let expected = lines("ansible/sample.hash");
    let block: String = vault
        .lines()
        .map(|line| format!("          {line}\n"))
        .collect();
    let yaml = format!("one: !vault |\n{block}plain: value\ntwo: !vault |\n{block}abc: def\n");
    let input = artifact(yaml);
    assert!(matches!(probe("ansible-vault", &input), Probe::Yes(_)));
    assert_eq!(
        run("ansible-vault", &input, Tool::John).unwrap(),
        [&expected[..], &expected[..]].concat()
    );
    let marked = artifact(format!("\u{feff}\n{vault}"));
    assert_eq!(run("ansible-vault", &marked, Tool::John).unwrap(), expected);
}

#[test]
fn ansible_vaults_over_a_tools_limit_are_not_offered_to_it() {
    let vault = |length: usize| {
        let inner = ["aa".repeat(32), "bb".repeat(32), "cc".repeat(length)].join("\n");
        let text = format!("$ANSIBLE_VAULT;1.1;AES256\n{}\n", hex::encode(inner));
        extract::by_slug("ansible-vault")
            .unwrap()
            .extract(&artifact(text))
            .unwrap()[0]
            .modes()
            .len()
    };
    assert_eq!([vault(8176), vault(8192), vault(20_000)], [2, 1, 0]);
}

#[test]
fn a_kwallet_without_its_salt_is_named() {
    let modern = artifact(fixture("kwallet/modern.kwl"));
    assert!(matches!(
        probe("kwallet", &modern),
        Probe::Maybe(reason) if reason.contains(".salt")
    ));
    let mut legacy = fixture("kwallet/legacy.kwl");
    legacy[14] = 3;
    assert!(failure("kwallet", &artifact(legacy)).contains("cipher"));
}

#[test]
fn bitwarden_accounts_with_argon2_are_left_out() {
    let one = String::from_utf8(fixture("bitwarden-master-hash/multi.json")).unwrap();
    let mixed = one.replace(
        "\"iterations\": 100000",
        "\"iterations\": 3, \"kdfType\": 1",
    );
    let input = artifact(mixed);
    assert_eq!(
        run("bitwarden-master-hash", &input, Tool::Hashcat).unwrap(),
        lines("bitwarden-master-hash/multi.hash")[..1]
    );
    assert!(input.take_skipped()[0].contains("Argon2id"));
}

#[test]
fn an_enc_data_vault_takes_the_key_file_beside_it() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("enc-data-vault");
    std::fs::create_dir_all(&folder).unwrap();
    for (name, source) in [
        ("filesystem.dat", "filesystem-v1-pbkdf2.dat"),
        ("enckey.dat", "enckey-v1-pbkdf2.dat"),
    ] {
        let data = fixture(&format!("encdatavault-pbkdf2/{source}"));
        std::fs::write(folder.join(name), data).unwrap();
    }
    let (vault, notices) = Artifact::open_file(&folder.join("filesystem.dat")).unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(
        run("encdatavault-pbkdf2", &vault, Tool::John).unwrap(),
        lines("encdatavault-pbkdf2/filesystem-v1-pbkdf2.hash")
    );
    assert!(failure("encdatavault-md5", &vault).contains("enckey.dat"));
}

#[test]
fn folded_ldif_lines_and_any_attribute_case_are_read() {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let value = format!("{{SSHA512}}{}", STANDARD.encode([0x5a; 72]));
    let line = format!("userpassword:: {}", STANDARD.encode(&value));
    let folded: String = line
        .as_bytes()
        .chunks(75)
        .map(|part| String::from_utf8(part.to_vec()).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n ");
    let input = artifact(format!(
        "dn: uid=alice,dc=example\r\n{folded}\r\ncn: alice\r\n"
    ));
    assert_eq!(run("ldap-ssha512", &input, Tool::Hashcat).unwrap(), [value]);
}

#[test]
fn racf_passphrases_have_the_lengths_hashcat_reads() {
    assert_eq!(
        probe("racf-passphrase", &artifact(" * milk\n * eggs\n")),
        Probe::No
    );
    let digest = "AB".repeat(9);
    let line = format!("USER*{digest}");
    assert_eq!(
        run("racf-passphrase", &artifact(line.clone()), Tool::Hashcat).unwrap(),
        [line]
    );
    for bad in [
        format!("*{digest}"),
        format!("NINECHARS*{digest}"),
        format!("USER*{}", "AB".repeat(8)),
        format!("USER*{}", "AB".repeat(101)),
    ] {
        failure("racf-passphrase", &artifact(bad));
    }
}

#[test]
fn a_racf_line_that_is_no_hash_does_not_stop_the_others() {
    let input = artifact("IBMUSER 0123456789ABCDEF\nUSER2 ABCDEFGHIJKLMNOP\n");
    assert_eq!(run("racf", &input, Tool::Hashcat).unwrap().len(), 1);
}

#[test]
fn lotus_5_needs_the_id_file_header() {
    let mut data = fixture("lotus5/user.id");
    data[0] ^= 1;
    assert_eq!(probe("lotus5", &artifact(data)), Probe::No);
}

#[test]
fn pwdump_lines_give_nt_and_lm_hashes() {
    let nt = "8846f7eaee8fb117ad06bdd830b7586c";
    let lines = format!(
        "Administrator:500:e52cac67419a9a22aad3b435b51404ee:{nt}:::\n\
         Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
    );
    let input = || artifact(lines.clone());
    assert_eq!(
        run("ntlm", &input(), Tool::Hashcat).unwrap(),
        [nt, "31d6cfe0d16ae931b73c59d7e0c089c0"]
    );
    assert_eq!(
        run("lm", &input(), Tool::Hashcat).unwrap(),
        ["e52cac67419a9a22"]
    );
    failure("md5", &input());
}

#[test]
fn text_lists_may_have_a_byte_order_mark() {
    let list = format!("{}\r\n{}\r\n", "1".repeat(32), "2".repeat(32));
    let marked = format!("\u{feff}{list}");
    let wide = |unit: fn(u16) -> [u8; 2]| marked.encode_utf16().flat_map(unit).collect::<Vec<_>>();
    for data in [
        list.clone().into_bytes(),
        marked.clone().into_bytes(),
        wide(u16::to_le_bytes),
        wide(u16::to_be_bytes),
    ] {
        assert_eq!(run("md5", &artifact(data), Tool::Hashcat).unwrap().len(), 2);
    }
}

#[test]
fn stored_mysql_8_values_are_read_from_dumps() {
    let salt = b"\x01\n'\\\t\"abcdefghijklmn";
    assert_eq!(salt.len(), 20);
    let digest = "R".repeat(43);
    let stored = [&b"$A$005$"[..], salt, digest.as_bytes()].concat();
    let mut quoted = Vec::new();
    for byte in &stored {
        match byte {
            b'\n' => quoted.extend(b"\\n"),
            b'\'' | b'\\' | b'"' => quoted.extend([b'\\', *byte]),
            other => quoted.push(*other),
        }
    }
    let expected = format!(
        "$mysql$A$005*{}*{}",
        hex::encode_upper(salt),
        hex::encode_upper(&digest)
    );
    let row = |value: &[u8]| {
        [
            b"INSERT INTO `user` VALUES ('%','root','caching_sha2_password',",
            value,
            b",'N');\n",
        ]
        .concat()
    };
    for value in [
        [b"'", &quoted[..], b"'"].concat(),
        format!("0x{}", hex::encode_upper(&stored)).into_bytes(),
    ] {
        let input = artifact(row(&value));
        assert!(matches!(probe("mysql-a", &input), Probe::Yes(_)));
        assert_eq!(
            run("mysql-a", &input, Tool::Hashcat).unwrap(),
            [&expected[..]]
        );
    }
}

#[test]
fn stored_mysql_8_values_are_read_across_the_parts_of_a_large_dump() {
    // The dump is read in parts of 1 MiB that end at line breaks, and here the
    // salts hold line breaks.
    let value = |mark: u8| {
        let mut value = b"$A$005$".to_vec();
        value.extend([mark; 9]);
        value.push(b'\n');
        value.extend([mark; 10]);
        value.extend([b'R'; 43]);
        value
    };
    for shift in [0, 5, 16, 17, 18, 40, 70, 71] {
        let mut dump = b"-- filler\n".repeat((1 << 20) / 10);
        dump.truncate((1 << 20) - shift);
        dump.extend([b"'", &value(b'x')[..], b"',\n"].concat());
        dump.extend(b"-- filler\n".repeat(200_000));
        dump.extend([b"'", &value(b'y')[..], b"'"].concat());
        let found = run("mysql-a", &artifact(dump), Tool::Hashcat).unwrap();
        assert_eq!(found.len(), 2, "{shift}: {found:?}");
        assert!(found[0].contains("7878787878787878780A"), "{found:?}");
        assert!(found[1].contains("7979797979797979790A"), "{found:?}");
    }
}

#[test]
fn hashes_after_a_user_name_are_read() {
    let found = |slug: &str, hash: &str, tool: Tool| {
        let named = run(slug, &artifact(format!("root:{hash}\n")), tool);
        let alone = run(slug, &artifact(format!("{hash}\n")), tool);
        assert_eq!(named.as_ref().ok(), alone.as_ref().ok(), "{slug}");
        alone.is_ok()
    };
    assert!(found(
        "mysql-sha1",
        "*81F5E21E35407D884A6CD4A731AEBFB6AF209E1B",
        Tool::John
    ));
    assert!(found("mysql323", "92dc3db8feaf1676", Tool::Hashcat));
    assert!(found(
        "racf-passphrase",
        &format!("USER*{}", "AB".repeat(9)),
        Tool::Hashcat
    ));
}

#[test]
fn large_text_dumps_are_detected_by_their_start() {
    let mut dump =
        b"INSERT INTO user VALUES ('root','*81F5E21E35407D884A6CD4A731AEBFB6AF209E1B');\n".to_vec();
    while dump.len() < 3 << 20 {
        dump.extend(b"INSERT INTO notes VALUES (1,'some text');\n");
    }
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &artifact(dump)),
        extract::Selection::Unique(found) if found.slug() == "mysql-sha1"
    ));
}

#[test]
fn tokens_are_found_in_a_list_and_in_other_text() {
    let jwt = lines("jwt/token.txt").remove(0);
    let (head, tail) = jwt.split_at(12);
    for text in [
        format!("Authorization: Bearer {jwt}\r\n"),
        format!("{{\"token\":\"{jwt}\"}}"),
        format!("GET /?token={jwt}&x=1"),
    ] {
        let input = artifact(text);
        assert!(matches!(probe("jwt", &input), Probe::Yes(_)));
        assert_eq!(run("jwt", &input, Tool::Hashcat).unwrap(), [&jwt[..]]);
    }
    failure("jwt", &artifact(format!("{head} {tail}")));

    let fernet = lines("fernet/token.txt").remove(0);
    let input = artifact(format!("KEY=x\nTOKEN={fernet}\n# {fernet}\n"));
    assert_eq!(run("fernet", &input, Tool::Hashcat).unwrap(), [&fernet[..]]);
}

#[test]
fn aix_des_passwords_are_reported() {
    let other = String::from_utf8(fixture("aix/passwd")).unwrap();
    let input = artifact(format!("old:\n\tpassword = 24leDr0hHfb3A\n\n{other}"));
    run("ssha256-aix", &input, Tool::Hashcat).unwrap();
    assert!(input.take_skipped()[0].contains("descrypt"));
}

#[test]
fn cached_logons_keep_unusual_user_names() {
    let digest = "0123456789abcdef0123456789abcdef";
    let names = ["o'brien", "john doe", "müller", "a#b", "bob"];
    let text: String = names
        .iter()
        .map(|name| format!("CORP/{name}:$DCC2$10240#{name}#{digest}: (2026-01-01)\n"))
        .collect();
    let expected: Vec<_> = names
        .iter()
        .map(|name| format!("$DCC2$10240#{name}#{digest}"))
        .collect();
    assert_eq!(
        run("dcc2", &artifact(text.clone()), Tool::Hashcat).unwrap(),
        expected
    );
    let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(
        run("dcc2", &artifact(wide), Tool::Hashcat).unwrap(),
        expected
    );
}

#[test]
fn kerberos_exports_keep_names_and_salts_apart() {
    let account = |name: &str, salt: &str, key: &str| {
        format!(
            "SAM Username         : {name}\n* Primary:Kerberos-Newer-Keys *\n    \
             Default Salt : {salt}\n    Credentials\n      \
             aes256_hmac       (4096) : {}\n\n",
            key.repeat(32)
        )
    };
    let text = [
        account("alice", "EXAMPLE.COMalice", "aa"),
        account("john doe", "EXAMPLE.COMjohn doe", "bb"),
        account("newname", "EXAMPLE.COMoldname", "cc"),
    ]
    .concat();
    let john = run("krb5db-aes", &artifact(text.clone()), Tool::John).unwrap();
    assert_eq!(
        john,
        [("alice", "aa"), ("john doe", "bb"), ("oldname", "cc")]
            .map(|(name, key)| format!("$krb18$EXAMPLE.COM{name}${}", key.repeat(32)))
    );
}

#[test]
fn an_ecryptfs_version_1_file_is_a_candidate() {
    let input = artifact(fixture("ecryptfs/wrapped-passphrase-v1"));
    assert!(matches!(probe("ecryptfs", &input), Probe::Maybe(_)));
}

#[test]
fn a_cut_keyring_and_an_unreadable_pem_key_tell_why() {
    let data = fixture("keyring/Default.keyring");
    let cut = artifact(data[..data.len() - 8].to_vec());
    let reason = failure("keyring", &cut);
    assert!(!reason.contains("not a GNOME"), "{reason}");

    let key = fixture("pem-private-key/key-sha256.pem");
    let der = {
        use base64::Engine;
        let text = String::from_utf8(key).unwrap();
        let body: String = text.lines().filter(|line| !line.starts_with('-')).collect();
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap()
    };
    let sha256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
    let sha512 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
    let der = replaced(&der, &sha256, &sha512);
    let pem = {
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n-----END ENCRYPTED PRIVATE KEY-----\n"
        )
    };
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &artifact(pem)),
        extract::Selection::Unsupported(found) if found.reason.contains("HMAC-SHA")
    ));
}

fn detect(data: impl Into<Vec<u8>>) -> extract::Selection {
    extract::select(extract::EXTRACTORS, &artifact(data))
}

#[test]
fn keyrings_inside_the_data_of_another_are_not_read_again() {
    let inner = fixture("keyring/Default.keyring");
    let head = |size: u32| {
        let mut data = b"GnomeKeyring\n\r\0\n\0\x01\0\0".to_vec();
        data.extend([0; 4 + 24]);
        data.extend(1000_u32.to_be_bytes());
        data.extend([0; 8 + 16 + 4]);
        data.extend(size.to_be_bytes());
        data
    };
    let header = head(0).len();
    let count = 200;
    let mut data = Vec::new();
    for index in 0..count {
        let rest = (count - index - 1) * header.next_multiple_of(16) + 1600;
        data.extend(head(u32::try_from(rest / 16 * 16).unwrap()));
        data.resize((index + 1) * header.next_multiple_of(16), 0);
    }
    data.resize(data.len() + 4096, 0);
    data.extend(&inner);
    let found = extract::by_slug("keyring")
        .unwrap()
        .extract(&artifact(data))
        .unwrap();
    assert_eq!(found.len(), 2);
}

#[test]
fn deeply_nested_xml_is_refused() {
    let nested = "<a>".repeat(5000);
    let entities = "<!DOCTYPE a [<!ENTITY b \"<a><a>\">]><a>&b;</a>";
    let names: String = (0..5000).map(|index| format!(" a{index}=\"\"")).collect();
    let attributes = format!("<a{names}/>");
    let namespaces: String = (0..100)
        .map(|index| format!("<a xmlns:n{index}=\"n\">"))
        .collect();
    for text in [
        &nested[..],
        &attributes,
        &namespaces,
        entities,
        "<",
        "<a b=\"",
        "<!--",
    ] {
        assert!(!matches!(detect(text), extract::Selection::Unique(_)));
    }
}

#[test]
fn a_putty_key_that_no_line_can_hold_does_not_hide_the_others() {
    let key = fixture("putty/key.ppk");
    let starred = replaced(&key, b"omniex-test", b"prod*key");
    let both = artifact([&starred[..], b"\n", &key].concat());
    assert_eq!(
        run("putty", &both, Tool::John).unwrap(),
        lines("putty/putty.hash")
    );
    assert_eq!(both.take_skipped().len(), 1);
    for (data, reason) in [
        (starred, "contains `*`"),
        (fixture("putty/plain.ppk"), "no passphrase"),
    ] {
        assert!(matches!(
            detect(data),
            extract::Selection::Unsupported(found) if found.reason.contains(reason)
        ));
    }
}

#[test]
fn a_registry_index_inside_an_index_is_refused() {
    let mut data = fixture("ntlm/sam.hive");
    let at = data
        .windows(4)
        .position(|window| window == b"li\x01\0")
        .expect("subkey list");
    data[at..at + 2].copy_from_slice(b"ri");
    let own = u32::try_from(at - 4 - 0x1000).unwrap();
    data[at + 4..at + 8].copy_from_slice(&own.to_le_bytes());
    let system = MemorySource::from(fixture("ntlm/system.hive"));
    let input = artifact(data).with_member("SYSTEM", system);
    assert!(failure("ntlm", &input).contains("another index"));
}

#[test]
fn a_cut_key_at_the_end_does_not_hide_the_ones_before() {
    for (slug, file, hash) in [
        ("sshng", "sshng/legacy-rsa.pem", "sshng/legacy-rsa.hash"),
        (
            "pem-private-key",
            "pem-private-key/key-sha256.pem",
            "pem-private-key/key-sha256.hash",
        ),
    ] {
        let key = fixture(file);
        let input = artifact([&key[..], &key[..key.len() / 2]].concat());
        assert_eq!(
            run(slug, &input, Tool::Hashcat).unwrap().len(),
            lines(hash).len(),
            "{slug}"
        );
        assert_eq!(input.take_skipped().len(), 1, "{slug}");
    }
}

/// One entry of a compound file: name, kind (1 storage, 2 stream), the links to
/// its left and right sibling and its child, and the content.
type OleEntry<'a> = (&'a str, u8, [u32; 3], Vec<u8>);

const NONE: u32 = u32::MAX;
const END: u32 = 0xffff_fffe;

/// A compound file ([MS-CFB]) with 512-byte sectors and all streams in regular
/// sectors. The entries follow the root, whose child is the first of them.
fn compound_file(entries: &[OleEntry]) -> Vec<u8> {
    let directory_sectors = (entries.len() + 1).div_ceil(4);
    let mut fat = vec![0xffff_fffd_u32];
    fat.extend((1..=directory_sectors).map(|at| {
        if at == directory_sectors {
            END
        } else {
            u32::try_from(at + 1).unwrap()
        }
    }));
    let mut directory = Vec::new();
    let mut body = Vec::new();
    let mut entry = |name: &str, kind: u8, links: [u32; 3], start: u32, size: usize| {
        let mut entry = utf16(name);
        let length = u16::try_from(entry.len() + 2).unwrap();
        entry.resize(64, 0);
        entry.extend(length.to_le_bytes());
        entry.extend([kind, 1]);
        entry.extend(links.map(u32::to_le_bytes).concat());
        entry.resize(116, 0);
        entry.extend(start.to_le_bytes());
        entry.extend(u32::try_from(size).unwrap().to_le_bytes());
        // Old writers left this undefined.
        entry.extend(0xdead_beef_u32.to_le_bytes());
        directory.extend(entry);
    };
    entry("Root Entry", 5, [NONE, NONE, 1], END, 0);
    for (name, kind, links, data) in entries {
        let start = u32::try_from(fat.len()).unwrap();
        let sectors = data.len().div_ceil(512);
        entry(name, *kind, *links, start, data.len());
        for index in 1..=sectors {
            let next = start + u32::try_from(index).unwrap();
            fat.push(if index == sectors { END } else { next });
        }
        body.extend(data);
        body.resize(body.len().next_multiple_of(512), 0);
    }
    directory.resize(directory_sectors * 512, 0);

    let mut data = vec![0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
    data.resize(24, 0);
    data.extend([0x3e, 0, 3, 0, 0xfe, 0xff, 9, 0, 6, 0]);
    data.resize(44, 0);
    data.extend(
        [1_u32, 1, 0, 0, END, 0, END, 0, 0]
            .map(u32::to_le_bytes)
            .concat(),
    );
    data.resize(512, 0xff);
    data.extend(fat.iter().flat_map(|next| next.to_le_bytes()));
    data.resize(1024, 0xff);
    [data, directory, body].concat()
}

fn word_document(flags: u8) -> Vec<u8> {
    let mut data = vec![0xec, 0xa5];
    data.resize(11, 0);
    data.push(flags);
    data.resize(64, 0);
    data
}

fn rc4_header() -> Vec<u8> {
    [vec![1, 0, 1, 0], (0..48).collect()].concat()
}

/// A CryptoAPI header with a verifier, as Office 2002 writes it.
fn cryptoapi(key_size: u32) -> Vec<u8> {
    let fields = [4_u32, 32, 4, 0, 0x6801, 0x8004, key_size, 1, 0, 0];
    let mut data = vec![2, 0, 2, 0];
    data.extend(fields.map(u32::to_le_bytes).concat());
    data.extend(16_u32.to_le_bytes());
    data.extend(0..32);
    data.extend(20_u32.to_le_bytes());
    data.extend(0..20);
    data
}

fn unsupported_reason(data: Vec<u8>) -> String {
    match detect(data) {
        extract::Selection::Unsupported(found) => found.reason,
        _ => panic!("must be unsupported"),
    }
}

#[test]
fn a_word_document_may_embed_a_workbook() {
    let data = compound_file(&[
        ("WordDocument", 2, [2, 3, NONE], word_document(1)),
        ("0Table", 2, [NONE; 3], rc4_header()),
        ("ObjectPool", 1, [NONE, NONE, 4], Vec::new()),
        ("Workbook", 2, [NONE; 3], vec![9, 8, 0, 0]),
    ]);
    let found = run("oldoffice", &artifact(data.clone()), Tool::John).unwrap();
    assert!(found[0].starts_with("$oldoffice$1*000102"));
    assert!(matches!(
        detect(data),
        extract::Selection::Unique(found) if found.slug() == "oldoffice"
    ));
}

#[test]
fn word_protections_without_a_hash_are_named() {
    let document = |document: Vec<u8>, table: Vec<u8>| {
        compound_file(&[
            ("WordDocument", 2, [2, NONE, NONE], document),
            ("0Table", 2, [NONE; 3], table),
        ])
    };
    let plain = document(word_document(0), rc4_header());
    assert!(unsupported_reason(plain).contains("not encrypted"));
    let obfuscated = document(word_document(0x81), rc4_header());
    assert!(unsupported_reason(obfuscated).contains("XOR"));
    let mut word95 = word_document(1);
    word95[0] = 0xdc;
    assert!(unsupported_reason(document(word95, Vec::new())).contains("XOR"));

    let mut word95_plain = word_document(0);
    word95_plain[0] = 0xdc;
    assert!(unsupported_reason(document(word95_plain, Vec::new())).contains("not encrypted"));
    let rc4_56 = document(word_document(1), cryptoapi(56));
    assert!(unsupported_reason(rc4_56).contains("56-bit"));

    let rc4_128 = document(word_document(1), cryptoapi(128));
    let found = run("oldoffice", &artifact(rc4_128.clone()), Tool::John).unwrap();
    assert!(found[0].starts_with("$oldoffice$4*"), "{}", found[0]);
    let mut cut = rc4_128;
    cut.truncate(cut.len() - 100);
    assert_eq!(run("oldoffice", &artifact(cut), Tool::John).unwrap(), found);
}

#[test]
fn excel_records_are_checked_and_old_workbooks_named() {
    let book =
        |name: &'static str, record: &[u8]| compound_file(&[(name, 2, [NONE; 3], record.to_vec())]);
    let short = book("Workbook", &[0x2f, 0, 5, 0, 1, 0, 2, 0, 0]);
    let reason = failure("oldoffice", &artifact(short));
    assert!(reason.contains("truncated"), "{reason}");
    let old = book("Book", &[0x2f, 0, 4, 0, 1, 2, 3, 4]);
    assert!(unsupported_reason(old).contains("XOR"));
}

#[test]
fn a_presentation_saved_again_keeps_its_encryption_record() {
    // The container at 0, then the first edit with its directory, and a newer
    // edit whose directory starts at another ID.
    let mut document = vec![0x0f, 0, 0x14, 0x2f, 0, 0, 0, 0];
    document.extend(cryptoapi(40));
    let edit = |document: &mut Vec<u8>, last: u32, first: u32, offset: u32| {
        let directory = u32::try_from(document.len()).unwrap();
        document.extend([0, 0, 0x72, 0x17, 8, 0, 0, 0]);
        document.extend((first | 1 << 20).to_le_bytes());
        document.extend(offset.to_le_bytes());
        let at = u32::try_from(document.len()).unwrap();
        document.extend([0, 0, 0xf5, 0x0f, 32, 0, 0, 0]);
        document.extend(
            [0, 0, last, directory, 1, 9, 0, 7]
                .map(u32::to_le_bytes)
                .concat(),
        );
        at
    };
    let first = edit(&mut document, 0, 7, 0);
    let second = edit(&mut document, first, 3, 0xffff);
    let user = [vec![0; 16], second.to_le_bytes().to_vec(), vec![0; 4]].concat();
    let data = compound_file(&[
        ("PowerPoint Document", 2, [2, NONE, NONE], document),
        ("Current User", 2, [NONE; 3], user),
    ]);
    let found = run("oldoffice", &artifact(data), Tool::John).unwrap();
    assert!(found[0].starts_with("$oldoffice$3*000102"), "{}", found[0]);
}

#[test]
fn one_response_shared_by_many_messages_is_read_once() {
    // Copies of the header, each with another length of the user name, all
    // point at the data behind the last of them.
    let user = "u".repeat(50);
    let message = ntlm_authenticate(&user, &[0x11; 64]);
    let header = &message[..64];
    let mut frame = Vec::new();
    for copy in 0..50_u16 {
        let mut header = header.to_vec();
        header[36..38].copy_from_slice(&(2 * (copy + 1)).to_le_bytes());
        for field in [12, 20, 28, 36] {
            let offset = u32::from_le_bytes(header[field + 4..field + 8].try_into().unwrap());
            let moved = offset + 64 * u32::from(49 - copy);
            header[field + 4..field + 8].copy_from_slice(&moved.to_le_bytes());
        }
        frame.extend(header);
    }
    frame.extend(&message[64..]);
    let input = capture(&[
        tcp(1001, 445, true, 1, &ntlm_challenge([0x11; 8])),
        tcp(1001, 445, false, 1, &frame),
    ]);
    assert_eq!(run("netntlmv2", &input, Tool::John).unwrap().len(), 1);
}

#[test]
fn kerberos_exports_report_what_they_leave_out() {
    let key = "aa".repeat(32);
    let text = format!(
        "SAM Username         : alice\n* Primary:Kerberos-Newer-Keys *\n    \
         Default Salt : EXAMPLE.COMalice\n    Credentials\n      \
         aes256_hmac       (4096) : {key}\n\n\
         bob:aes256-cts-hmac-sha1-96:{key}\n\
         carol:aes256-cts-hmac-sha1-96:aabbcc\n12:17:45\n"
    );
    let wide: Vec<u8> = format!("\u{feff}{text}")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    for data in [text.clone().into_bytes(), wide] {
        let input = artifact(data);
        assert_eq!(run("krb5db-aes", &input, Tool::John).unwrap().len(), 1);
        let notes = input.take_skipped().join("; ");
        assert!(notes.contains("--opt realm="), "{notes}");
    }
    let realm = with_option(artifact(text), "realm", "EXAMPLE.COM");
    assert_eq!(run("krb5db-aes", &realm, Tool::John).unwrap().len(), 2);
    assert!(realm.take_skipped()[0].contains("wrong length"));
}

#[test]
fn bitwarden_salts_are_lower_case_and_old_clients_have_an_option() {
    let data = String::from_utf8(fixture("bitwarden-master-hash/data.json")).unwrap();
    let upper = data.replace("noreply@hashcat.net", "NoReply@Hashcat.net");
    let expected = lines("bitwarden-master-hash/data.hash");
    let slug = "bitwarden-master-hash";
    assert_eq!(
        run(slug, &artifact(upper), Tool::Hashcat).unwrap(),
        expected
    );
    let mut options = ExtractOptions::new();
    options.set("legacy", None);
    let old = run(slug, &artifact(data).with_options(options), Tool::Hashcat).unwrap();
    assert_eq!(old, [expected[0].replacen("*2*", "*1*", 1)]);
}

#[test]
fn java_stores_without_a_readable_key_are_told_apart() {
    let reason = unsupported_reason(fixture("jks-private-key/keystore.jceks"));
    assert!(reason.contains("JCEKS"), "{reason}");
    let mut trust_store = vec![0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2];
    trust_store.extend(b"\0\x02ca\0\0\0\0\0\0\0\0\0\x05X.509\0\0\0\x03\x30\x01\0");
    trust_store.extend([0; 20]);
    let stored = failure("jks-private-key", &artifact(trust_store.clone()));
    assert!(stored.contains("no private key entries"), "{stored}");
    assert_eq!(probe("jks-private-key", &artifact(trust_store)), Probe::No);
}

#[test]
fn an_enc_data_vault_index_is_read_by_its_header() {
    let index = fixture("encdatavault-md5/index-v3.dat");
    let alone = Artifact::from_bytes("vaultheader.bin", index.clone());
    assert!(matches!(
        probe("encdatavault-md5", &alone),
        Probe::Maybe(reason) if reason.contains("--companion keychain=")
    ));
    let keychain = MemorySource::from(fixture("encdatavault-md5/keychain-v3.dat"));
    let both = Artifact::from_bytes("vaultheader.bin", index).with_member("keychain", keychain);
    assert_eq!(
        run("encdatavault-md5", &both, Tool::John).unwrap(),
        lines("encdatavault-md5/index-v3.hash")
    );
}

#[test]
fn a_sparse_bundle_token_asks_for_its_first_band() {
    let data = fixture("apple-dmg-v2-3des/sample.dmg");
    let offset = u64::from_be_bytes(data[64..72].try_into().unwrap());
    let token = data[..usize::try_from(offset).unwrap()].to_vec();
    assert!(matches!(
        probe("apple-dmg-v2-3des", &artifact(token)),
        Probe::Maybe(reason) if reason.contains("bands/0")
    ));
}

#[test]
fn certificates_are_not_taken_for_a_pse() {
    let certificate = der(0x30, &der(0x30, &[0xa0, 3, 2, 1, 2, 2, 1, 5]));
    assert_eq!(probe("sappse", &artifact(certificate)), Probe::No);
}

#[test]
fn a_wrapped_as400_profile_is_reported() {
    let mut data = fixture("as400/profile.bin");
    data[100] = 0x11;
    assert!(failure("as400-des", &artifact(data)).contains("wrapped"));
}

#[test]
fn mac_volumes_are_detected_in_partitions() {
    for (slug, file) in [
        ("apfs", "apfs/sample.img"),
        ("filevault2", "filevault2/sample.img"),
    ] {
        let mut disk = disk_with(&[]);
        disk.resize(8 << 20, 0);
        disk[0x1be + 8..0x1be + 12].copy_from_slice(&(16_384_u32).to_le_bytes());
        disk.extend(fixture(file));
        assert!(
            matches!(detect(disk), extract::Selection::Unique(found) if found.slug() == slug),
            "{slug}"
        );
    }
}

#[test]
fn a_telegram_profile_without_a_passcode_is_named() {
    // Keys sealed with an empty passcode under the salt 00 to 1f, in the scheme
    // that telegram2john.py undoes, before and after Desktop 2.1.14.
    for (version, key) in [
        (
            1_003_008_u32,
            concat!(
                "3817ea59ea8b57c9bef574e3927c5c9f7591dff44dc986d5953972a9672dbf9e7f36c68ae8d43eded49d87319adb6453",
                "480c1babaa6485f4d444d2696f87775095828c0752a32ccf2d2d6cbd49163c8eb99cd710cd66aec799119eb244ff01e2",
                "1b77723481ee50b6f6bc6b9edf81e041ce0a90d365914d9449ee9465016f2b36de51d9ea13d28b7566e0e65255e4ef94",
                "7fd13bbe49d9e091faa848a781a3c883b89b54fe4c3f85712d720b6bf1bb5607a945fec6c60ef1a5801f8131b3ba77ad",
                "880e0d465c476d630010aee7b3e3d4b775c5ec2bceef3f66f1fdbf184959ae2fc7445105ce380d32bcc17c649661f8b4",
                "3cd6a89000b1b07a54634d97335439175a8a60ee768666f67179b2604e3feb7681e6faecfb017ab580eea68c0dd24d41",
            ),
        ),
        (
            5_010_001,
            concat!(
                "3817ea59ea8b57c9bef574e3927c5c9faab7d12b20432f504c9c92645f0600ebe4670d5a28307c2a3450279abf458052",
                "163fec2f9ae871861df99b0bd37af1fc79573e21eabfce0945f9ee732fe0dd4c51a299f60c2ae92bcc5bf5a10c5b3f9a",
                "b55bc5084d09332e7595f0101925427abd285e4ca6bc5fc6195426d15aa4d8e4193c3862590ead1463296472247b972f",
                "ee09c6b4158ddb250dbc4fe92ee52973fb0714222f4d7f05967754a8024f33ec802840aec3a581ef8fae6c76269dc89b",
                "e8438f54c9ca8c1623ef1cddb1296286bc5bc39501a3e30ab05a93f6b1e567a035459160bce26e1f6f69558c4e9ddccf",
                "5813314826d384fdb6e5cab9d90ad198766eb15eafe1af7a00efe81a32049515d70f0bf3f331641dbed66930482bc278",
            ),
        ),
    ] {
        let mut data = b"TDF$".to_vec();
        data.extend(version.to_le_bytes());
        data.extend(32_u32.to_be_bytes());
        data.extend(0..32);
        data.extend(288_u32.to_be_bytes());
        data.extend(hex::decode(key).unwrap());
        assert!(unsupported_reason(data).contains("without a local passcode"));
    }
}

#[test]
fn a_large_bitwarden_file_is_a_candidate() {
    let data = String::from_utf8(fixture("bitwarden-master-hash/data.json")).unwrap();
    let large = data.replacen(
        '{',
        &format!("{{\"padding\":\"{}\",", "x".repeat(3 << 20)),
        1,
    );
    let at_end = matches!(
        detect(large),
        extract::Selection::Unique(found) if found.slug() == "bitwarden-master-hash"
    );
    assert!(!at_end, "the start of the file does not name an account");
    let large = data.replacen(
        "\n}",
        &format!(",\"padding\":\"{}\"}}", "x".repeat(3 << 20)),
        1,
    );
    let extract::Selection::Unconfirmed(found) = detect(large) else {
        panic!("must be a candidate");
    };
    assert!(
        found
            .iter()
            .any(|found| found.extractor.slug() == "bitwarden-master-hash")
    );
}

#[test]
fn a_telegram_passcode_of_a_newer_scheme_is_named() {
    let mut data = b"TDF$".to_vec();
    data.extend(5_010_001_u32.to_le_bytes());
    data.extend(32_u32.to_be_bytes());
    data.extend([7; 32]);
    data.extend(0_u32.to_be_bytes());
    data.extend(48_u32.to_be_bytes());
    data.extend([8; 48]);
    data.extend(16_u32.to_be_bytes());
    data.extend([0x4b44_3200_u32, 2, 1, 1].map(u32::to_be_bytes).concat());
    data.extend([0; 16]);
    assert!(unsupported_reason(data).contains("Argon2"));
}

#[test]
fn the_second_header_of_a_core_storage_volume_is_no_volume() {
    let mut data = fixture("filevault2/sample.img");
    let header = data[..512].to_vec();
    data.extend(header);
    let input = artifact(data);
    assert_eq!(run("filevault2", &input, Tool::Hashcat).unwrap().len(), 1);
    assert_eq!(input.take_skipped(), Vec::<String>::new());
}

#[test]
fn sap_pse_version_4_has_no_encrypted_pin() {
    let data = fixture("sappse/encrypted-v4.pse");
    let version_4 = replaced(&data, &[2, 2, 1, 0], &[2, 2, 0, 4]);
    assert!(unsupported_reason(version_4).contains("version 4"));
}
