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
