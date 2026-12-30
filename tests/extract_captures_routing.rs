//! Signed routing and management packets, and logins of single protocols,
//! that differ from the plain fixtures.

use omniex::extract::{self, Artifact, ExtractError, ExtractOptions, MemorySource, Probe};
use omniex::{Mode, RenderOptions, Tool};

const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [10, 0, 0, 2];

const TCP: u8 = 6;
const UDP: u8 = 17;
const EIGRP: u8 = 88;
const OSPF: u8 = 89;

fn capture(packets: &[Vec<u8>]) -> Vec<u8> {
    let mut data = 0xa1b2_c3d4_u32.to_le_bytes().to_vec();
    data.extend([2, 0, 4, 0]);
    data.extend([0; 8]);
    data.extend(262_144_u32.to_le_bytes());
    data.extend(101_u32.to_le_bytes());
    for packet in packets {
        let length = u32::try_from(packet.len()).unwrap().to_le_bytes();
        data.extend([0; 8]);
        data.extend(length);
        data.extend(length);
        data.extend(packet);
    }
    data
}

fn artifact(packets: &[Vec<u8>]) -> Artifact {
    Artifact::from_bytes("routing.pcap", capture(packets))
}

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

fn ipv6(protocol: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
    packet.extend([protocol, 64]);
    packet.extend([0xfe; 16]);
    packet.extend([0xfd; 16]);
    packet.extend(payload);
    packet
}

fn udp(ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let mut data = ports.0.to_be_bytes().to_vec();
    data.extend(ports.1.to_be_bytes());
    data.extend(u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    data.extend([0, 0]);
    data.extend(payload);
    data
}

fn sent(protocol: u8, payload: &[u8]) -> Vec<u8> {
    ip(protocol, CLIENT, SERVER, payload)
}

fn segment(ports: (u16, u16), sequence: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut data = ports.0.to_be_bytes().to_vec();
    data.extend(ports.1.to_be_bytes());
    data.extend(sequence.to_be_bytes());
    data.extend([0; 4]);
    data.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    data.extend(payload);
    data
}

/// A TCP connection from a client port; messages are `(from the client, data)`.
fn connection(ports: (u16, u16), messages: &[(bool, Vec<u8>)]) -> Vec<Vec<u8>> {
    let mut sequence = [100u32, 900];
    messages
        .iter()
        .map(|(client, payload)| {
            let next = &mut sequence[usize::from(!client)];
            let packet = if *client {
                ip(TCP, CLIENT, SERVER, &segment(ports, *next, 0x18, payload))
            } else {
                let ports = (ports.1, ports.0);
                ip(TCP, SERVER, CLIENT, &segment(ports, *next, 0x18, payload))
            };
            *next += u32::try_from(payload.len()).unwrap();
            packet
        })
        .collect()
}

fn john(slug: &str, artifact: &Artifact) -> Result<Vec<String>, ExtractError> {
    let options = RenderOptions {
        tool: Tool::John,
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

/// `other` is reported next to a good packet, and is the error alone.
fn reported(slug: &str, good: &[u8], other: &[u8], reason: &str) {
    let mixed = artifact(&[other.to_vec(), good.to_vec()]);
    assert_eq!(john(slug, &mixed).unwrap().len(), 1, "{slug}: {reason}");
    let skipped = mixed.take_skipped();
    assert_eq!(skipped.len(), 1, "{slug}: {skipped:?}");
    assert!(skipped[0].contains(reason), "{slug}: {skipped:?}");
    let error = john(slug, &artifact(&[other.to_vec()])).unwrap_err();
    assert!(error.to_string().contains(reason), "{slug}: {error}");
}

fn ospf(digest: u8) -> Vec<u8> {
    let mut data = vec![0x22; 44 + usize::from(digest)];
    data[0] = 2;
    data[2..4].copy_from_slice(&[0, 44]);
    data[14..16].copy_from_slice(&[0, 2]);
    data[19] = digest;
    sent(OSPF, &data)
}

fn rip(digest: u8, counted: u8) -> Vec<u8> {
    let mut data = vec![2, 2, 0, 0, 0xff, 0xff, 0, 3, 0, 44, 1, counted];
    data.resize(44, 0x33);
    data.extend([0xff, 0xff, 0, 1]);
    data.extend(vec![0x44; usize::from(digest)]);
    sent(UDP, &udp((520, 520), &data))
}

#[test]
fn routing_packets_signed_with_hmac_sha_are_reported() {
    for counted in [16, 20] {
        assert_eq!(
            john("ospf-md5", &artifact(&[rip(16, counted)]))
                .unwrap()
                .len(),
            1
        );
    }
    reported("ospf-md5", &ospf(16), &ospf(32), "HMAC-SHA");
    reported("ospf-md5", &ospf(16), &rip(32, 32), "HMAC-SHA");
}

fn signed_segment(payload: usize) -> Vec<u8> {
    let mut data = segment((179, 40_000), 1, 0x18, &[]);
    data[12] = 0xa0;
    data.extend([19, 18]);
    data.extend([0xcd; 16]);
    data.extend([1, 1]);
    data.extend(vec![3; payload]);
    data
}

fn eigrp(tlvs: &[&[u8]]) -> Vec<u8> {
    let mut data = vec![0; 60];
    data[..2].copy_from_slice(&[2, 5]);
    data[20..28].copy_from_slice(&[0, 2, 0, 40, 0, 2, 0, 16]);
    data[44..60].fill(0xab);
    data.extend(tlvs.concat());
    data
}

#[test]
fn packets_that_the_capture_cut_are_reported() {
    let cut = |packet: Vec<u8>| packet[..packet.len() - 10].to_vec();
    let segment = sent(TCP, &signed_segment(80));
    reported("tcp-md5", &segment, &cut(segment.clone()), "capture cut");
    let hello = sent(EIGRP, &eigrp(&[&[0; 40]]));
    reported("eigrp", &hello, &cut(hello.clone()), "capture cut");
    let mut other = ospf(16);
    other[30] = 9;
    reported("ospf-md5", &ospf(16), &cut(other), "capture cut");
}

#[test]
fn tcp_signatures_over_ipv6_use_its_pseudo_header() {
    let lines = john("tcp-md5", &artifact(&[ipv6(TCP, &signed_segment(4))])).unwrap();
    let start = format!(
        "$tcpmd5${}{}0000002c0000000600b39c40",
        "fe".repeat(16),
        "fd".repeat(16)
    );
    assert!(lines[0].starts_with(&start), "{}", lines[0]);
}

/// The TLVs of a hello from John's EIGRP samples, by type.
const PARAMETERS: &[u8] = &[0, 1, 0, 12, 1, 0, 1, 0, 0, 0, 0, 15];
const VERSION: &[u8] = &[0, 4, 0, 8, 5, 0, 3, 0];
const PEERS: &[u8] = &[0, 0xf5, 0, 12, 0, 0, 0, 4, 0, 0, 0, 0];
const SEQUENCE: &[u8] = &[0, 3, 0, 9, 4, 10, 0, 0, 1];
const NEXT: &[u8] = &[0, 5, 0, 8, 0, 0, 0, 7];

#[test]
fn eigrp_digests_cover_the_packet_up_to_its_last_20_bytes() {
    let extra = |tlvs: &[&[u8]]| {
        let lines = john("eigrp", &artifact(&[sent(EIGRP, &eigrp(tlvs))])).unwrap();
        let fields: Vec<&str> = lines[0].split('$').collect();
        format!("{} {}", fields[4], fields[5])
    };
    assert_eq!(extra(&[PARAMETERS, VERSION]), "0 x");
    assert_eq!(
        extra(&[PARAMETERS, VERSION, PEERS]),
        "1 0001000c010001000000000f"
    );
    // The third test vector of John's format.
    assert_eq!(
        extra(&[PARAMETERS, VERSION, PEERS, SEQUENCE, NEXT]),
        "1 0001000c010001000000000f000400080500030000f5000c0000000400"
    );
}

#[test]
fn eigrp_over_ipv6_leaves_the_address_out() {
    let packet = eigrp(&[PARAMETERS, VERSION]);
    let lines = john("eigrp", &artifact(&[ipv6(EIGRP, &packet)])).unwrap();
    assert!(!lines[0].contains(':'), "{}", lines[0]);

    let mut sha256 = eigrp(&[&[0; 40]]);
    sha256[24..28].copy_from_slice(&[0, 3, 0, 32]);
    let good = sent(EIGRP, &sha256);
    reported("eigrp", &good, &ipv6(EIGRP, &sha256), "IPv6");
}

#[test]
fn hsrp_reads_its_ipv6_port_and_glbp() {
    let mut group = vec![1, 40];
    group.extend([4; 40]);
    group.extend([4, 28]);
    group.extend([5; 28]);
    let packet = ipv6(UDP, &udp((2029, 2029), &group));
    let plain = sent(UDP, &udp((1985, 1985), &group));
    assert_eq!(
        john("hsrp", &artifact(&[packet])),
        john("hsrp", &artifact(std::slice::from_ref(&plain)))
    );

    // Header, authentication TLV with an MD5 key chain, hello TLV.
    let mut hello = vec![1, 0, 0, 1, 0, 0, 2, 0, 0, 0, 0, 1];
    hello.extend([3, 24, 3, 20, 0, 0, 0, 9]);
    hello.extend([0xd1; 16]);
    hello.extend([1, 6, 0xaa, 0xbb, 0xcc, 0xdd]);
    let lines = john("hsrp", &artifact(&[sent(UDP, &udp((3222, 3222), &hello))])).unwrap();
    assert_eq!(
        lines,
        [format!(
            "$hsrp${}0a000001{}0106aabbccdd${}",
            hex::encode(&hello[..20]),
            "00".repeat(12),
            "d1".repeat(16)
        )]
    );
}

#[test]
fn vrrp_is_read_with_ciscos_md5_authentication() {
    // Header with the authentication type at 4 and the interval at 5, address,
    // authentication data, four more bytes and the digest.
    let mut packet = vec![0x21, 1, 100, 1, 254, 1, 0xaa, 0xbb, 10, 0, 0, 9];
    packet.extend([0; 12]);
    packet.extend([0xd1; 16]);
    let lines = john("hsrp", &artifact(&[sent(112, &packet)])).unwrap();
    let covered = format!("21016401fe0100000a000009{}", "00".repeat(8));
    assert_eq!(lines, [format!("$hsrp${covered}${}", "d1".repeat(16))]);

    let mut plain = packet.clone();
    plain[4..6].copy_from_slice(&[1, 254]);
    assert_eq!(probe("hsrp", &artifact(&[sent(112, &plain)])), Probe::No);

    let mut two = packet.clone();
    two[3] = 2;
    two.splice(12..12, [10, 0, 0, 10]);
    reported(
        "hsrp",
        &sent(112, &packet),
        &sent(112, &two),
        "not one address",
    );
}

#[test]
fn ntp_replies_with_a_symmetric_key_are_not_ms_sntp() {
    let reply = |key: [u8; 4]| {
        let mut data = vec![0x24; 48];
        data.extend(key);
        data.extend([0x5e; 16]);
        artifact(&[ip(UDP, SERVER, CLIENT, &udp((123, 123), &data))])
    };
    let account = 1104u32.to_le_bytes();
    assert!(matches!(probe("sntp-ms", &reply(account)), Probe::Yes(_)));
    // The top bit selects the account's previous password.
    let previous = (1104u32 | 1 << 31).to_le_bytes();
    assert!(matches!(probe("sntp-ms", &reply(previous)), Probe::Yes(_)));
    let builtin = 500u32.to_le_bytes();
    assert!(matches!(probe("sntp-ms", &reply(builtin)), Probe::Maybe(_)));
    let key_number = reply(1u32.to_be_bytes());
    assert_eq!(probe("sntp-ms", &key_number), Probe::No);
    assert!(john("sntp-ms", &key_number).is_err());
}

fn access_request(user: &str, password: u8) -> Vec<u8> {
    let mut data = vec![1, 9, 0, 0];
    data.extend([password ^ 0xff; 16]);
    data.extend([1, u8::try_from(2 + user.len()).unwrap()]);
    data.extend(user.bytes());
    data.extend([2, 18]);
    data.extend([password; 16]);
    let length = u16::try_from(data.len()).unwrap();
    data[2..4].copy_from_slice(&length.to_be_bytes());
    data
}

fn radius(requests: &[Vec<u8>], member: &str, secret: &str) -> Artifact {
    let packets: Vec<_> = requests
        .iter()
        .map(|request| sent(UDP, &udp((40_000, 1812), request)))
        .collect();
    artifact(&packets).with_member(member, MemorySource::from(secret.as_bytes().to_vec()))
}

#[test]
fn a_known_radius_password_belongs_to_one_user() {
    let requests = [access_request("alice", 0xa1), access_request("bob", 0xb0)];
    let known = || radius(&requests, "radius-password", "known-pw");
    let error = john("radius", &known()).unwrap_err().to_string();
    assert!(error.contains("--opt user="), "{error}");
    let mut options = ExtractOptions::new();
    options.set("user", Some("bob".to_owned()));
    let lines = john("radius", &known().with_options(options)).unwrap();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].ends_with(&"b0".repeat(16)), "{}", lines[0]);
    // The shared secret is the same for everybody.
    let shared = radius(&requests, "radius-secret", "s3cret");
    assert_eq!(john("radius", &shared).unwrap().len(), 2);
}

#[test]
fn radius_padding_is_ignored_and_a_star_refused() {
    let mut padded = access_request("alice", 0xa1);
    padded.extend([0; 4]);
    let artifact = radius(&[padded.clone()], "radius-secret", "s3cret");
    assert_eq!(john("radius", &artifact).unwrap().len(), 1);
    let error = john("radius", &radius(&[padded], "radius-secret", "om*niex")).unwrap_err();
    assert!(error.to_string().contains("`*`"), "{error}");
}

#[test]
fn long_tacacs_replies_are_for_john_only() {
    for (length, hashcat) in [(128usize, true), (129, false)] {
        let mut reply = vec![0xc0, 1, 2, 0, 1, 2, 3, 4];
        reply.extend(u32::try_from(length).unwrap().to_be_bytes());
        reply.extend(vec![0x77; length]);
        let packets = connection((40_000, 49), &[(false, reply)]);
        let extractor = extract::by_slug("tacacs-plus").unwrap();
        let values = extract::run(extractor, &artifact(&packets)).unwrap();
        let modes = values[0].modes();
        assert_eq!(modes.contains(&Mode::Hashcat(16100)), hashcat, "{length}");
        assert!(modes.contains(&Mode::John("tacacs-plus")));
    }
}

#[test]
fn only_the_greeting_holds_the_apop_challenge() {
    let digest = "0123456789abcdef".repeat(2);
    let packets = connection(
        (40_000, 110),
        &[
            (false, b"+OK ready <1.2@example.org>\r\n".to_vec()),
            (true, b"CAPA\r\n".to_vec()),
            (false, b"+OK list for <mail.example.org>\r\n.\r\n".to_vec()),
            (true, format!("APOP user {digest}\r\n").into_bytes()),
        ],
    );
    let values = extract::run(extract::by_slug("pop3-apop").unwrap(), &artifact(&packets)).unwrap();
    let line = values[0].render(&RenderOptions::default()).unwrap();
    assert!(line.contains("<1.2@example.org>"), "{line}");
}

fn vnc(ports: (u16, u16), tight: bool, version: &str, fill: u8) -> Vec<Vec<u8>> {
    let mut messages = vec![
        (false, format!("RFB {version}\n").into_bytes()),
        (true, b"RFB 003.008\n".to_vec()),
        (false, if tight { vec![2, 16, 2] } else { vec![1, 2] }),
        (true, vec![if tight { 16 } else { 2 }]),
    ];
    if tight {
        messages.push((false, vec![0, 0, 0, 0, 0, 0, 0, 1]));
        messages.push((false, b"\0\0\0\x02STDVVNCAUTH_".to_vec()));
        messages.push((true, vec![0, 0, 0, 2]));
    }
    messages.push((false, vec![fill; 16]));
    messages.push((true, vec![!fill; 16]));
    connection(ports, &messages)
}

#[test]
fn vnc_handshakes_are_followed_by_connection() {
    let line = |fill: u8| {
        format!(
            "$vnc$*{}*{}",
            format!("{fill:02X}").repeat(16),
            format!("{:02X}", !fill).repeat(16)
        )
    };
    let found = |packets: &[Vec<u8>]| {
        let mut lines = john("vnc", &artifact(packets)).unwrap();
        lines.sort();
        lines
    };
    assert_eq!(
        found(&vnc((40_000, 5900), true, "003.008", 0x11)),
        [line(0x11)]
    );
    for version in ["003.008", "004.001", "005.000", "003.889"] {
        let packets = vnc((40_000, 15_900), false, version, 0x22);
        assert_eq!(found(&packets), [line(0x22)], "{version}");
    }
    // Two interleaved sessions, then one that uses the first one's ports.
    let first = vnc((40_000, 5900), false, "003.008", 0x11);
    let second = vnc((40_001, 5900), false, "003.008", 0x22);
    let mut packets: Vec<_> = first
        .into_iter()
        .zip(second)
        .flat_map(|(first, second)| [first, second])
        .collect();
    let syn = |client: bool| {
        let (ports, source, destination) = if client {
            ((40_000, 5900), CLIENT, SERVER)
        } else {
            ((5900, 40_000), SERVER, CLIENT)
        };
        let sequence = if client { 99 } else { 899 };
        ip(TCP, source, destination, &segment(ports, sequence, 2, &[]))
    };
    packets.extend([syn(true), syn(false)]);
    packets.extend(vnc((40_000, 5900), false, "003.008", 0x33));
    assert_eq!(found(&packets), [line(0x11), line(0x22), line(0x33)]);
}

/// A TNS data packet, whose length takes four bytes in newer versions.
fn tns(wide: bool, fields: &[(&str, usize)]) -> Vec<u8> {
    let mut data = vec![0, 0, 0, 0, 6, 0, 0, 0];
    for (name, bytes) in fields {
        data.extend(name.bytes().chain([0]));
        data.extend("AB".repeat(*bytes).bytes().chain([0]));
    }
    let length = u16::try_from(data.len()).unwrap().to_be_bytes();
    let at = if wide { 2 } else { 0 };
    data[at..at + 2].copy_from_slice(&length);
    data
}

fn oracle(wide: bool) -> Vec<Vec<u8>> {
    connection(
        (40_000, 1521),
        &[
            (
                false,
                tns(wide, &[("AUTH_SESSKEY", 48), ("AUTH_VFR_DATA", 10)]),
            ),
            (
                true,
                tns(wide, &[("AUTH_SESSKEY", 48), ("AUTH_PASSWORD", 32)]),
            ),
        ],
    )
}

#[test]
fn oracle_logins_survive_other_streams_and_both_length_forms() {
    for wide in [false, true] {
        assert_eq!(john("o5logon", &artifact(&oracle(wide))).unwrap().len(), 1);
    }
    let dns = [0, 30, 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0].to_vec();
    let mut packets = connection((40_001, 53), &[(true, dns)]);
    packets.extend(oracle(false));
    let mixed = artifact(&packets);
    assert_eq!(john("o5logon", &mixed).unwrap().len(), 1);
    assert!(mixed.take_skipped().is_empty());

    let damaged = connection(
        (40_002, 1521),
        &[(true, tns(false, &[("X", 900)])[..99].to_vec())],
    );
    let mixed = artifact(&[damaged, oracle(false)].concat());
    assert_eq!(john("o5logon", &mixed).unwrap().len(), 1);
    assert!(mixed.take_skipped()[0].contains("end inside a packet"));
}

#[test]
fn repeated_oracle_names_are_searched_once() {
    let fields = vec![("AUTH_SESSKEY", 0); 4500];
    let packets = connection((40_000, 1521), &[(false, tns(false, &fields))]);
    let started = std::time::Instant::now();
    let _ = john("o5logon", &artifact(&packets));
    assert!(started.elapsed().as_secs() < 5);
}

#[test]
fn small_captures_do_not_multiply_shared_values() {
    let text = |key: &str, value: String| {
        let mut data = format!("{key}={value}").into_bytes();
        data.push(0);
        let mut pdu = vec![0; 48];
        pdu[4..8].copy_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        pdu.extend(data);
        pdu.resize(pdu.len().next_multiple_of(4), 0);
        pdu
    };
    let mut messages = vec![(
        false,
        text("CHAP_I", format!("1\0CHAP_C=0x{}", "ab".repeat(20_000))),
    )];
    messages.extend((0..200u32).map(|index| (true, text("CHAP_R", format!("0x{index:032x}")))));
    let error = john(
        "iscsi-chap",
        &artifact(&connection((40_000, 3260), &messages)),
    );
    assert!(error.unwrap_err().to_string().contains("over 128 bytes"));

    let greeting = format!("+OK <{}>\r\n", "a".repeat(2000));
    let mut messages = vec![(false, greeting.into_bytes())];
    messages.push((
        true,
        format!("APOP user {}\r\n", "0a".repeat(16)).into_bytes(),
    ));
    let packets = connection((40_000, 110), &messages);
    assert!(john("pop3-apop", &artifact(&packets)).is_err());
}

/// An aggressive-mode exchange (RFC 2409, section 5.4) with a hash of a size.
fn ike(cookie: u8, hash: usize) -> [Vec<u8>; 2] {
    let message = |responder: u8, payloads: &[(u8, usize)]| {
        let mut data = vec![cookie; 8];
        data.extend([responder; 8]);
        data.extend([payloads[0].0, 0x10, 4, 0, 0, 0, 0, 0]);
        data.extend([0; 4]);
        for (index, (kind, length)) in payloads.iter().enumerate() {
            let next = payloads.get(index + 1).map_or(0, |(kind, _)| *kind);
            data.extend([next, 0]);
            data.extend(u16::try_from(4 + length).unwrap().to_be_bytes());
            data.extend(vec![*kind; *length]);
        }
        let length = u32::try_from(data.len()).unwrap();
        data[24..28].copy_from_slice(&length.to_be_bytes());
        udp((500, 500), &data)
    };
    [
        ip(
            UDP,
            CLIENT,
            SERVER,
            &message(0, &[(1, 48), (4, 128), (10, 20), (5, 8)]),
        ),
        ip(
            UDP,
            SERVER,
            CLIENT,
            &message(7, &[(1, 48), (4, 128), (10, 20), (5, 8), (8, hash)]),
        ),
    ]
}

#[test]
fn ike_exchanges_with_longer_hashes_are_reported() {
    let mixed = artifact(&[ike(1, 20), ike(2, 32)].concat());
    assert_eq!(john("ike-psk", &mixed).unwrap().len(), 1);
    assert!(mixed.take_skipped()[0].contains("other than MD5 and SHA-1"));
    let only = artifact(&ike(2, 32));
    assert!(matches!(probe("ike-psk", &only), Probe::Maybe(_)));
    assert!(john("ike-psk", &only).is_err());
}

#[test]
fn a_der_sequence_with_a_number_is_not_snmp() {
    let file = |data: &[u8]| Artifact::from_bytes("key.der", data.to_vec());
    for (label, key) in [
        ("another version", &[0x30, 6, 2, 1, 7, 2, 1, 1][..]),
        ("RSA", &[0x30, 6, 2, 1, 0, 2, 1, 1]),
        ("PKCS#8", &[0x30, 7, 2, 1, 0, 0x30, 2, 5, 0]),
        ("EC", &[0x30, 12, 2, 1, 1, 4, 1, 9, 0xa0, 4, 6, 2, 0x2a, 3]),
    ] {
        assert_eq!(probe("snmpv3", &file(key)), Probe::No, "{label}");
    }
    let request = [0x30, 11, 2, 1, 1, 4, 1, b'c', 0xa0, 3, 2, 1, 5];
    assert!(matches!(probe("snmpv3", &file(&request)), Probe::Maybe(_)));
}
