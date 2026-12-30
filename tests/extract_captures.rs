//! Network captures: link types, tunnels, damaged records and logins whose
//! packets differ from the plain fixtures.

use omniex::extract::{self, Artifact, ExtractError, Probe, Selection};
use omniex::{RenderOptions, Tool};

const ETHERNET: u32 = 1;

fn capture(link_type: u32, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut data = 0xa1b2_c3d4_u32.to_le_bytes().to_vec();
    data.extend([2, 0, 4, 0]);
    data.extend([0; 8]);
    data.extend(262_144_u32.to_le_bytes());
    data.extend(link_type.to_le_bytes());
    for frame in frames {
        let length = u32::try_from(frame.len()).unwrap().to_le_bytes();
        data.extend([0; 8]);
        data.extend(length);
        data.extend(length);
        data.extend(frame);
    }
    data
}

fn artifact(link_type: u32, frames: &[Vec<u8>]) -> Artifact {
    Artifact::from_bytes("capture.pcap", capture(link_type, frames))
}

fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![2; 12];
    frame.extend(ethertype.to_be_bytes());
    frame.extend(payload);
    frame
}

fn render(slug: &str, artifact: &Artifact, tool: Tool) -> Result<Vec<String>, ExtractError> {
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

fn john(slug: &str, artifact: &Artifact) -> Vec<String> {
    render(slug, artifact, Tool::John).unwrap_or_else(|error| panic!("{slug}: {error}"))
}

fn probe(slug: &str, artifact: &Artifact) -> Probe {
    extract::by_slug(slug).unwrap().probe(artifact)
}

/// The extractor auto-detection picks, or the slugs it cannot choose from.
fn detected(artifact: &Artifact) -> Vec<&'static str> {
    match extract::select(extract::EXTRACTORS, artifact) {
        Selection::Unique(extractor) => vec![extractor.slug()],
        Selection::Ambiguous(candidates) => candidates
            .iter()
            .map(|candidate| candidate.extractor.slug())
            .collect(),
        _ => Vec::new(),
    }
}

fn pppoe(ppp: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x11, 0, 0, 1];
    payload.extend(u16::try_from(ppp.len()).unwrap().to_be_bytes());
    payload.extend(ppp);
    ethernet(0x8864, &payload)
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

const CLIENT: [u8; 4] = [10, 0, 0, 1];
const SERVER: [u8; 4] = [10, 0, 0, 2];

fn segment(ports: (u16, u16), sequence: u32, payload: &[u8]) -> Vec<u8> {
    let mut data = ports.0.to_be_bytes().to_vec();
    data.extend(ports.1.to_be_bytes());
    data.extend(sequence.to_be_bytes());
    data.extend([0; 4]);
    data.extend([0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    data.extend(payload);
    data
}

/// A TCP connection from port 40000 of the client to a server port, whose
/// messages `(from the client, payload)` have the sequence numbers they need.
fn connection(port: u16, messages: &[(bool, Vec<u8>)]) -> Vec<Vec<u8>> {
    let mut sequence = [1000u32, 5000];
    messages
        .iter()
        .map(|(client, payload)| {
            let next = &mut sequence[usize::from(!client)];
            let packet = if *client {
                ip(6, CLIENT, SERVER, &segment((40_000, port), *next, payload))
            } else {
                ip(6, SERVER, CLIENT, &segment((port, 40_000), *next, payload))
            };
            *next += u32::try_from(payload.len()).unwrap();
            ethernet(0x0800, &packet)
        })
        .collect()
}

/// An iSCSI login PDU (RFC 7143, section 11.12) with the given text keys.
fn iscsi(keys: &[(&str, String)]) -> Vec<u8> {
    let mut data = Vec::new();
    for (key, value) in keys {
        data.extend(format!("{key}={value}\0").bytes());
    }
    let mut pdu = vec![0; 48];
    pdu[0] = 0x43;
    pdu[4..8].copy_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
    pdu.extend(&data);
    pdu.resize(pdu.len().next_multiple_of(4), 0);
    pdu
}

fn iscsi_challenge(id: u8, challenge: &[u8]) -> Vec<(&'static str, String)> {
    vec![
        ("CHAP_I", id.to_string()),
        ("CHAP_C", format!("0x{}", hex::encode(challenge))),
    ]
}

fn iscsi_response(name: &str, response: [u8; 16]) -> Vec<(&'static str, String)> {
    vec![
        ("CHAP_N", name.to_owned()),
        ("CHAP_R", format!("0x{}", hex::encode(response))),
    ]
}

#[test]
fn iscsi_logins_are_detected_as_one_type() {
    for length in [8, 16, 24, 32] {
        let mut challenge = vec![("CHAP_A", "5".to_owned())];
        challenge.extend(iscsi_challenge(17, &vec![0x5a; length]));
        let frames = connection(
            3260,
            &[
                (false, iscsi(&challenge)),
                (true, iscsi(&iscsi_response("initiator", [0xab; 16]))),
            ],
        );
        let artifact = artifact(ETHERNET, &frames);
        // hashcat reads 16 bytes only; the other lengths are for John.
        if length == 16 {
            assert_eq!(detected(&artifact), ["iscsi-chap"]);
            assert!(matches!(probe("chap", &artifact), Probe::Maybe(_)));
        } else {
            assert_eq!(detected(&artifact), ["chap"], "{length} bytes");
            let error = render("iscsi-chap", &artifact, Tool::Hashcat).unwrap_err();
            assert!(error.to_string().contains("not 16 bytes"), "{error}");
        }
        assert_eq!(
            john("chap", &artifact),
            [format!(
                "$chap$17*{}*{}",
                "5a".repeat(length),
                "ab".repeat(16)
            )]
        );
    }
}

/// A PPP CHAP packet with a value, as Challenge (1) and Response (2) have.
fn chap(code: u8, id: u8, value: &[u8], name: &[u8]) -> Vec<u8> {
    let mut data = vec![u8::try_from(value.len()).unwrap()];
    data.extend(value);
    data.extend(name);
    chap_message(code, id, &data)
}

fn chap_message(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0xc2, 0x23, code, id];
    packet.extend(u16::try_from(4 + data.len()).unwrap().to_be_bytes());
    packet.extend(data);
    packet
}

fn mschapv2(id: u8, name: &[u8]) -> [Vec<u8>; 2] {
    let mut response = vec![id; 16];
    response.extend([0; 8]);
    response.extend([0xab; 24]);
    response.push(0);
    [
        chap(1, id, &[0x5a; 16], b"server"),
        chap(2, id, &response, name),
    ]
}

#[test]
fn an_odd_mschapv2_login_does_not_hide_others() {
    let mut reserved = mschapv2(3, b"carol");
    reserved[1][7 + 16] = 1;
    let long = vec![b'x'; 300];
    let frames: Vec<_> = [
        mschapv2(1, b"a:b"),
        reserved,
        mschapv2(4, &long),
        mschapv2(2, b"alice"),
    ]
    .iter()
    .flatten()
    .map(|packet| pppoe(packet))
    .collect();
    let artifact = artifact(ETHERNET, &frames);
    assert_eq!(detected(&artifact), ["mschapv2"]);
    let lines = john("mschapv2", &artifact);
    // Names that no line holds are part of the challenge hash instead.
    assert_eq!(lines.len(), 3);
    assert!(lines.iter().any(|line| line.starts_with("alice:")));
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("$MSCHAPv2$"))
            .count(),
        2
    );
    let skipped = artifact.take_skipped();
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped[0].starts_with("1 MSCHAPv2 logins with a non-zero"));
}

fn udp(ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let mut data = ports.0.to_be_bytes().to_vec();
    data.extend(ports.1.to_be_bytes());
    data.extend(u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    data.extend([0, 0]);
    data.extend(payload);
    ip(17, CLIENT, SERVER, &data)
}

fn sip(user: &str, extra: &str) -> Vec<u8> {
    format!(
        "REGISTER sip:example.org SIP/2.0\r\n\
         Authorization: Digest username=\"{user}\", realm=\"realm\", nonce=\"abc\", \
         uri=\"sip:example.org\", response=\"{}\", algorithm=MD5\r\n{extra}\r\n",
        "0a".repeat(16)
    )
    .into_bytes()
}

#[test]
fn a_sip_length_no_stream_can_hold_does_not_hide_other_logins() {
    let huge = format!("Content-Length: {}\r\n", u64::MAX);
    let mut frames = connection(5060, &[(true, sip("eve", &huge))]);
    frames.push(ethernet(0x0800, &udp((5060, 5060), &sip("alice", ""))));
    let artifact = artifact(ETHERNET, &frames);
    assert_eq!(detected(&artifact), ["sip-digest"]);
    assert_eq!(john("sip-digest", &artifact).len(), 1);
}

fn login(id: u8) -> Vec<Vec<u8>> {
    let [challenge, response] = mschapv2(id, b"alice");
    let failure = chap_message(4, id, b"E=691 R=1");
    vec![challenge, response, chap_message(3, id, b""), failure]
}

fn vlan(mut frame: Vec<u8>) -> Vec<u8> {
    frame.splice(12..12, [0x81, 0x00, 0x00, 0x07]);
    frame
}

/// Enhanced GRE as PPTP uses it (RFC 2637), with a sequence number.
fn pptp(ppp: &[u8]) -> Vec<u8> {
    let mut data = vec![0x30, 0x01, 0x88, 0x0b];
    data.extend(u16::try_from(ppp.len()).unwrap().to_be_bytes());
    data.extend([0x12, 0x34, 0, 0, 0, 9]);
    data.extend(ppp);
    data
}

/// An L2TP data message (RFC 2661) with length, sequence and offset fields.
fn l2tp(ppp: &[u8]) -> Vec<u8> {
    let mut data = vec![0x4a, 0x02, 0, 0, 0, 7, 0, 8, 0, 1, 0, 1, 0, 2, 0, 0];
    data.extend([0xff, 0x03]);
    data.extend(ppp);
    data
}

type Wrap = fn(bool, &[u8]) -> Vec<u8>;

fn between(server: bool, protocol: u8, data: &[u8]) -> Vec<u8> {
    let (source, destination) = if server {
        (SERVER, CLIENT)
    } else {
        (CLIENT, SERVER)
    };
    ip(protocol, source, destination, data)
}

fn udp_payload(ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    udp(ports, payload)[20..].to_vec()
}

#[test]
fn ppp_logins_are_found_in_every_link_and_tunnel() {
    let wraps: [(&str, u32, Wrap); 8] = [
        ("PPPoE", 1, |_, ppp| pppoe(ppp)),
        ("PPPoE in a VLAN", 1, |_, ppp| vlan(pppoe(ppp))),
        ("PPTP", 1, |server, ppp| {
            ethernet(0x0800, &between(server, 47, &pptp(ppp)))
        }),
        ("L2TP", 1, |server, ppp| {
            let data = udp_payload((1701, 1701), &l2tp(ppp));
            ethernet(0x0800, &between(server, 17, &data))
        }),
        ("PPP", 9, |_, ppp| ppp.to_vec()),
        ("PPP with HDLC", 50, |_, ppp| [&[0xff, 0x03], ppp].concat()),
        ("PPP with direction", 204, |server, ppp| {
            [&[u8::from(server)], ppp].concat()
        }),
        ("PPPoE in Linux cooked mode", 113, |_, ppp| {
            let frame = pppoe(ppp);
            [&[0; 14], &frame[12..]].concat()
        }),
    ];
    for (label, link_type, wrap) in wraps {
        let frames: Vec<_> = login(7)
            .iter()
            .enumerate()
            .map(|(index, packet)| wrap(index != 1, packet))
            .collect();
        let artifact = artifact(link_type, &frames);
        assert_eq!(detected(&artifact), ["mschapv2"], "{label}");
        assert_eq!(john("mschapv2", &artifact).len(), 1, "{label}");
    }
}

#[test]
fn an_address_that_looks_like_ppp_does_not_stop_the_scan() {
    let mut other = ethernet(0x0800, &[0; 40]);
    other[..6].copy_from_slice(&[0xc2, 0x23, 0x4f, 0x10, 0x22, 0x33]);
    let mut frames = vec![other];
    frames.extend(login(7).iter().map(|packet| pppoe(packet)));
    let artifact = artifact(ETHERNET, &frames);
    assert_eq!(john("mschapv2", &artifact).len(), 1);
}

#[test]
fn a_name_that_is_not_utf8_is_hashed_as_it_was_sent() {
    let frames: Vec<_> = mschapv2(7, b"DOMAIN\\m\xfcller")
        .iter()
        .map(|packet| pppoe(packet))
        .collect();
    // The first 8 bytes of SHA-1(peer || server || name), RFC 2759, 8.2.
    assert_eq!(
        john("mschapv2", &artifact(ETHERNET, &frames)),
        [format!("$MSCHAPv2$7195d707ab43b6e7${}$$", "ab".repeat(24))]
    );
}

#[test]
fn mutual_iscsi_logins_pair_each_answer_with_its_challenge() {
    let target = [0x11; 16];
    let initiator = [0x22; 16];
    let mut answer = iscsi_response("initiator", [0xaa; 16]);
    answer.extend(iscsi_challenge(33, &initiator));
    let frames = connection(
        3260,
        &[
            (false, iscsi(&iscsi_challenge(17, &target))),
            (true, iscsi(&answer)),
            (false, iscsi(&iscsi_response("target", [0xbb; 16]))),
        ],
    );
    let artifact = artifact(ETHERNET, &frames);
    let expected = [
        format!("{}:{}:11", "aa".repeat(16), "11".repeat(16)),
        format!("{}:{}:21", "bb".repeat(16), "22".repeat(16)),
    ];
    let mut lines = render("iscsi-chap", &artifact, Tool::Hashcat).unwrap();
    lines.sort();
    assert_eq!(lines, expected);
    assert_eq!(john("chap", &artifact).len(), 2);
}

#[test]
fn iscsi_values_can_be_base64_and_other_algorithms_are_named() {
    let base64 = |data: &[u8]| {
        use base64::Engine;
        let text = base64::engine::general_purpose::STANDARD.encode(data);
        format!("0b{text}")
    };
    let login = |algorithm: &str, response: Vec<u8>| {
        connection(
            3260,
            &[
                (
                    false,
                    iscsi(&[
                        ("CHAP_A", algorithm.to_owned()),
                        ("CHAP_I", "9".to_owned()),
                        ("CHAP_C", base64(&[0x33; 16])),
                    ]),
                ),
                (true, iscsi(&[("CHAP_R", base64(&response))])),
            ],
        )
    };
    let artifact = artifact(ETHERNET, &login("5", vec![0x44; 16]));
    let line = format!("{}:{}:09", "44".repeat(16), "33".repeat(16));
    assert_eq!(
        render("iscsi-chap", &artifact, Tool::Hashcat).unwrap(),
        [line]
    );
    let sha256 = self::artifact(ETHERNET, &login("7", vec![0x44; 32]));
    for slug in ["iscsi-chap", "chap"] {
        let error = render(slug, &sha256, Tool::John).unwrap_err().to_string();
        assert!(error.contains("algorithm 7"), "{slug}: {error}");
    }
}

/// One login that `sip-digest` extracts, for the tests of the reader itself.
fn sip_frame() -> Vec<u8> {
    ethernet(0x0800, &udp((5060, 5060), &sip("alice", "")))
}

fn sip_count(artifact: &Artifact) -> usize {
    render("sip-digest", artifact, Tool::Hashcat).map_or(0, |lines| lines.len())
}

#[test]
fn ip_packets_are_read_from_every_link_type() {
    let packet = udp((5060, 5060), &sip("alice", ""));
    let dot11 = [
        &[0x08, 0x01, 0, 0][..],
        &[3; 18],
        &[0, 0, 0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00],
        &packet,
    ]
    .concat();
    let ppp = [&[0x00, 0x21], &packet[..]].concat();
    for (label, link_type, frame) in [
        ("NULL", 0, [&[2, 0, 0, 0], &packet[..]].concat()),
        ("LOOP", 108, [&[0, 0, 0, 2], &packet[..]].concat()),
        ("PPP", 9, ppp.clone()),
        ("PPPoE", 1, pppoe(&ppp)),
        ("raw IP", 101, packet.clone()),
        ("802.11", 105, dot11.clone()),
        (
            "PPI",
            192,
            [&[0, 0, 8, 0, 105, 0, 0, 0], &dot11[..]].concat(),
        ),
        ("Prism", 119, [&[0; 144], &dot11[..]].concat()),
        (
            "TZSP",
            128,
            [&[1, 1, 0, 18, 10, 1, 5, 1], &dot11[..]].concat(),
        ),
    ] {
        assert_eq!(sip_count(&artifact(link_type, &[frame])), 1, "{label}");
    }
    let error = render("sip-digest", &artifact(220, &[packet]), Tool::John).unwrap_err();
    assert!(error.to_string().contains("link type 220"), "{error}");
}

/// Splits an IPv4 packet into fragments of `size` payload bytes.
fn fragments(packet: &[u8], size: usize) -> Vec<Vec<u8>> {
    let (header, payload) = packet.split_at(20);
    let pieces = payload.chunks(size).count();
    payload
        .chunks(size)
        .enumerate()
        .map(|(index, piece)| {
            let mut data = [header, piece].concat();
            let length = u16::try_from(data.len()).unwrap();
            data[2..4].copy_from_slice(&length.to_be_bytes());
            let more = if index + 1 < pieces { 0x2000 } else { 0 };
            let offset = u16::try_from(index * size / 8).unwrap() | more;
            data[4..6].copy_from_slice(&[0x77, 0x77]);
            data[6..8].copy_from_slice(&offset.to_be_bytes());
            ethernet(0x0800, &data)
        })
        .collect()
}

#[test]
fn fragments_are_put_together() {
    let packet = udp(
        (5060, 5060),
        &sip("alice", &format!("X: {}\r\n", "y".repeat(3000))),
    );
    let mut frames = fragments(&packet, 1400);
    assert_eq!(frames.len(), 3);
    assert_eq!(sip_count(&artifact(ETHERNET, &frames)), 1);
    frames.reverse();
    assert_eq!(sip_count(&artifact(ETHERNET, &frames)), 1);

    // The first piece holds the whole header of a message with a long body.
    let body = [sip("alice", ""), vec![b'x'; 3000]].concat();
    let first = fragments(&udp((5060, 5060), &body), 1400).swap_remove(0);
    assert_eq!(sip_count(&artifact(ETHERNET, &[first])), 1);
}

#[test]
fn a_total_length_of_zero_means_the_whole_frame() {
    let mut frame = sip_frame();
    frame[16..18].fill(0);
    assert_eq!(sip_count(&artifact(ETHERNET, &[frame])), 1);
}

#[test]
fn a_capture_that_ends_inside_a_packet_keeps_the_others() {
    let mut data = capture(ETHERNET, &[sip_frame(), sip_frame()]);
    data.truncate(data.len() - 30);
    let artifact = Artifact::from_bytes("cut.pcap", data);
    assert_eq!(detected(&artifact), ["sip-digest"]);
    assert_eq!(sip_count(&artifact), 1);
}

#[test]
fn captures_larger_than_the_probe_reads_are_detected() {
    let mut frames = vec![sip_frame()];
    frames.extend(vec![ethernet(0x0800, &udp((9, 9), &[0; 1400])); 2000]);
    assert_eq!(detected(&artifact(ETHERNET, &frames)), ["sip-digest"]);
    frames.remove(0);
    assert!(matches!(
        extract::select(extract::EXTRACTORS, &artifact(ETHERNET, &frames)),
        Selection::Unconfirmed(candidates)
            if candidates.iter().any(|candidate| {
                candidate.extractor.slug() == "sip-digest"
                    && candidate.reason.contains("budget")
            })
    ));
}

/// A pcapng section with one interface and one enhanced packet per frame.
fn section(big_endian: bool, link_type: u16, frames: &[Vec<u8>]) -> Vec<u8> {
    let word = |value: u32| {
        if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let half = |value: u16| {
        if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let block = |kind: u32, mut body: Vec<u8>| {
        body.resize(body.len().next_multiple_of(4), 0);
        let total = word(u32::try_from(body.len() + 12).unwrap());
        [&word(kind)[..], &total, &body, &total].concat()
    };
    let header = [&word(0x1a2b_3c4d)[..], &half(1), &half(0), &[0xff; 8]].concat();
    let mut data = block(0x0a0d_0d0a, header);
    data.extend(block(1, [&half(link_type)[..], &[0; 2], &word(0)].concat()));
    for frame in frames {
        let length = word(u32::try_from(frame.len()).unwrap());
        let fields = [&[0; 12][..], &length, &length, frame].concat();
        data.extend(block(6, fields));
    }
    data
}

#[test]
fn every_section_of_a_pcapng_file_is_read() {
    let packet = |user: &str| udp((5060, 5060), &sip(user, ""));
    let data = [
        section(false, 1, &[ethernet(0x0800, &packet("alice"))]),
        section(true, 101, &[packet("bob")]),
        section(false, 101, &[packet("carol")]),
    ]
    .concat();
    let artifact = Artifact::from_bytes("joined.pcapng", data);
    assert_eq!(sip_count(&artifact), 3);
}

#[test]
fn repeated_and_reordered_segments_are_put_in_order() {
    let message = sip("alice", "");
    let (first, rest) = message.split_at(60);
    let (second, third) = rest.split_at(60);
    let frames = connection(
        5060,
        &[
            (true, first.to_vec()),
            (true, second.to_vec()),
            (true, third.to_vec()),
        ],
    );
    for order in [
        vec![0, 1, 2],
        vec![0, 0, 1, 1, 2, 2],
        vec![0, 2, 1],
        vec![0, 1, 0, 2],
    ] {
        let frames: Vec<_> = order.iter().map(|index| frames[*index].clone()).collect();
        assert_eq!(sip_count(&artifact(ETHERNET, &frames)), 1, "{order:?}");
    }
    // What follows a lost segment is still read.
    let mut lossy = connection(
        5060,
        &[
            (true, vec![b'x'; 50]),
            (true, vec![b'y'; 50]),
            (true, message),
        ],
    );
    lossy.remove(1);
    assert_eq!(sip_count(&artifact(ETHERNET, &lossy)), 1);
}

#[test]
fn sip_logins_that_no_line_can_hold_are_reported() {
    let text = |from: &str, to: &str| {
        let message = String::from_utf8(sip("bob", "")).unwrap();
        assert!(message.contains(from));
        message.replace(from, to).into_bytes()
    };
    for (label, other, reason) in [
        (
            "star",
            text("uri=\"sip:example.org\"", "uri=\"sip:*97@example.org\""),
            "`*`",
        ),
        (
            "auth-int",
            text("algorithm=MD5", "qop=auth-int, nc=1, cnonce=\"x\""),
            "quality of protection",
        ),
        (
            "SHA-256",
            text("algorithm=MD5", "algorithm=SHA-256"),
            "algorithm other than MD5",
        ),
    ] {
        let frame = |message: &[u8]| ethernet(0x0800, &udp((5060, 5060), message));
        let mixed = artifact(ETHERNET, &[frame(&other), sip_frame()]);
        assert_eq!(john("sip-digest", &mixed).len(), 1, "{label}");
        let skipped = mixed.take_skipped();
        assert!(skipped[0].contains(reason), "{label}: {skipped:?}");
        let only = artifact(ETHERNET, &[frame(&other)]);
        let error = render("sip-digest", &only, Tool::John).unwrap_err();
        assert!(error.to_string().contains(reason), "{label}: {error}");
    }
}

#[test]
fn sip_messages_are_read_whatever_surrounds_the_login() {
    let mut body = sip(
        "alice",
        "Contact: \"M\u{fc}ller\" <sip:a@b>\r\nContent-Length: 4\r\n",
    );
    let latin1 = body
        .windows(2)
        .position(|pair| pair == [0xc3, 0xbc])
        .unwrap();
    body.remove(latin1);
    body.extend([0xff, 0xfe, 0x00, 0x80]);
    let valueless = String::from_utf8(sip("alice", ""))
        .unwrap()
        .replace("Digest username", "Digest stale, username")
        .into_bytes();
    for (label, message) in [
        ("Latin-1 and a binary body", body),
        ("a parameter without a value", valueless),
        (
            "an empty line first",
            [b"\r\n", &sip("alice", "")[..]].concat(),
        ),
    ] {
        let datagram = ethernet(0x0800, &udp((5060, 5060), &message));
        assert_eq!(sip_count(&artifact(ETHERNET, &[datagram])), 1, "{label}");
        let stream = connection(5060, &[(true, message)]);
        assert_eq!(sip_count(&artifact(ETHERNET, &stream)), 1, "{label}");
    }
}

#[test]
fn other_tcp_traffic_does_not_slow_the_sip_scan() {
    let noise: Vec<_> = (0..3000)
        .map(|index| (false, vec![0x17 ^ (index % 7) as u8; 1400]))
        .collect();
    let mut frames = connection(443, &noise);
    frames.push(sip_frame());
    let started = std::time::Instant::now();
    assert_eq!(sip_count(&artifact(ETHERNET, &frames)), 1);
    assert!(started.elapsed().as_secs() < 10);
}

#[test]
fn a_control_character_in_one_name_does_not_hide_others() {
    let frames = [
        ethernet(0x0800, &udp((5060, 5060), &sip("al\tice", ""))),
        sip_frame(),
    ];
    let mixed = artifact(ETHERNET, &frames);
    assert_eq!(john("sip-digest", &mixed).len(), 1);
    assert!(mixed.take_skipped()[0].contains("control character"));
    let only = artifact(ETHERNET, &frames[..1]);
    let error = render("sip-digest", &only, Tool::John).unwrap_err();
    assert!(error.to_string().contains("control character"), "{error}");
}
