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
        assert_eq!(detected(&artifact), ["iscsi-chap"], "{length} bytes");
        assert!(matches!(probe("chap", &artifact), Probe::Maybe(_)));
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
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("alice"), "{lines:?}");
    let skipped = artifact.take_skipped();
    assert_eq!(skipped.len(), 2, "{skipped:?}");
    assert!(skipped[0].starts_with("2 MSCHAPv2 logins whose user name"));
    assert!(skipped[1].starts_with("1 MSCHAPv2 logins with a non-zero"));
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
